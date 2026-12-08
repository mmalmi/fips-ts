/**
 * Lazy, self-verified WebAssembly SIMD128 backend for RFC 8439 ChaCha20-Poly1305.
 *
 * Security & compatibility properties:
 * - Zero external WASM imports; fixed 192 KiB linear-memory slab (never grows/detaches).
 * - Synchronous instantiation on first use, with automatic asynchronous upgrade if a host
 *   enforces a main-thread sync compilation limit (RangeError).
 * - Boot-time RFC 8439 Section 2.8.2 Known-Answer-Test (seal, open, and tampered-tag
 *   rejection) before activating the backend.
 * - Permanent silent fallback to @noble/ciphers if WebAssembly is absent, blocked by CSP,
 *   lacks SIMD128 support, or fails self-verification.
 */

import { fromHex } from "../codec/hex.js";
import {
  AEAD_WASM_AAD_OFF,
  AEAD_WASM_BASE64,
  AEAD_WASM_BYTE_LENGTH,
  AEAD_WASM_DATA_OFF,
  AEAD_WASM_KEY_OFF,
  AEAD_WASM_MAX_AAD_LEN,
  AEAD_WASM_MAX_CT_LEN,
  AEAD_WASM_MAX_PT_LEN,
  AEAD_WASM_MIN_MEMORY_BYTES,
  AEAD_WASM_TAG_LEN,
} from "./aeadWasmBytes.js";

export type AeadBackend = "wasm-simd128" | "noble";

interface WasmAeadExports {
  readonly memory: WebAssembly.Memory;
  readonly aead_seal: (n0: number, n1: number, n2: number, ptLen: number, aadLen: number) => number;
  readonly aead_open: (n0: number, n1: number, n2: number, ctLen: number, aadLen: number) => number;
}

export interface WasmAeadKernel {
  readonly mem: Uint8Array;
  readonly aead_seal: WasmAeadExports["aead_seal"];
  readonly aead_open: WasmAeadExports["aead_open"];
}

// RFC 8439 Section 2.8.2 test vector for boot-time KAT self-verification.
const KAT_KEY = Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i);
const KAT_N0 = 0x00000007;
const KAT_N1 = 0x43424140;
const KAT_N2 = 0x47464544;
const KAT_AAD = fromHex("50515253c0c1c2c3c4c5c6c7");
const KAT_PT = new TextEncoder().encode(
  "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
);
const KAT_EXPECTED_CT = fromHex(
  "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
  + "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
  + "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
  + "3ff4def08e4b7a9de576d26586cec64b6116"
  + "1ae10b594f09e26a7e902ecbd0600691",
);

function decodeBase64(b64: string): Uint8Array {
  const bin = globalThis.atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesMatch(a: Uint8Array, aOff: number, b: Uint8Array): boolean {
  let diff = 0;
  for (let i = 0; i < b.length; i++) diff |= a[aOff + i]! ^ b[i]!;
  return diff === 0;
}

function verifyAndBuildKernel(instance: WebAssembly.Instance): WasmAeadKernel | null {
  const exports = instance.exports as Partial<WasmAeadExports>;
  if (
    !(exports.memory instanceof WebAssembly.Memory) ||
    typeof exports.aead_seal !== "function" ||
    typeof exports.aead_open !== "function"
  ) {
    return null;
  }
  const mem = new Uint8Array(exports.memory.buffer);
  if (mem.byteLength < AEAD_WASM_MIN_MEMORY_BYTES) return null;

  const loadKat = (data: Uint8Array): void => {
    mem.set(KAT_KEY, AEAD_WASM_KEY_OFF);
    mem.set(KAT_AAD, AEAD_WASM_AAD_OFF);
    mem.set(data, AEAD_WASM_DATA_OFF);
  };

  // Boot-time RFC 8439 Section 2.8.2 KAT (seal, valid open, tampered-tag rejection).
  loadKat(KAT_PT);
  const sealOk = exports.aead_seal(KAT_N0, KAT_N1, KAT_N2, KAT_PT.length, KAT_AAD.length) === 0
    && bytesMatch(mem, AEAD_WASM_DATA_OFF, KAT_EXPECTED_CT);

  let openOk = false;
  let rejectOk = false;
  if (sealOk) {
    loadKat(KAT_EXPECTED_CT);
    openOk = exports.aead_open(KAT_N0, KAT_N1, KAT_N2, KAT_EXPECTED_CT.length, KAT_AAD.length) === KAT_PT.length
      && bytesMatch(mem, AEAD_WASM_DATA_OFF, KAT_PT);

    loadKat(KAT_EXPECTED_CT);
    mem[AEAD_WASM_DATA_OFF + KAT_EXPECTED_CT.length - 1]! ^= 1;
    rejectOk = exports.aead_open(KAT_N0, KAT_N1, KAT_N2, KAT_EXPECTED_CT.length, KAT_AAD.length) < 0;
  }

  mem.fill(0, AEAD_WASM_KEY_OFF, AEAD_WASM_KEY_OFF + 32);
  mem.fill(0, AEAD_WASM_AAD_OFF, AEAD_WASM_AAD_OFF + KAT_AAD.length);
  mem.fill(0, AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + KAT_EXPECTED_CT.length);

  if (!sealOk || !openOk || !rejectOk) return null;
  return { mem, aead_seal: exports.aead_seal, aead_open: exports.aead_open };
}

type BackendState = "uninitialized" | "pending-async" | "wasm" | "noble";

let state: BackendState = "uninitialized";
let kernel: WasmAeadKernel | null = null;
let initGeneration = 0;

interface WasmHostOverride {
  WebAssembly?: typeof WebAssembly | undefined;
  wasmBytes?: Uint8Array;
  forceNoble?: boolean;
}

let testOverride: WasmHostOverride | null = null;

function fallbackToNoble(): null {
  kernel = null;
  state = "noble";
  return null;
}

function startAsyncUpgrade(wasmApi: typeof WebAssembly, bytes: Uint8Array, generation: number): void {
  if (typeof wasmApi.instantiate !== "function") {
    fallbackToNoble();
    return;
  }
  state = "pending-async";
  void Promise.resolve(wasmApi.instantiate(bytes as BufferSource)).then(
    (result) => {
      if (generation !== initGeneration) return;
      const verified = verifyAndBuildKernel("instance" in result ? result.instance : result);
      if (verified) {
        kernel = verified;
        state = "wasm";
      } else {
        fallbackToNoble();
      }
    },
    () => {
      if (generation === initGeneration) fallbackToNoble();
    },
  );
}

export function getWasmAeadKernel(): WasmAeadKernel | null {
  if (state === "wasm") return kernel;
  if (state === "noble" || state === "pending-async") return null;
  if (testOverride?.forceNoble) return fallbackToNoble();

  const wasmApi = testOverride && "WebAssembly" in testOverride
    ? testOverride.WebAssembly
    : globalThis.WebAssembly;
  if (!wasmApi || typeof wasmApi.Module !== "function" || typeof wasmApi.Instance !== "function") {
    return fallbackToNoble();
  }

  let bytes: Uint8Array;
  try {
    bytes = testOverride?.wasmBytes ?? decodeBase64(AEAD_WASM_BASE64);
    if (!testOverride?.wasmBytes && bytes.byteLength !== AEAD_WASM_BYTE_LENGTH) {
      return fallbackToNoble();
    }
  } catch {
    return fallbackToNoble();
  }

  const generation = initGeneration;
  try {
    const verified = verifyAndBuildKernel(new wasmApi.Instance(new wasmApi.Module(bytes as BufferSource)));
    if (verified) {
      kernel = verified;
      state = "wasm";
      return kernel;
    }
    return fallbackToNoble();
  } catch (err) {
    // Some engines throw RangeError for synchronous main-thread compilation;
    // transparently warm up asynchronously while serving the current call via Noble.
    if (err instanceof RangeError) {
      startAsyncUpgrade(wasmApi, bytes, generation);
      return null;
    }
    return fallbackToNoble();
  }
}

export function getActiveAeadBackend(): AeadBackend {
  return getWasmAeadKernel() !== null ? "wasm-simd128" : "noble";
}

export {
  AEAD_WASM_AAD_OFF,
  AEAD_WASM_DATA_OFF,
  AEAD_WASM_KEY_OFF,
  AEAD_WASM_MAX_AAD_LEN,
  AEAD_WASM_MAX_CT_LEN,
  AEAD_WASM_MAX_PT_LEN,
  AEAD_WASM_TAG_LEN,
};

/** Internal test hooks — not exported from the public @fips/core entrypoint. */
export function _resetAeadBackendForTests(override?: WasmHostOverride | null): void {
  initGeneration += 1;
  state = "uninitialized";
  kernel = null;
  testOverride = override ?? null;
}

export function _getWasmLinearMemoryForTests(): Uint8Array | null {
  return kernel?.mem ?? null;
}

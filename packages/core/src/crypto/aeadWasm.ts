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
const KAT_KEY = new Uint8Array([
  0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
  0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
  0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
  0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
]);
const KAT_N0 = 0x00000007;
const KAT_N1 = 0x43424140;
const KAT_N2 = 0x47464544;
const KAT_AAD = new Uint8Array([0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7]);
const KAT_PT = new Uint8Array([
  0x4c, 0x61, 0x64, 0x69, 0x65, 0x73, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x47, 0x65, 0x6e, 0x74, 0x6c,
  0x65, 0x6d, 0x65, 0x6e, 0x20, 0x6f, 0x66, 0x20, 0x74, 0x68, 0x65, 0x20, 0x63, 0x6c, 0x61, 0x73,
  0x73, 0x20, 0x6f, 0x66, 0x20, 0x27, 0x39, 0x39, 0x3a, 0x20, 0x49, 0x66, 0x20, 0x49, 0x20, 0x63,
  0x6f, 0x75, 0x6c, 0x64, 0x20, 0x6f, 0x66, 0x66, 0x65, 0x72, 0x20, 0x79, 0x6f, 0x75, 0x20, 0x6f,
  0x6e, 0x6c, 0x79, 0x20, 0x6f, 0x6e, 0x65, 0x20, 0x74, 0x69, 0x70, 0x20, 0x66, 0x6f, 0x72, 0x20,
  0x74, 0x68, 0x65, 0x20, 0x66, 0x75, 0x74, 0x75, 0x72, 0x65, 0x2c, 0x20, 0x73, 0x75, 0x6e, 0x73,
  0x63, 0x72, 0x65, 0x65, 0x6e, 0x20, 0x77, 0x6f, 0x75, 0x6c, 0x64, 0x20, 0x62, 0x65, 0x20, 0x69,
  0x74, 0x2e,
]);
const KAT_EXPECTED_CT = new Uint8Array([
  0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
  0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
  0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
  0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
  0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
  0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
  0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
  0x61, 0x16,
  0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
]);

const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function decodeBase64(b64: string): Uint8Array {
  if (typeof globalThis.atob === "function") {
    const bin = globalThis.atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  const pad = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
  const out = new Uint8Array(((b64.length * 3) >>> 2) - pad);
  let oi = 0;
  for (let i = 0; i < b64.length; i += 4) {
    const a = B64_ALPHABET.indexOf(b64[i]!);
    const b = B64_ALPHABET.indexOf(b64[i + 1]!);
    const c = b64[i + 2] === "=" ? 0 : B64_ALPHABET.indexOf(b64[i + 2]!);
    const d = b64[i + 3] === "=" ? 0 : B64_ALPHABET.indexOf(b64[i + 3]!);
    const triple = (a << 18) | (b << 12) | (c << 6) | d;
    out[oi++] = (triple >>> 16) & 0xff;
    if (oi < out.length) out[oi++] = (triple >>> 8) & 0xff;
    if (oi < out.length) out[oi++] = triple & 0xff;
  }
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

  // Boot-time RFC 8439 Section 2.8.2 KAT (seal, valid open, tampered-tag rejection).
  mem.set(KAT_KEY, AEAD_WASM_KEY_OFF);
  mem.set(KAT_AAD, AEAD_WASM_AAD_OFF);
  mem.set(KAT_PT, AEAD_WASM_DATA_OFF);
  const sealRc = exports.aead_seal(KAT_N0, KAT_N1, KAT_N2, KAT_PT.length, KAT_AAD.length);
  const sealOk = sealRc === 0 && bytesMatch(mem, AEAD_WASM_DATA_OFF, KAT_EXPECTED_CT);

  let openOk = false;
  let rejectOk = false;
  if (sealOk) {
    mem.set(KAT_KEY, AEAD_WASM_KEY_OFF);
    mem.set(KAT_AAD, AEAD_WASM_AAD_OFF);
    mem.set(KAT_EXPECTED_CT, AEAD_WASM_DATA_OFF);
    const openRc = exports.aead_open(KAT_N0, KAT_N1, KAT_N2, KAT_EXPECTED_CT.length, KAT_AAD.length);
    openOk = openRc === KAT_PT.length && bytesMatch(mem, AEAD_WASM_DATA_OFF, KAT_PT);

    mem.set(KAT_KEY, AEAD_WASM_KEY_OFF);
    mem.set(KAT_AAD, AEAD_WASM_AAD_OFF);
    mem.set(KAT_EXPECTED_CT, AEAD_WASM_DATA_OFF);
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

function startAsyncUpgrade(wasmApi: typeof WebAssembly, bytes: Uint8Array, generation: number): void {
  if (typeof wasmApi.instantiate !== "function") {
    state = "noble";
    return;
  }
  state = "pending-async";
  void Promise.resolve(wasmApi.instantiate(bytes as BufferSource)).then(
    (result) => {
      if (generation !== initGeneration) return;
      const inst = "instance" in result ? result.instance : result;
      const verified = verifyAndBuildKernel(inst);
      if (verified) {
        kernel = verified;
        state = "wasm";
      } else {
        kernel = null;
        state = "noble";
      }
    },
    () => {
      if (generation !== initGeneration) return;
      kernel = null;
      state = "noble";
    },
  );
}

export function getWasmAeadKernel(): WasmAeadKernel | null {
  if (state === "wasm") return kernel;
  if (state === "noble" || state === "pending-async") return null;

  if (testOverride?.forceNoble) {
    state = "noble";
    return null;
  }

  const wasmApi = testOverride && "WebAssembly" in testOverride
    ? testOverride.WebAssembly
    : globalThis.WebAssembly;

  if (!wasmApi || typeof wasmApi.Module !== "function" || typeof wasmApi.Instance !== "function") {
    state = "noble";
    return null;
  }

  let bytes: Uint8Array;
  try {
    bytes = testOverride?.wasmBytes ?? decodeBase64(AEAD_WASM_BASE64);
    if (!testOverride?.wasmBytes && bytes.byteLength !== AEAD_WASM_BYTE_LENGTH) {
      state = "noble";
      return null;
    }
  } catch {
    state = "noble";
    return null;
  }

  const generation = initGeneration;
  try {
    const mod = new wasmApi.Module(bytes as BufferSource);
    const inst = new wasmApi.Instance(mod);
    const verified = verifyAndBuildKernel(inst);
    if (verified) {
      kernel = verified;
      state = "wasm";
      return kernel;
    }
    state = "noble";
    return null;
  } catch (err) {
    // Some engines throw RangeError for synchronous main-thread compilation;
    // transparently warm up asynchronously while serving the current call via Noble.
    if (err instanceof RangeError) {
      startAsyncUpgrade(wasmApi, bytes, generation);
      return null;
    }
    state = "noble";
    return null;
  }
}

export function getActiveAeadBackend(): AeadBackend {
  return getWasmAeadKernel() !== null ? "wasm-simd128" : "noble";
}

export function canUseWasmAead(aadLen: number): boolean {
  return aadLen <= AEAD_WASM_MAX_AAD_LEN;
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

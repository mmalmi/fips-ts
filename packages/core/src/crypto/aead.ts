import { chacha20poly1305 } from "@noble/ciphers/chacha";

import { writeU64le } from "../codec/binary.js";
import {
  AEAD_WASM_AAD_OFF,
  AEAD_WASM_DATA_OFF,
  AEAD_WASM_KEY_OFF,
  AEAD_WASM_MAX_AAD_LEN,
  AEAD_WASM_TAG_LEN,
  getActiveAeadBackend,
  getWasmAeadKernel,
  type AeadBackend,
  type WasmAeadKernel,
} from "./aeadWasm.js";

// Sequential Noise messages include the tag in their length limit.
export const MAX_NOISE_CIPHERTEXT = 65_535;
export const MAX_NOISE_PLAINTEXT = MAX_NOISE_CIPHERTEXT - 16;
// Established FMP/FSP headers encode plaintext length separately from the tag.
export const MAX_TRANSPORT_PLAINTEXT = 65_535;
const MAX_TRANSPORT_CIPHERTEXT = MAX_TRANSPORT_PLAINTEXT + 16;

const U64_MAX = 0xffff_ffff_ffff_ffffn;
const U32_MASK = 0xffff_ffffn;
const scratchNonce = new Uint8Array(12);

function validateCounter(counter: bigint): void {
  if (typeof counter !== "bigint") throw new TypeError("u64le expects bigint");
  if (counter < 0n || counter > U64_MAX) {
    throw new RangeError(`u64 out of range: ${counter}`);
  }
}

function writeNonceInto(target: Uint8Array, counter: bigint): Uint8Array {
  validateCounter(counter);
  writeU64le(target, 4, counter);
  return target;
}

function wasmRunSeal(
  w: WasmAeadKernel,
  key: Uint8Array,
  counter: bigint,
  plaintext: Uint8Array,
  aad: Uint8Array,
): void {
  const n1 = Number(counter & U32_MASK) >>> 0;
  const n2 = Number(counter >> 32n) >>> 0;
  const { mem } = w;
  mem.set(key, AEAD_WASM_KEY_OFF);
  if (aad.length > 0) mem.set(aad, AEAD_WASM_AAD_OFF);
  if (plaintext.length > 0) mem.set(plaintext, AEAD_WASM_DATA_OFF);
  const rc = w.aead_seal(0, n1, n2, plaintext.length, aad.length);
  if (rc !== 0) throw new Error("AEAD seal failed");
}

function wasmRunOpen(
  w: WasmAeadKernel,
  key: Uint8Array,
  counter: bigint,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): number {
  const n1 = Number(counter & U32_MASK) >>> 0;
  const n2 = Number(counter >> 32n) >>> 0;
  const { mem } = w;
  mem.set(key, AEAD_WASM_KEY_OFF);
  if (aad.length > 0) mem.set(aad, AEAD_WASM_AAD_OFF);
  mem.set(ciphertext, AEAD_WASM_DATA_OFF);
  const ptLen = w.aead_open(0, n1, n2, ciphertext.length, aad.length);
  if (ptLen < 0) throw new Error("invalid tag");
  return ptLen;
}

export type { AeadBackend };

/** Report which AEAD implementation is active in this runtime ("wasm-simd128" or "noble"). */
export function getAeadBackend(): AeadBackend {
  return getActiveAeadBackend();
}

/**
 * Build the 12-byte ChaCha20-Poly1305 nonce per FIPS spec:
 *   4 bytes zero || 8 bytes LE counter
 */
export function noiseNonce(counter: bigint): Uint8Array {
  return writeNonceInto(new Uint8Array(12), counter);
}

/** AEAD seal returning ciphertext || 16-byte tag. */
export function aeadSeal(
  key: Uint8Array,
  counter: bigint,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (plaintext.length > MAX_TRANSPORT_PLAINTEXT) throw new RangeError("Noise plaintext too large");
  if (key.length !== 32) throw new Error("AEAD key must be 32 bytes");
  validateCounter(counter);

  const w = aad.length <= AEAD_WASM_MAX_AAD_LEN ? getWasmAeadKernel() : null;
  if (w !== null) {
    wasmRunSeal(w, key, counter, plaintext, aad);
    const outLen = plaintext.length + AEAD_WASM_TAG_LEN;
    const out = new Uint8Array(outLen);
    out.set(w.mem.subarray(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + outLen));
    return out;
  }
  return chacha20poly1305(key, writeNonceInto(scratchNonce, counter), aad).encrypt(plaintext);
}

/** AEAD seal writing ciphertext || 16-byte tag directly into `output` (supports in-place). */
export function aeadSealInto(
  key: Uint8Array,
  counter: bigint,
  plaintext: Uint8Array,
  aad: Uint8Array,
  output: Uint8Array,
): void {
  if (plaintext.length > MAX_TRANSPORT_PLAINTEXT) throw new RangeError("Noise plaintext too large");
  if (key.length !== 32) throw new Error("AEAD key must be 32 bytes");
  validateCounter(counter);

  const expectedLen = plaintext.length + AEAD_WASM_TAG_LEN;
  if (output.length !== expectedLen) {
    throw new Error(`invalid output length, expected ${expectedLen}, got: ${output.length}`);
  }

  const w = aad.length <= AEAD_WASM_MAX_AAD_LEN ? getWasmAeadKernel() : null;
  if (w !== null) {
    wasmRunSeal(w, key, counter, plaintext, aad);
    output.set(w.mem.subarray(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + expectedLen));
    return;
  }
  chacha20poly1305(key, writeNonceInto(scratchNonce, counter), aad).encrypt(plaintext, output);
}

/** AEAD open verifying the 16-byte tag before returning decrypted plaintext. */
export function aeadOpen(
  key: Uint8Array,
  counter: bigint,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (ciphertext.length > MAX_TRANSPORT_CIPHERTEXT) throw new RangeError("Noise ciphertext too large");
  if (key.length !== 32) throw new Error("AEAD key must be 32 bytes");
  validateCounter(counter);
  if (ciphertext.length < AEAD_WASM_TAG_LEN) {
    throw new Error(`invalid ciphertext length: smaller than tagLength=${AEAD_WASM_TAG_LEN}`);
  }

  const w = aad.length <= AEAD_WASM_MAX_AAD_LEN ? getWasmAeadKernel() : null;
  if (w !== null) {
    const ptLen = wasmRunOpen(w, key, counter, ciphertext, aad);
    const out = new Uint8Array(ptLen);
    if (ptLen > 0) {
      out.set(w.mem.subarray(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + ptLen));
      w.mem.fill(0, AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + ptLen);
    }
    return out;
  }
  return chacha20poly1305(key, writeNonceInto(scratchNonce, counter), aad).decrypt(ciphertext);
}

/**
 * Internal hot-path AEAD open that hands a transient view of the decrypted plaintext
 * to `extract` and immediately scrubs the linear-memory slab in a `finally` block.
 * Callers MUST copy out any retained bytes and MUST NOT invoke re-entrant callbacks
 * inside `extract`.
 */
export function aeadOpenExtract<T>(
  key: Uint8Array,
  counter: bigint,
  ciphertext: Uint8Array,
  aad: Uint8Array,
  extract: (plaintext: Uint8Array) => T,
): T {
  if (ciphertext.length > MAX_TRANSPORT_CIPHERTEXT) throw new RangeError("Noise ciphertext too large");
  if (key.length !== 32) throw new Error("AEAD key must be 32 bytes");
  validateCounter(counter);
  if (ciphertext.length < AEAD_WASM_TAG_LEN) {
    throw new Error(`invalid ciphertext length: smaller than tagLength=${AEAD_WASM_TAG_LEN}`);
  }

  const w = aad.length <= AEAD_WASM_MAX_AAD_LEN ? getWasmAeadKernel() : null;
  if (w !== null) {
    const ptLen = wasmRunOpen(w, key, counter, ciphertext, aad);
    try {
      return extract(w.mem.subarray(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + ptLen));
    } finally {
      if (ptLen > 0) w.mem.fill(0, AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + ptLen);
    }
  }
  return extract(chacha20poly1305(key, writeNonceInto(scratchNonce, counter), aad).decrypt(ciphertext));
}

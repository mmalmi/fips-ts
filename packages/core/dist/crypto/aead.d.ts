import { type AeadBackend } from "./aeadWasm.js";
export declare const MAX_NOISE_CIPHERTEXT = 65535;
export declare const MAX_NOISE_PLAINTEXT: number;
export declare const MAX_TRANSPORT_PLAINTEXT = 65535;
export type { AeadBackend };
/** Report which AEAD implementation is active in this runtime ("wasm-simd128" or "noble"). */
export declare function getAeadBackend(): AeadBackend;
/**
 * Build the 12-byte ChaCha20-Poly1305 nonce per FIPS spec:
 *   4 bytes zero || 8 bytes LE counter
 */
export declare function noiseNonce(counter: bigint): Uint8Array;
/** AEAD seal returning ciphertext || 16-byte tag. */
export declare function aeadSeal(key: Uint8Array, counter: bigint, plaintext: Uint8Array, aad: Uint8Array): Uint8Array;
/** AEAD seal writing ciphertext || 16-byte tag directly into `output` (supports in-place). */
export declare function aeadSealInto(key: Uint8Array, counter: bigint, plaintext: Uint8Array, aad: Uint8Array, output: Uint8Array): void;
/** AEAD open verifying the 16-byte tag before returning decrypted plaintext. */
export declare function aeadOpen(key: Uint8Array, counter: bigint, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array;
/**
 * Internal hot-path AEAD open that hands a transient view of the decrypted plaintext
 * to `extract` and immediately scrubs the linear-memory slab in a `finally` block.
 * Callers MUST copy out any retained bytes and MUST NOT invoke re-entrant callbacks
 * inside `extract`.
 */
export declare function aeadOpenExtract<T>(key: Uint8Array, counter: bigint, ciphertext: Uint8Array, aad: Uint8Array, extract: (plaintext: Uint8Array) => T): T;
//# sourceMappingURL=aead.d.ts.map
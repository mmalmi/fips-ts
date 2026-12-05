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
import { AEAD_WASM_AAD_OFF, AEAD_WASM_DATA_OFF, AEAD_WASM_KEY_OFF, AEAD_WASM_MAX_AAD_LEN, AEAD_WASM_MAX_CT_LEN, AEAD_WASM_MAX_PT_LEN, AEAD_WASM_TAG_LEN } from "./aeadWasmBytes.js";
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
interface WasmHostOverride {
    WebAssembly?: typeof WebAssembly | undefined;
    wasmBytes?: Uint8Array;
    forceNoble?: boolean;
}
export declare function getWasmAeadKernel(): WasmAeadKernel | null;
export declare function getActiveAeadBackend(): AeadBackend;
export declare function canUseWasmAead(aadLen: number): boolean;
export { AEAD_WASM_AAD_OFF, AEAD_WASM_DATA_OFF, AEAD_WASM_KEY_OFF, AEAD_WASM_MAX_AAD_LEN, AEAD_WASM_MAX_CT_LEN, AEAD_WASM_MAX_PT_LEN, AEAD_WASM_TAG_LEN, };
/** Internal test hooks — not exported from the public @fips/core entrypoint. */
export declare function _resetAeadBackendForTests(override?: WasmHostOverride | null): void;
export declare function _getWasmLinearMemoryForTests(): Uint8Array | null;
//# sourceMappingURL=aeadWasm.d.ts.map
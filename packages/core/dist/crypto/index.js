import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
export { sha256 };
export { randomBytes } from "@noble/hashes/utils";
export { aeadOpen, aeadSeal, aeadSealInto, getAeadBackend, noiseNonce } from "./aead.js";
export { ReplayWindow } from "./replay.js";
/** HKDF-SHA256 returning `len` bytes. */
export function hkdfDerive(ikm, salt, info, len) {
    return hkdf(sha256, ikm, salt, info, len);
}

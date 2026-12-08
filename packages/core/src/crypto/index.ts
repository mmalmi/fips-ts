import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";

export { sha256 };
export { randomBytes } from "@noble/hashes/utils";
export { aeadOpen, aeadSeal, aeadSealInto, getAeadBackend, noiseNonce, type AeadBackend } from "./aead.js";
export { ReplayWindow } from "./replay.js";

/** HKDF-SHA256 returning `len` bytes. */
export function hkdfDerive(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  len: number,
): Uint8Array {
  return hkdf(sha256, ikm, salt, info, len);
}

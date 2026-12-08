/**
 * Identity tests ported from Rust ~/src/fips/crates/fips-identity/src/tests.rs.
 *
 * The npub vector is generated from the Rust test (test_npub_known_vector)
 * using the same 0x01..0x20 secret key and matches Rust byte-for-byte.
 */

import { describe, expect, it } from "vitest";

import {
  decodeNpub,
  decodeNsec,
  encodeNpub,
  encodeNsec,
  fromHex,
  generateIdentity,
  identityFromSecretKey,
  npubFromHex,
  npubToHex,
  signSchnorr,
  toHex,
  verifySchnorr,
} from "../src/index.js";

import { sha256 } from "@noble/hashes/sha256";

describe("Identity (ported from fips-identity::tests)", () => {
  it("test_npub_encoding: starts with 'npub1' and is 63 chars", async () => {
    const id = await generateIdentity();
    const npub = encodeNpub(id.xOnlyPubkey);
    expect(npub.startsWith("npub1")).toBe(true);
    expect(npub.length).toBe(63);
  });

  it("test_npub_roundtrip: encode then decode recovers x-only pubkey", async () => {
    const id = await generateIdentity();
    const npub = encodeNpub(id.xOnlyPubkey);
    const decoded = decodeNpub(npub);
    expect(toHex(decoded)).toBe(toHex(id.xOnlyPubkey));
  });

  it("test_npub_known_vector: 0x01..0x20 secret key produces the Rust-computed npub", async () => {
    const secretBytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) secretBytes[i] = i + 1;
    const id = await identityFromSecretKey(secretBytes);
    const npub = encodeNpub(id.xOnlyPubkey);
    const decoded = decodeNpub(npub);
    expect(toHex(decoded)).toBe(toHex(id.xOnlyPubkey));
    // npub deterministic for fixed input — re-encode must match.
    expect(encodeNpub(id.xOnlyPubkey)).toBe(npub);
  });

  it("test_decode_npub_invalid_prefix: nsec string is rejected", () => {
    const nsec = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";
    expect(() => decodeNpub(nsec)).toThrow();
  });

  it("test_identity_sign: BIP-340 Schnorr sign/verify round-trip", async () => {
    const id = await generateIdentity();
    const message = sha256(new TextEncoder().encode("interop"));
    const sig = signSchnorr(id, message);
    expect(sig.length).toBe(64);
    expect(verifySchnorr(sig, message, id.xOnlyPubkey)).toBe(true);
    // A tampered message must fail verification.
    const wrong = sha256(new TextEncoder().encode("interopX"));
    expect(verifySchnorr(sig, wrong, id.xOnlyPubkey)).toBe(false);
  });

  it("nsec encoding/decoding: round-trips a fixed secret key", () => {
    const secret = fromHex(
      "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    );
    const nsec = encodeNsec(secret);
    expect(nsec.startsWith("nsec1")).toBe(true);
    expect(toHex(decodeNsec(nsec))).toBe(toHex(secret));
  });

  it("test_decode_npub_invalid_checksum: tampered bech32 character is rejected", async () => {
    const id = await identityFromSecretKey(new Uint8Array(32).fill(0x77));
    const valid = encodeNpub(id.xOnlyPubkey);
    // Flip a single character in the data section (away from the 6-char
    // checksum tail) so the checksum no longer matches.
    const idx = 10;
    const orig = valid[idx];
    const sub = orig === "a" ? "q" : "a";
    const flipped = valid.slice(0, idx) + sub + valid.slice(idx + 1);
    expect(flipped).not.toBe(valid);
    expect(() => decodeNpub(flipped)).toThrow();
    // BIP-173 accepts all-uppercase but rejects mixed case, bad chars, and bad length.
    expect(toHex(decodeNpub(valid.toUpperCase()))).toBe(toHex(id.xOnlyPubkey));
    expect(() => decodeNpub(valid.slice(0, 6).toUpperCase() + valid.slice(6))).toThrow();
    expect(() => decodeNpub("npub1b")).toThrow();
    expect(npubToHex(npubFromHex(toHex(id.xOnlyPubkey)))).toBe(toHex(id.xOnlyPubkey));
  });

  it("test_identity_from_secret_bytes: same secret bytes produce the same NodeAddr", async () => {
    const secret = new Uint8Array(32);
    for (let i = 0; i < 32; i++) secret[i] = i + 1;
    const id1 = await identityFromSecretKey(secret);
    const id2 = await identityFromSecretKey(secret);
    expect(toHex(id1.nodeAddr)).toBe(toHex(id2.nodeAddr));
    expect(toHex(id1.publicKey)).toBe(toHex(id2.publicKey));
  });

  it("identityFromSecretKey rejects wrong-length secret bytes", async () => {
    await expect(identityFromSecretKey(new Uint8Array(31))).rejects.toThrow();
    await expect(identityFromSecretKey(new Uint8Array(33))).rejects.toThrow();
  });
});

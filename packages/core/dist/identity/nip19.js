/**
 * NIP-19 npub / nsec encoding (BIP-173 bech32 of 32-byte x-only pubkey / secret key).
 *
 * Matches Rust `fips-identity::encoding`:
 *   - HRP "npub" for public keys
 *   - HRP "nsec" for secret keys
 *   - data is 32 raw bytes converted to 5-bit groups (no extra prefix bytes)
 */
import { fromHex, toHex } from "../codec/hex.js";
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const MAX_BECH32_LEN = 1023;
export class NpubError extends Error {
}
function polymodStep(chk, v) {
    const top = chk >>> 25;
    let next = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
        if ((top >>> i) & 1)
            next ^= GEN[i];
    }
    return next;
}
function hrpPolymod(hrp) {
    let chk = 1;
    for (let i = 0; i < hrp.length; i++)
        chk = polymodStep(chk, hrp.charCodeAt(i) >>> 5);
    chk = polymodStep(chk, 0);
    for (let i = 0; i < hrp.length; i++)
        chk = polymodStep(chk, hrp.charCodeAt(i) & 31);
    return chk;
}
function convertBits(data, fromBits, toBits, pad) {
    let acc = 0;
    let bits = 0;
    const maxv = (1 << toBits) - 1;
    const out = [];
    for (let i = 0; i < data.length; i++) {
        const v = data[i];
        if (v < 0 || v >>> fromBits !== 0)
            throw new NpubError("invalid bech32 value");
        acc = (acc << fromBits) | v;
        bits += fromBits;
        while (bits >= toBits) {
            bits -= toBits;
            out.push((acc >>> bits) & maxv);
        }
    }
    if (pad) {
        if (bits > 0)
            out.push((acc << (toBits - bits)) & maxv);
    }
    else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
        throw new NpubError("invalid bech32 padding");
    }
    return out;
}
function encodeBytes(hrp, bytes) {
    if (bytes.length !== 32) {
        throw new NpubError(`expected 32-byte payload, got ${bytes.length}`);
    }
    const words = convertBits(bytes, 8, 5, true);
    let chk = hrpPolymod(hrp);
    let out = `${hrp}1`;
    for (const w of words) {
        chk = polymodStep(chk, w);
        out += CHARSET[w];
    }
    for (let i = 0; i < 6; i++)
        chk = polymodStep(chk, 0);
    chk ^= 1;
    for (let i = 0; i < 6; i++)
        out += CHARSET[(chk >>> (5 * (5 - i))) & 31];
    return out;
}
function decodeBytes(expectedHrp, encoded) {
    if (encoded.length < 8 || encoded.length > MAX_BECH32_LEN) {
        throw new NpubError("invalid bech32 length");
    }
    let hasLower = false;
    let hasUpper = false;
    for (let i = 0; i < encoded.length; i++) {
        const c = encoded.charCodeAt(i);
        if (c < 33 || c > 126)
            throw new NpubError("invalid bech32 character");
        if (c >= 97 && c <= 122)
            hasLower = true;
        else if (c >= 65 && c <= 90)
            hasUpper = true;
    }
    if (hasLower && hasUpper)
        throw new NpubError("mixed-case bech32 string");
    const lower = encoded.toLowerCase();
    const sep = lower.lastIndexOf("1");
    if (sep < 1 || sep + 7 > lower.length)
        throw new NpubError("invalid bech32 separator");
    const hrp = lower.slice(0, sep);
    let chk = hrpPolymod(hrp);
    const words = [];
    for (let i = sep + 1; i < lower.length; i++) {
        const v = CHARSET.indexOf(lower[i]);
        if (v === -1)
            throw new NpubError(`invalid bech32 character "${lower[i]}"`);
        chk = polymodStep(chk, v);
        words.push(v);
    }
    if (chk !== 1)
        throw new NpubError("invalid bech32 checksum");
    if (hrp !== expectedHrp) {
        throw new NpubError(`expected HRP "${expectedHrp}", got "${hrp}"`);
    }
    const bytes = convertBits(words.slice(0, -6), 5, 8, false);
    if (bytes.length !== 32) {
        throw new NpubError(`expected 32 bytes, decoded ${bytes.length}`);
    }
    return new Uint8Array(bytes);
}
/** Encode a 32-byte x-only public key as NIP-19 npub. */
export function encodeNpub(xOnlyPubkey) {
    return encodeBytes("npub", xOnlyPubkey);
}
/** Decode an npub to its 32-byte x-only public key. */
export function decodeNpub(npub) {
    return decodeBytes("npub", npub);
}
/** Encode a 32-byte secret key as NIP-19 nsec. */
export function encodeNsec(secretKey) {
    return encodeBytes("nsec", secretKey);
}
/** Decode an nsec to its 32-byte secret key. */
export function decodeNsec(nsec) {
    return decodeBytes("nsec", nsec);
}
/** Convenience: accept x-only as hex or bytes. */
export function npubFromHex(hex) {
    return encodeNpub(fromHex(hex));
}
export function npubToHex(npub) {
    return toHex(decodeNpub(npub));
}

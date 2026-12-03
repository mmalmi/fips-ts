/**
 * Probabilistic-set-membership Bloom filter.
 *
 * Wire-compatible with Rust `~/src/fips/crates/fips-core/src/bloom/filter.rs`.
 * Identical SHA-256 double-hashing: take the first 16 bytes of SHA-256(data)
 * as `h1 || h2` (each 8 bytes little-endian u64) and probe the bit array at
 * `(h1 + k * h2) mod num_bits` for `k ∈ [0, hash_count)`. The byte storage
 * is identical, so `Uint8Array` payloads can be exchanged with Rust nodes
 * 1:1 with a `hashCount` tag alongside.
 */
import { sha256 } from "@noble/hashes/sha256";
import { readU32le, readU64le } from "../codec/binary.js";
import { bytesEqual } from "../codec/hex.js";
export const DEFAULT_FILTER_SIZE_BITS = 8192;
export const DEFAULT_HASH_COUNT = 5;
/** Rust SIZE_CLASS_BYTES: matches v1 fixed sizes [512, 1024, 2048, 4096]. */
export const SIZE_CLASS_BYTES = [512, 1024, 2048, 4096];
export class BloomError extends Error {
}
const BLOOM_BITS = Symbol("bloomBits");
const BLOOM_WORDS = Symbol("bloomWords");
function asU32(bytes) {
    if ((bytes.length & 3) !== 0 || (bytes.byteOffset & 3) !== 0)
        return undefined;
    return new Uint32Array(bytes.buffer, bytes.byteOffset, bytes.length >>> 2);
}
function bytesEqualWordwise(a, b, aw = asU32(a), bw = asU32(b)) {
    if (a.length !== b.length)
        return false;
    if (aw && bw) {
        for (let i = 0; i < aw.length; i++)
            if (aw[i] !== bw[i])
                return false;
        return true;
    }
    return bytesEqual(a, b);
}
export class BloomFilter {
    [BLOOM_BITS];
    [BLOOM_WORDS];
    bits;
    words;
    bitMask;
    numBits;
    hashCount;
    constructor(bits, numBits, hashCount) {
        this.bits = bits;
        this[BLOOM_BITS] = bits;
        this.words = asU32(bits);
        this[BLOOM_WORDS] = this.words;
        this.numBits = numBits;
        this.hashCount = hashCount;
        this.bitMask = (numBits & (numBits - 1)) === 0 && numBits <= 0x4000_0000 ? numBits - 1 : 0;
    }
    /** New empty filter with default parameters (8192 bits, 5 hashes). */
    static empty() {
        return BloomFilter.withParams(DEFAULT_FILTER_SIZE_BITS, DEFAULT_HASH_COUNT);
    }
    static withParams(numBits, hashCount) {
        if (numBits === 0 || numBits % 8 !== 0) {
            throw new BloomError(`numBits must be a positive multiple of 8 (got ${numBits})`);
        }
        if (hashCount <= 0 || hashCount > 0xff) {
            throw new BloomError(`hashCount must be in [1, 255] (got ${hashCount})`);
        }
        return new BloomFilter(new Uint8Array(numBits / 8), numBits, hashCount);
    }
    /** Build a filter from existing wire bytes + the hash_count tag. */
    static fromBytes(bytes, hashCount) {
        if (hashCount <= 0 || hashCount > 0xff) {
            throw new BloomError(`hashCount must be in [1, 255] (got ${hashCount})`);
        }
        if (bytes.length === 0) {
            throw new BloomError("filter bytes must be non-empty");
        }
        return new BloomFilter(new Uint8Array(bytes), bytes.length * 8, hashCount);
    }
    /** Insert raw bytes (e.g. a 16-byte NodeAddr). */
    insertBytes(data) {
        this.probeDigest(sha256(data), true);
    }
    /** Probabilistic membership: false ⇒ definitely absent; true ⇒ probably present. */
    containsBytes(data) {
        return this.probeDigest(sha256(data), false);
    }
    /** Probabilistic membership using a precomputed SHA-256 digest of the key. */
    containsDigest(digest) {
        return this.probeDigest(digest, false);
    }
    /** In-place OR with another same-sized filter. */
    merge(other) {
        if (this.numBits !== other.numBits) {
            throw new BloomError(`filter size mismatch: ${this.numBits} vs ${other.numBits}`);
        }
        if (this.hashCount !== other.hashCount) {
            throw new BloomError(`filter hashCount mismatch: ${this.hashCount} vs ${other.hashCount}`);
        }
        const a = this.words;
        const b = other.words;
        if (a && b) {
            for (let i = 0; i < a.length; i++)
                a[i] |= b[i];
            return;
        }
        for (let i = 0; i < this.bits.length; i++)
            this.bits[i] |= other.bits[i];
    }
    /** Return a fresh copy of this filter. */
    clone() {
        return new BloomFilter(new Uint8Array(this.bits), this.numBits, this.hashCount);
    }
    /** Return a fresh filter = self ∪ other. */
    union(other) {
        const out = this.clone();
        out.merge(other);
        return out;
    }
    equals(other) {
        return this.hashCount === other.hashCount
            && bytesEqualWordwise(this.bits, other.bits, this.words, other.words);
    }
    clear() {
        this.bits.fill(0);
    }
    countOnes() {
        let count = 0;
        const words = this.words;
        if (words) {
            for (let i = 0; i < words.length; i++) {
                let v = words[i];
                if (v === 0)
                    continue;
                v -= (v >>> 1) & 0x55555555;
                v = (v & 0x33333333) + ((v >>> 2) & 0x33333333);
                count += Math.imul((v + (v >>> 4)) & 0x0f0f0f0f, 0x01010101) >>> 24;
            }
            return count;
        }
        for (let i = 0; i < this.bits.length; i++) {
            let b = this.bits[i];
            while (b !== 0) {
                b &= b - 1;
                count++;
            }
        }
        return count;
    }
    fillRatio() {
        return this.countOnes() / this.numBits;
    }
    isEmpty() {
        const words = this.words;
        if (words) {
            for (let i = 0; i < words.length; i++)
                if (words[i] !== 0)
                    return false;
            return true;
        }
        for (let i = 0; i < this.bits.length; i++) {
            if (this.bits[i] !== 0)
                return false;
        }
        return true;
    }
    asBytes() {
        return new Uint8Array(this.bits);
    }
    copyInto(target, offset = 0) {
        target.set(this.bits, offset);
    }
    get numBytes() {
        return this.bits.length;
    }
    /** Rust-compatible: h1 = LE u64 from SHA-256[0..8]; h2 = LE u64 from SHA-256[8..16]. */
    probeDigest(digest, insert) {
        if (this.bitMask !== 0) {
            const mask = this.bitMask;
            let idx = readU32le(digest, 0) & mask;
            const step = readU32le(digest, 8) & mask;
            for (let k = 0; k < this.hashCount; k++) {
                if (insert)
                    this.bits[idx >>> 3] |= 1 << (idx & 7);
                else if ((this.bits[idx >>> 3] & (1 << (idx & 7))) === 0)
                    return false;
                idx = (idx + step) & mask;
            }
            return true;
        }
        let h = readU64le(digest, 0);
        const h2 = readU64le(digest, 8);
        const mod = BigInt(this.numBits);
        for (let k = 0; k < this.hashCount; k++) {
            const idx = Number(h % mod);
            if (insert)
                this.bits[idx >>> 3] |= 1 << (idx & 7);
            else if ((this.bits[idx >>> 3] & (1 << (idx & 7))) === 0)
                return false;
            h = (h + h2) & 0xffffffffffffffffn;
        }
        return true;
    }
    /** Deduplicated bit positions for `data` under this filter's parameters. */
    bitIndices(data) {
        const digest = sha256(data);
        const indices = [];
        if (this.bitMask !== 0) {
            const mask = this.bitMask;
            let idx = readU32le(digest, 0) & mask;
            const step = readU32le(digest, 8) & mask;
            for (let k = 0; k < this.hashCount; k++) {
                if (!indices.includes(idx))
                    indices.push(idx);
                idx = (idx + step) & mask;
            }
            return indices;
        }
        let h = readU64le(digest, 0);
        const h2 = readU64le(digest, 8);
        const mod = BigInt(this.numBits);
        for (let k = 0; k < this.hashCount; k++) {
            const idx = Number(h % mod);
            if (!indices.includes(idx))
                indices.push(idx);
            h = (h + h2) & 0xffffffffffffffffn;
        }
        return indices;
    }
}
/**
 * O(D) split-horizon Bloom aggregator (mirrors Rust `OutgoingBloomAggregate`).
 * Tracks `combined` (bits set by >= 1 source) and `shared` (bits set by >= 2
 * sources) so any single peer's contribution can be excluded in O(1) word ops
 * and unchanged outbound filters can be skipped without allocation.
 */
export class BloomAggregate {
    base;
    combined;
    shared;
    combinedW;
    sharedW;
    numBits;
    hashCount;
    constructor(base) {
        this.base = base;
        this.numBits = base.numBits;
        this.hashCount = base.hashCount;
        this.combined = new Uint8Array(base[BLOOM_BITS]);
        this.shared = new Uint8Array(this.combined.length);
        this.combinedW = asU32(this.combined);
        this.sharedW = asU32(this.shared);
    }
    addFilter(filter) {
        if (filter.numBits !== this.numBits || filter.hashCount !== this.hashCount)
            return;
        const incW = filter[BLOOM_WORDS];
        if (this.combinedW && this.sharedW && incW) {
            for (let i = 0; i < this.combinedW.length; i++) {
                const a = this.combinedW[i];
                const b = incW[i];
                this.sharedW[i] |= a & b;
                this.combinedW[i] = a | b;
            }
            return;
        }
        const inc = filter[BLOOM_BITS];
        for (let i = 0; i < this.combined.length; i++) {
            const a = this.combined[i];
            const b = inc[i];
            this.shared[i] |= a & b;
            this.combined[i] = a | b;
        }
    }
    /** Add a single-identity source (e.g. clientOnly peer) and return its exclusion token. */
    addBytes(data) {
        const indices = this.base.bitIndices(data);
        for (let i = 0; i < indices.length; i++) {
            const idx = indices[i];
            const byte = idx >>> 3;
            const bit = 1 << (idx & 7);
            if ((this.combined[byte] & bit) !== 0)
                this.shared[byte] |= bit;
            else
                this.combined[byte] |= bit;
        }
        return indices;
    }
    /** Zero-allocation check: whether `last` already equals this aggregate excluding `excluded`. */
    matchesExcluding(excluded, last) {
        if (!last || last.numBits !== this.numBits || last.hashCount !== this.hashCount)
            return false;
        const lastBytes = last[BLOOM_BITS];
        const lastW = last[BLOOM_WORDS];
        if (excluded === undefined)
            return bytesEqualWordwise(lastBytes, this.combined, lastW, this.combinedW);
        if (excluded instanceof BloomFilter) {
            if (excluded.numBits !== this.numBits || excluded.hashCount !== this.hashCount) {
                return bytesEqualWordwise(lastBytes, this.combined, lastW, this.combinedW);
            }
            const exclW = excluded[BLOOM_WORDS];
            if (this.combinedW && this.sharedW && lastW && exclW) {
                for (let i = 0; i < lastW.length; i++) {
                    if (((this.combinedW[i] & (~exclW[i] | this.sharedW[i])) >>> 0) !== lastW[i])
                        return false;
                }
                return true;
            }
            const exclBytes = excluded[BLOOM_BITS];
            for (let i = 0; i < lastBytes.length; i++) {
                if ((this.combined[i] & (~exclBytes[i] | this.shared[i]) & 0xff) !== lastBytes[i])
                    return false;
            }
            return true;
        }
        // Single-identity exclusion: temporarily clear unique bits (<= hashCount), compare wordwise, restore.
        const uniqueBytes = [];
        const uniqueBits = [];
        for (let i = 0; i < excluded.length; i++) {
            const idx = excluded[i];
            const byte = idx >>> 3;
            const bit = 1 << (idx & 7);
            if ((this.shared[byte] & bit) === 0) {
                this.combined[byte] ^= bit;
                uniqueBytes.push(byte);
                uniqueBits.push(bit);
            }
        }
        const equal = bytesEqualWordwise(lastBytes, this.combined, lastW, this.combinedW);
        for (let i = 0; i < uniqueBytes.length; i++)
            this.combined[uniqueBytes[i]] ^= uniqueBits[i];
        return equal;
    }
    toFilter() {
        return BloomFilter.fromBytes(this.combined, this.hashCount);
    }
    forPeerExcluding(excluded) {
        const out = new Uint8Array(this.combined);
        if (excluded instanceof BloomFilter) {
            if (excluded.numBits === this.numBits && excluded.hashCount === this.hashCount) {
                const outW = asU32(out);
                const exclW = excluded[BLOOM_WORDS];
                if (outW && this.sharedW && exclW) {
                    for (let i = 0; i < outW.length; i++)
                        outW[i] = outW[i] & (~exclW[i] | this.sharedW[i]);
                }
                else {
                    const exclBytes = excluded[BLOOM_BITS];
                    for (let i = 0; i < out.length; i++)
                        out[i] = out[i] & (~exclBytes[i] | this.shared[i]);
                }
            }
        }
        else if (excluded) {
            for (let i = 0; i < excluded.length; i++) {
                const idx = excluded[i];
                const byte = idx >>> 3;
                const bit = 1 << (idx & 7);
                if ((this.shared[byte] & bit) === 0)
                    out[byte] &= ~bit;
            }
        }
        return BloomFilter.fromBytes(out, this.hashCount);
    }
}
//# sourceMappingURL=index.js.map
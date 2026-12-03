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
export declare const DEFAULT_FILTER_SIZE_BITS = 8192;
export declare const DEFAULT_HASH_COUNT = 5;
/** Rust SIZE_CLASS_BYTES: matches v1 fixed sizes [512, 1024, 2048, 4096]. */
export declare const SIZE_CLASS_BYTES: readonly [512, 1024, 2048, 4096];
export declare class BloomError extends Error {
}
declare const BLOOM_BITS: unique symbol;
declare const BLOOM_WORDS: unique symbol;
export declare class BloomFilter {
    readonly [BLOOM_BITS]: Uint8Array;
    readonly [BLOOM_WORDS]: Uint32Array | undefined;
    private readonly bits;
    private readonly words;
    private readonly bitMask;
    readonly numBits: number;
    readonly hashCount: number;
    private constructor();
    /** New empty filter with default parameters (8192 bits, 5 hashes). */
    static empty(): BloomFilter;
    static withParams(numBits: number, hashCount: number): BloomFilter;
    /** Build a filter from existing wire bytes + the hash_count tag. */
    static fromBytes(bytes: Uint8Array, hashCount: number): BloomFilter;
    /** Insert raw bytes (e.g. a 16-byte NodeAddr). */
    insertBytes(data: Uint8Array): void;
    /** Probabilistic membership: false ⇒ definitely absent; true ⇒ probably present. */
    containsBytes(data: Uint8Array): boolean;
    /** Probabilistic membership using a precomputed SHA-256 digest of the key. */
    containsDigest(digest: Uint8Array): boolean;
    /** In-place OR with another same-sized filter. */
    merge(other: BloomFilter): void;
    /** Return a fresh copy of this filter. */
    clone(): BloomFilter;
    /** Return a fresh filter = self ∪ other. */
    union(other: BloomFilter): BloomFilter;
    equals(other: BloomFilter): boolean;
    clear(): void;
    countOnes(): number;
    fillRatio(): number;
    isEmpty(): boolean;
    asBytes(): Uint8Array;
    copyInto(target: Uint8Array, offset?: number): void;
    get numBytes(): number;
    /** Rust-compatible: h1 = LE u64 from SHA-256[0..8]; h2 = LE u64 from SHA-256[8..16]. */
    private probeDigest;
    /** Deduplicated bit positions for `data` under this filter's parameters. */
    bitIndices(data: Uint8Array): number[];
}
export type BloomExclusion = BloomFilter | readonly number[];
/**
 * O(D) split-horizon Bloom aggregator (mirrors Rust `OutgoingBloomAggregate`).
 * Tracks `combined` (bits set by >= 1 source) and `shared` (bits set by >= 2
 * sources) so any single peer's contribution can be excluded in O(1) word ops
 * and unchanged outbound filters can be skipped without allocation.
 */
export declare class BloomAggregate {
    private readonly base;
    private readonly combined;
    private readonly shared;
    private readonly combinedW;
    private readonly sharedW;
    readonly numBits: number;
    readonly hashCount: number;
    constructor(base: BloomFilter);
    addFilter(filter: BloomFilter): void;
    /** Add a single-identity source (e.g. clientOnly peer) and return its exclusion token. */
    addBytes(data: Uint8Array): number[];
    /** Zero-allocation check: whether `last` already equals this aggregate excluding `excluded`. */
    matchesExcluding(excluded: BloomExclusion | undefined, last: BloomFilter | undefined): boolean;
    toFilter(): BloomFilter;
    forPeerExcluding(excluded: BloomExclusion | undefined): BloomFilter;
}
export {};
//# sourceMappingURL=index.d.ts.map
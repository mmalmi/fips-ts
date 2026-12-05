/*
 * Freestanding WASM SIMD128 RFC 8439 ChaCha20-Poly1305 AEAD kernel for @fips/core.
 *
 * Build reproducibly via:
 *   node scripts/build-aead-wasm.mjs
 *
 * Architecture:
 * - 4-block vertical SIMD128 ChaCha20 (interleaved 4-column ARX with i8x16.shuffle
 *   for 16-bit and 8-bit rotations), fusing block 0 (Poly1305 one-time key) into
 *   the first 4-block batch during seal.
 * - 4-block delayed-reduction radix-2^26 scalar i64 Poly1305 (one carry chain per
 *   64 bytes; computes m1*r^3 + m2*r^2 + m3*r independent of accumulator carry).
 * - Zero external imports, zero dynamic allocation, fixed 3-page (192 KiB) slab.
 *
 * Security properties:
 * - Constant-time ChaCha20 and Poly1305 (branchless final reduction mod 2^130-5;
 *   all branches depend solely on public lengths).
 * - Constant-time 16-byte tag verification BEFORE decryption in aead_open, so
 *   unauthenticated plaintext is never computed or exposed.
 * - Volatile secret scrubbing of key, one-time Poly1305 key, keystream scratch,
 *   and Poly1305 state before returning.
 */

#include <stdint.h>
#include <wasm_simd128.h>

/*
 * Fixed linear memory slab layout (3 WASM pages = 196,608 bytes):
 *   0x00000 .. 0x00FFF : WASM C stack (4,096 B, grows down from 0x1000)
 *   0x01000 .. 0x0101F : key (32 B)
 *   0x01040 .. 0x1103F : AAD buffer (65,536 B)
 *   0x11040 .. 0x2104F : Data buffer (65,552 B: up to 65,535 B plaintext + 16 B tag)
 */
#define KEY_OFF  0x01000u
#define AAD_OFF  0x01040u
#define DATA_OFF 0x11040u

#define MAX_AAD_LEN 65536u
#define MAX_PT_LEN  65535u
#define TAG_LEN     16u
#define MAX_CT_LEN  (MAX_PT_LEN + TAG_LEN)

static inline uint32_t load_u32_le(const uint8_t *p) {
    uint32_t v;
    __builtin_memcpy(&v, p, 4);
    return v;
}

static inline void store_u32_le(uint8_t *p, uint32_t v) {
    __builtin_memcpy(p, &v, 4);
}

static inline void store_u64_le(uint8_t *p, uint64_t v) {
    __builtin_memcpy(p, &v, 8);
}

/* Volatile memory barrier prevents dead-store elimination of secret scrubbing. */
static inline void secure_zero(void *p, uint32_t len) {
    if (len == 0) return;
    __builtin_memset(p, 0, len);
    __asm__ volatile("" : : "r"(p) : "memory");
}

/* Constant-time 16-byte tag comparison; returns 0 iff equal. */
static __attribute__((noinline)) uint32_t ct_diff16(const uint8_t *a, const uint8_t *b) {
    v128_t diff = wasm_v128_xor(wasm_v128_load(a), wasm_v128_load(b));
    __asm__ volatile("" : "+r"(diff));
    return (uint32_t)wasm_v128_any_true(diff);
}

/* =========================== ChaCha20 SIMD128 =========================== */

static inline v128_t rotl16_u32x4(v128_t x) {
    return wasm_i8x16_shuffle(x, x, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
}

static inline v128_t rotl8_u32x4(v128_t x) {
    return wasm_i8x16_shuffle(x, x, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
}

static inline v128_t rotl12_u32x4(v128_t x) {
    return wasm_v128_or(wasm_i32x4_shl(x, 12), wasm_u32x4_shr(x, 20));
}

static inline v128_t rotl7_u32x4(v128_t x) {
    return wasm_v128_or(wasm_i32x4_shl(x, 7), wasm_u32x4_shr(x, 25));
}

#define QROUND_1(a, b, c, d)                     \
    do {                                         \
        a = wasm_i32x4_add(a, b);                \
        d = rotl16_u32x4(wasm_v128_xor(d, a));   \
        c = wasm_i32x4_add(c, d);                \
        b = rotl12_u32x4(wasm_v128_xor(b, c));   \
        a = wasm_i32x4_add(a, b);                \
        d = rotl8_u32x4(wasm_v128_xor(d, a));    \
        c = wasm_i32x4_add(c, d);                \
        b = rotl7_u32x4(wasm_v128_xor(b, c));    \
    } while (0)

#define QROUND_4(a0,a1,a2,a3, b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3)                    \
    do {                                                                                \
        a0 = wasm_i32x4_add(a0, b0); a1 = wasm_i32x4_add(a1, b1);                       \
        a2 = wasm_i32x4_add(a2, b2); a3 = wasm_i32x4_add(a3, b3);                       \
        d0 = rotl16_u32x4(wasm_v128_xor(d0, a0)); d1 = rotl16_u32x4(wasm_v128_xor(d1, a1)); \
        d2 = rotl16_u32x4(wasm_v128_xor(d2, a2)); d3 = rotl16_u32x4(wasm_v128_xor(d3, a3)); \
        c0 = wasm_i32x4_add(c0, d0); c1 = wasm_i32x4_add(c1, d1);                       \
        c2 = wasm_i32x4_add(c2, d2); c3 = wasm_i32x4_add(c3, d3);                       \
        b0 = rotl12_u32x4(wasm_v128_xor(b0, c0)); b1 = rotl12_u32x4(wasm_v128_xor(b1, c1)); \
        b2 = rotl12_u32x4(wasm_v128_xor(b2, c2)); b3 = rotl12_u32x4(wasm_v128_xor(b3, c3)); \
        a0 = wasm_i32x4_add(a0, b0); a1 = wasm_i32x4_add(a1, b1);                       \
        a2 = wasm_i32x4_add(a2, b2); a3 = wasm_i32x4_add(a3, b3);                       \
        d0 = rotl8_u32x4(wasm_v128_xor(d0, a0)); d1 = rotl8_u32x4(wasm_v128_xor(d1, a1)); \
        d2 = rotl8_u32x4(wasm_v128_xor(d2, a2)); d3 = rotl8_u32x4(wasm_v128_xor(d3, a3)); \
        c0 = wasm_i32x4_add(c0, d0); c1 = wasm_i32x4_add(c1, d1);                       \
        c2 = wasm_i32x4_add(c2, d2); c3 = wasm_i32x4_add(c3, d3);                       \
        b0 = rotl7_u32x4(wasm_v128_xor(b0, c0)); b1 = rotl7_u32x4(wasm_v128_xor(b1, c1)); \
        b2 = rotl7_u32x4(wasm_v128_xor(b2, c2)); b3 = rotl7_u32x4(wasm_v128_xor(b3, c3)); \
    } while (0)

static __attribute__((noinline)) void chacha20_block1(
    const uint8_t *key,
    uint32_t counter, uint32_t n0, uint32_t n1, uint32_t n2,
    uint8_t out[64]
) {
    const v128_t s0 = wasm_u32x4_const(0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u);
    const v128_t s1 = wasm_v128_load(key);
    const v128_t s2 = wasm_v128_load(key + 16);
    const v128_t s3 = wasm_u32x4_make(counter, n0, n1, n2);
    v128_t r0 = s0, r1 = s1, r2 = s2, r3 = s3;

    #pragma clang loop unroll(disable)
    for (int i = 0; i < 10; i++) {
        QROUND_1(r0, r1, r2, r3);
        r1 = wasm_i32x4_shuffle(r1, r1, 1, 2, 3, 0);
        r2 = wasm_i32x4_shuffle(r2, r2, 2, 3, 0, 1);
        r3 = wasm_i32x4_shuffle(r3, r3, 3, 0, 1, 2);

        QROUND_1(r0, r1, r2, r3);
        r1 = wasm_i32x4_shuffle(r1, r1, 3, 0, 1, 2);
        r2 = wasm_i32x4_shuffle(r2, r2, 2, 3, 0, 1);
        r3 = wasm_i32x4_shuffle(r3, r3, 1, 2, 3, 0);
    }

    wasm_v128_store(out + 0,  wasm_i32x4_add(r0, s0));
    wasm_v128_store(out + 16, wasm_i32x4_add(r1, s1));
    wasm_v128_store(out + 32, wasm_i32x4_add(r2, s2));
    wasm_v128_store(out + 48, wasm_i32x4_add(r3, s3));
}

static inline void transpose_quarter(
    v128_t a, v128_t b, v128_t c, v128_t d,
    v128_t *o0, v128_t *o1, v128_t *o2, v128_t *o3
) {
    v128_t t0 = wasm_i32x4_shuffle(a, b, 0, 4, 1, 5);
    v128_t t1 = wasm_i32x4_shuffle(a, b, 2, 6, 3, 7);
    v128_t t2 = wasm_i32x4_shuffle(c, d, 0, 4, 1, 5);
    v128_t t3 = wasm_i32x4_shuffle(c, d, 2, 6, 3, 7);
    *o0 = wasm_i64x2_shuffle(t0, t2, 0, 2);
    *o1 = wasm_i64x2_shuffle(t0, t2, 1, 3);
    *o2 = wasm_i64x2_shuffle(t1, t3, 0, 2);
    *o3 = wasm_i64x2_shuffle(t1, t3, 1, 3);
}

static __attribute__((noinline)) void xor_slice(uint8_t *dst, const uint8_t *ks, uint32_t len) {
    uint32_t j = 0;
    #pragma clang loop unroll(disable)
    for (; j + 16 <= len; j += 16) {
        wasm_v128_store(dst + j, wasm_v128_xor(wasm_v128_load(dst + j), wasm_v128_load(ks + j)));
    }
    #pragma clang loop unroll(disable) vectorize(disable)
    for (; j < len; j++) {
        dst[j] ^= ks[j];
    }
}

static __attribute__((noinline)) void chacha20_xor_inplace(
    const uint8_t *key,
    uint32_t n0, uint32_t n1, uint32_t n2,
    uint32_t counter,
    uint8_t *data, uint32_t len,
    uint8_t *otk_out
) {
    if (len == 0) {
        if (otk_out) {
            uint8_t blk[64];
            chacha20_block1(key, 0u, n0, n1, n2, blk);
            wasm_v128_store(otk_out, wasm_v128_load(blk));
            wasm_v128_store(otk_out + 16, wasm_v128_load(blk + 16));
            secure_zero(blk, 64);
        }
        return;
    }

    if (len <= 64 && !otk_out) {
        uint8_t blk[64];
        chacha20_block1(key, counter, n0, n1, n2, blk);
        xor_slice(data, blk, len);
        secure_zero(blk, 64);
        return;
    }

    const v128_t c0 = wasm_u32x4_const_splat(0x61707865u);
    const v128_t c1 = wasm_u32x4_const_splat(0x3320646eu);
    const v128_t c2 = wasm_u32x4_const_splat(0x79622d32u);
    const v128_t c3 = wasm_u32x4_const_splat(0x6b206574u);
    const v128_t k0 = wasm_v128_load32_splat(key + 0);
    const v128_t k1 = wasm_v128_load32_splat(key + 4);
    const v128_t k2 = wasm_v128_load32_splat(key + 8);
    const v128_t k3 = wasm_v128_load32_splat(key + 12);
    const v128_t k4 = wasm_v128_load32_splat(key + 16);
    const v128_t k5 = wasm_v128_load32_splat(key + 20);
    const v128_t k6 = wasm_v128_load32_splat(key + 24);
    const v128_t k7 = wasm_v128_load32_splat(key + 28);
    const v128_t vn0 = wasm_u32x4_splat(n0);
    const v128_t vn1 = wasm_u32x4_splat(n1);
    const v128_t vn2 = wasm_u32x4_splat(n2);
    const v128_t vfour = wasm_u32x4_const_splat(4u);

    uint32_t offset = 0;
    uint32_t ctr = otk_out ? 0u : counter;
    v128_t vctr = wasm_u32x4_make(ctr, ctr + 1u, ctr + 2u, ctr + 3u);
    int emit_otk = (otk_out != (uint8_t *)0);

    while (offset < len) {
        uint32_t rem = len - offset;
        if (!emit_otk && rem <= 64) {
            uint8_t blk[64];
            chacha20_block1(key, ctr, n0, n1, n2, blk);
            xor_slice(data + offset, blk, rem);
            secure_zero(blk, 64);
            return;
        }

        v128_t x0 = c0, x1 = c1, x2 = c2, x3 = c3;
        v128_t x4 = k0, x5 = k1, x6 = k2, x7 = k3;
        v128_t x8 = k4, x9 = k5, x10 = k6, x11 = k7;
        v128_t x12 = vctr, x13 = vn0, x14 = vn1, x15 = vn2;

        #pragma clang loop unroll(disable)
        for (int i = 0; i < 10; i++) {
            QROUND_4(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
            QROUND_4(x0, x1, x2, x3, x5, x6, x7, x4, x10, x11, x8, x9, x15, x12, x13, x14);
        }

        x0  = wasm_i32x4_add(x0,  c0);   x1  = wasm_i32x4_add(x1,  c1);
        x2  = wasm_i32x4_add(x2,  c2);   x3  = wasm_i32x4_add(x3,  c3);
        x4  = wasm_i32x4_add(x4,  k0);   x5  = wasm_i32x4_add(x5,  k1);
        x6  = wasm_i32x4_add(x6,  k2);   x7  = wasm_i32x4_add(x7,  k3);
        x8  = wasm_i32x4_add(x8,  k4);   x9  = wasm_i32x4_add(x9,  k5);
        x10 = wasm_i32x4_add(x10, k6);   x11 = wasm_i32x4_add(x11, k7);
        x12 = wasm_i32x4_add(x12, vctr); x13 = wasm_i32x4_add(x13, vn0);
        x14 = wasm_i32x4_add(x14, vn1);  x15 = wasm_i32x4_add(x15, vn2);

        v128_t b0q0, b1q0, b2q0, b3q0;
        v128_t b0q1, b1q1, b2q1, b3q1;
        v128_t b0q2, b1q2, b2q2, b3q2;
        v128_t b0q3, b1q3, b2q3, b3q3;
        transpose_quarter(x0,  x1,  x2,  x3,  &b0q0, &b1q0, &b2q0, &b3q0);
        transpose_quarter(x4,  x5,  x6,  x7,  &b0q1, &b1q1, &b2q1, &b3q1);
        transpose_quarter(x8,  x9,  x10, x11, &b0q2, &b1q2, &b2q2, &b3q2);
        transpose_quarter(x12, x13, x14, x15, &b0q3, &b1q3, &b2q3, &b3q3);

        uint8_t *p = data + offset;
        if (!emit_otk && rem >= 256) {
            wasm_v128_store(p + 0,   wasm_v128_xor(wasm_v128_load(p + 0),   b0q0));
            wasm_v128_store(p + 16,  wasm_v128_xor(wasm_v128_load(p + 16),  b0q1));
            wasm_v128_store(p + 32,  wasm_v128_xor(wasm_v128_load(p + 32),  b0q2));
            wasm_v128_store(p + 48,  wasm_v128_xor(wasm_v128_load(p + 48),  b0q3));
            wasm_v128_store(p + 64,  wasm_v128_xor(wasm_v128_load(p + 64),  b1q0));
            wasm_v128_store(p + 80,  wasm_v128_xor(wasm_v128_load(p + 80),  b1q1));
            wasm_v128_store(p + 96,  wasm_v128_xor(wasm_v128_load(p + 96),  b1q2));
            wasm_v128_store(p + 112, wasm_v128_xor(wasm_v128_load(p + 112), b1q3));
            wasm_v128_store(p + 128, wasm_v128_xor(wasm_v128_load(p + 128), b2q0));
            wasm_v128_store(p + 144, wasm_v128_xor(wasm_v128_load(p + 144), b2q1));
            wasm_v128_store(p + 160, wasm_v128_xor(wasm_v128_load(p + 160), b2q2));
            wasm_v128_store(p + 176, wasm_v128_xor(wasm_v128_load(p + 176), b2q3));
            wasm_v128_store(p + 192, wasm_v128_xor(wasm_v128_load(p + 192), b3q0));
            wasm_v128_store(p + 208, wasm_v128_xor(wasm_v128_load(p + 208), b3q1));
            wasm_v128_store(p + 224, wasm_v128_xor(wasm_v128_load(p + 224), b3q2));
            wasm_v128_store(p + 240, wasm_v128_xor(wasm_v128_load(p + 240), b3q3));
            offset += 256;
        } else if (emit_otk && rem >= 192) {
            wasm_v128_store(otk_out,      b0q0);
            wasm_v128_store(otk_out + 16, b0q1);
            emit_otk = 0;
            wasm_v128_store(p + 0,   wasm_v128_xor(wasm_v128_load(p + 0),   b1q0));
            wasm_v128_store(p + 16,  wasm_v128_xor(wasm_v128_load(p + 16),  b1q1));
            wasm_v128_store(p + 32,  wasm_v128_xor(wasm_v128_load(p + 32),  b1q2));
            wasm_v128_store(p + 48,  wasm_v128_xor(wasm_v128_load(p + 48),  b1q3));
            wasm_v128_store(p + 64,  wasm_v128_xor(wasm_v128_load(p + 64),  b2q0));
            wasm_v128_store(p + 80,  wasm_v128_xor(wasm_v128_load(p + 80),  b2q1));
            wasm_v128_store(p + 96,  wasm_v128_xor(wasm_v128_load(p + 96),  b2q2));
            wasm_v128_store(p + 112, wasm_v128_xor(wasm_v128_load(p + 112), b2q3));
            wasm_v128_store(p + 128, wasm_v128_xor(wasm_v128_load(p + 128), b3q0));
            wasm_v128_store(p + 144, wasm_v128_xor(wasm_v128_load(p + 144), b3q1));
            wasm_v128_store(p + 160, wasm_v128_xor(wasm_v128_load(p + 160), b3q2));
            wasm_v128_store(p + 176, wasm_v128_xor(wasm_v128_load(p + 176), b3q3));
            offset += 192;
        } else {
            uint8_t ks[256];
            if (emit_otk) {
                wasm_v128_store(otk_out,      b0q0);
                wasm_v128_store(otk_out + 16, b0q1);
                wasm_v128_store(ks + 0,   b1q0); wasm_v128_store(ks + 16,  b1q1);
                wasm_v128_store(ks + 32,  b1q2); wasm_v128_store(ks + 48,  b1q3);
                wasm_v128_store(ks + 64,  b2q0); wasm_v128_store(ks + 80,  b2q1);
                wasm_v128_store(ks + 96,  b2q2); wasm_v128_store(ks + 112, b2q3);
                wasm_v128_store(ks + 128, b3q0); wasm_v128_store(ks + 144, b3q1);
                wasm_v128_store(ks + 160, b3q2); wasm_v128_store(ks + 176, b3q3);
                xor_slice(p, ks, rem);
                secure_zero(ks, 192);
                return;
            }
            wasm_v128_store(ks + 0,   b0q0); wasm_v128_store(ks + 16,  b0q1);
            wasm_v128_store(ks + 32,  b0q2); wasm_v128_store(ks + 48,  b0q3);
            wasm_v128_store(ks + 64,  b1q0); wasm_v128_store(ks + 80,  b1q1);
            wasm_v128_store(ks + 96,  b1q2); wasm_v128_store(ks + 112, b1q3);
            wasm_v128_store(ks + 128, b2q0); wasm_v128_store(ks + 144, b2q1);
            wasm_v128_store(ks + 160, b2q2); wasm_v128_store(ks + 176, b2q3);
            wasm_v128_store(ks + 192, b3q0); wasm_v128_store(ks + 208, b3q1);
            wasm_v128_store(ks + 224, b3q2); wasm_v128_store(ks + 240, b3q3);
            xor_slice(p, ks, rem);
            secure_zero(ks, 256);
            return;
        }

        ctr += 4u;
        vctr = wasm_i32x4_add(vctr, vfour);
    }
}

/* ==================== Poly1305 Radix-2^26 (4-Block Delayed Scalar i64) ==================== */

typedef struct {
    uint32_t h0, h1, h2, h3, h4;
    uint32_t r0, r1, r2, r3, r4;
    uint32_t s1, s2, s3, s4;
    uint32_t pad0, pad1, pad2, pad3;
    uint32_t has_powers;
    uint32_t r2_0, r2_1, r2_2, r2_3, r2_4, s2_1, s2_2, s2_3, s2_4;
    uint32_t r3_0, r3_1, r3_2, r3_3, r3_4, s3_1, s3_2, s3_3, s3_4;
    uint32_t r4_0, r4_1, r4_2, r4_3, r4_4, s4_1, s4_2, s4_3, s4_4;
} poly1305_state;

typedef struct {
    uint32_t l0, l1, l2, l3, l4;
} poly_limbs;

static inline void poly_mul_reg(
    uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4,
    uint32_t b0, uint32_t b1, uint32_t b2, uint32_t b3, uint32_t b4,
    uint32_t sb1, uint32_t sb2, uint32_t sb3, uint32_t sb4,
    uint32_t *o0, uint32_t *o1, uint32_t *o2, uint32_t *o3, uint32_t *o4
) {
    uint64_t d0 = (uint64_t)a0*b0 + (uint64_t)a1*sb4 + (uint64_t)a2*sb3 + (uint64_t)a3*sb2 + (uint64_t)a4*sb1;
    uint64_t d1 = (uint64_t)a0*b1 + (uint64_t)a1*b0  + (uint64_t)a2*sb4 + (uint64_t)a3*sb3 + (uint64_t)a4*sb2;
    uint64_t d2 = (uint64_t)a0*b2 + (uint64_t)a1*b1  + (uint64_t)a2*b0  + (uint64_t)a3*sb4 + (uint64_t)a4*sb3;
    uint64_t d3 = (uint64_t)a0*b3 + (uint64_t)a1*b2  + (uint64_t)a2*b1  + (uint64_t)a3*b0  + (uint64_t)a4*sb4;
    uint64_t d4 = (uint64_t)a0*b4 + (uint64_t)a1*b3  + (uint64_t)a2*b2  + (uint64_t)a3*b1  + (uint64_t)a4*b0;

    uint64_t c;
    c = d0 >> 26; uint32_t h0 = (uint32_t)d0 & 0x3ffffffu; d1 += c;
    c = d1 >> 26; uint32_t h1 = (uint32_t)d1 & 0x3ffffffu; d2 += c;
    c = d2 >> 26; uint32_t h2 = (uint32_t)d2 & 0x3ffffffu; d3 += c;
    c = d3 >> 26; uint32_t h3 = (uint32_t)d3 & 0x3ffffffu; d4 += c;
    c = d4 >> 26; uint32_t h4 = (uint32_t)d4 & 0x3ffffffu;
    uint64_t t0 = (uint64_t)h0 + c * 5u;
    h0 = (uint32_t)t0 & 0x3ffffffu;
    h1 += (uint32_t)(t0 >> 26);

    *o0 = h0; *o1 = h1; *o2 = h2; *o3 = h3; *o4 = h4;
}

static __attribute__((noinline)) void poly_mul_norm(
    const poly_limbs *a, const poly_limbs *b, poly_limbs *out
) {
    uint32_t h0, h1, h2, h3, h4;
    poly_mul_reg(
        a->l0, a->l1, a->l2, a->l3, a->l4,
        b->l0, b->l1, b->l2, b->l3, b->l4,
        b->l1 * 5u, b->l2 * 5u, b->l3 * 5u, b->l4 * 5u,
        &h0, &h1, &h2, &h3, &h4
    );
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;
    out->l0 = h0; out->l1 = h1; out->l2 = h2; out->l3 = h3; out->l4 = h4;
}

static inline void poly_init(poly1305_state *st, const uint8_t otk[32]) {
    st->h0 = 0; st->h1 = 0; st->h2 = 0; st->h3 = 0; st->h4 = 0;
    st->r0 = (load_u32_le(otk + 0)) & 0x3ffffffu;
    st->r1 = (load_u32_le(otk + 3) >> 2) & 0x3ffff03u;
    st->r2 = (load_u32_le(otk + 6) >> 4) & 0x3ffc0ffu;
    st->r3 = (load_u32_le(otk + 9) >> 6) & 0x3f03fffu;
    st->r4 = (load_u32_le(otk + 12) >> 8) & 0x00fffffu;
    st->s1 = st->r1 * 5u;
    st->s2 = st->r2 * 5u;
    st->s3 = st->r3 * 5u;
    st->s4 = st->r4 * 5u;
    st->pad0 = load_u32_le(otk + 16);
    st->pad1 = load_u32_le(otk + 20);
    st->pad2 = load_u32_le(otk + 24);
    st->pad3 = load_u32_le(otk + 28);
    st->has_powers = 0;
}

static __attribute__((noinline)) void poly_ensure_powers(poly1305_state *st) {
    if (st->has_powers) return;
    poly_limbs r1 = { st->r0, st->r1, st->r2, st->r3, st->r4 };
    poly_limbs r2, r3, r4;
    poly_mul_norm(&r1, &r1, &r2);
    poly_mul_norm(&r2, &r1, &r3);
    poly_mul_norm(&r2, &r2, &r4);

    st->r2_0 = r2.l0; st->r2_1 = r2.l1; st->r2_2 = r2.l2; st->r2_3 = r2.l3; st->r2_4 = r2.l4;
    st->s2_1 = r2.l1 * 5u; st->s2_2 = r2.l2 * 5u; st->s2_3 = r2.l3 * 5u; st->s2_4 = r2.l4 * 5u;

    st->r3_0 = r3.l0; st->r3_1 = r3.l1; st->r3_2 = r3.l2; st->r3_3 = r3.l3; st->r3_4 = r3.l4;
    st->s3_1 = r3.l1 * 5u; st->s3_2 = r3.l2 * 5u; st->s3_3 = r3.l3 * 5u; st->s3_4 = r3.l4 * 5u;

    st->r4_0 = r4.l0; st->r4_1 = r4.l1; st->r4_2 = r4.l2; st->r4_3 = r4.l3; st->r4_4 = r4.l4;
    st->s4_1 = r4.l1 * 5u; st->s4_2 = r4.l2 * 5u; st->s4_3 = r4.l3 * 5u; st->s4_4 = r4.l4 * 5u;

    st->has_powers = 1;
}

static __attribute__((noinline)) void poly_block_scalar(poly1305_state *st, const uint8_t *m) {
    uint32_t h0 = st->h0 + ((load_u32_le(m + 0)) & 0x3ffffffu);
    uint32_t h1 = st->h1 + ((load_u32_le(m + 3) >> 2) & 0x3ffffffu);
    uint32_t h2 = st->h2 + ((load_u32_le(m + 6) >> 4) & 0x3ffffffu);
    uint32_t h3 = st->h3 + ((load_u32_le(m + 9) >> 6) & 0x3ffffffu);
    uint32_t h4 = st->h4 + ((load_u32_le(m + 12) >> 8) | (1u << 24));
    poly_mul_reg(
        h0, h1, h2, h3, h4,
        st->r0, st->r1, st->r2, st->r3, st->r4,
        st->s1, st->s2, st->s3, st->s4,
        &st->h0, &st->h1, &st->h2, &st->h3, &st->h4
    );
}

static __attribute__((noinline)) void poly_update_padded(
    poly1305_state *st, const uint8_t *data, uint32_t len
) {
    uint32_t offset = 0;

    if (len >= 128) {
        poly_ensure_powers(st);
        const uint32_t r0 = st->r0, r1 = st->r1, r2 = st->r2, r3 = st->r3, r4 = st->r4;
        const uint32_t s1 = st->s1, s2 = st->s2, s3 = st->s3, s4 = st->s4;
        const uint32_t q0 = st->r2_0, q1 = st->r2_1, q2 = st->r2_2, q3 = st->r2_3, q4 = st->r2_4;
        const uint32_t sq1 = st->s2_1, sq2 = st->s2_2, sq3 = st->s2_3, sq4 = st->s2_4;
        const uint32_t t0 = st->r3_0, t1 = st->r3_1, t2 = st->r3_2, t3 = st->r3_3, t4 = st->r3_4;
        const uint32_t st1 = st->s3_1, st2 = st->s3_2, st3 = st->s3_3, st4 = st->s3_4;
        const uint32_t f0 = st->r4_0, f1 = st->r4_1, f2 = st->r4_2, f3 = st->r4_3, f4 = st->r4_4;
        const uint32_t sf1 = st->s4_1, sf2 = st->s4_2, sf3 = st->s4_3, sf4 = st->s4_4;

        uint32_t h0 = st->h0, h1 = st->h1, h2 = st->h2, h3 = st->h3, h4 = st->h4;

        #pragma clang loop unroll(disable)
        while (offset + 64 <= len) {
            const uint8_t *m0 = data + offset;
            const uint8_t *m1 = m0 + 16;
            const uint8_t *m2 = m0 + 32;
            const uint8_t *m3 = m0 + 48;

            /* Compute m1*r^3 + m2*r^2 + m3*r first to hide prior iteration's carry latency. */
            uint32_t b0 = load_u32_le(m1) & 0x3ffffffu;
            uint32_t b1 = (load_u32_le(m1 + 3) >> 2) & 0x3ffffffu;
            uint32_t b2 = (load_u32_le(m1 + 6) >> 4) & 0x3ffffffu;
            uint32_t b3 = (load_u32_le(m1 + 9) >> 6) & 0x3ffffffu;
            uint32_t b4 = (load_u32_le(m1 + 12) >> 8) | (1u << 24);

            uint64_t d0 = (uint64_t)b0*t0 + (uint64_t)b1*st4 + (uint64_t)b2*st3 + (uint64_t)b3*st2 + (uint64_t)b4*st1;
            uint64_t d1 = (uint64_t)b0*t1 + (uint64_t)b1*t0  + (uint64_t)b2*st4 + (uint64_t)b3*st3 + (uint64_t)b4*st2;
            uint64_t d2 = (uint64_t)b0*t2 + (uint64_t)b1*t1  + (uint64_t)b2*t0  + (uint64_t)b3*st4 + (uint64_t)b4*st3;
            uint64_t d3 = (uint64_t)b0*t3 + (uint64_t)b1*t2  + (uint64_t)b2*t1  + (uint64_t)b3*t0  + (uint64_t)b4*st4;
            uint64_t d4 = (uint64_t)b0*t4 + (uint64_t)b1*t3  + (uint64_t)b2*t2  + (uint64_t)b3*t1  + (uint64_t)b4*t0;

            b0 = load_u32_le(m2) & 0x3ffffffu;
            b1 = (load_u32_le(m2 + 3) >> 2) & 0x3ffffffu;
            b2 = (load_u32_le(m2 + 6) >> 4) & 0x3ffffffu;
            b3 = (load_u32_le(m2 + 9) >> 6) & 0x3ffffffu;
            b4 = (load_u32_le(m2 + 12) >> 8) | (1u << 24);

            d0 += (uint64_t)b0*q0 + (uint64_t)b1*sq4 + (uint64_t)b2*sq3 + (uint64_t)b3*sq2 + (uint64_t)b4*sq1;
            d1 += (uint64_t)b0*q1 + (uint64_t)b1*q0  + (uint64_t)b2*sq4 + (uint64_t)b3*sq3 + (uint64_t)b4*sq2;
            d2 += (uint64_t)b0*q2 + (uint64_t)b1*q1  + (uint64_t)b2*q0  + (uint64_t)b3*sq4 + (uint64_t)b4*sq3;
            d3 += (uint64_t)b0*q3 + (uint64_t)b1*q2  + (uint64_t)b2*q1  + (uint64_t)b3*q0  + (uint64_t)b4*sq4;
            d4 += (uint64_t)b0*q4 + (uint64_t)b1*q3  + (uint64_t)b2*q2  + (uint64_t)b3*q1  + (uint64_t)b4*q0;

            b0 = load_u32_le(m3) & 0x3ffffffu;
            b1 = (load_u32_le(m3 + 3) >> 2) & 0x3ffffffu;
            b2 = (load_u32_le(m3 + 6) >> 4) & 0x3ffffffu;
            b3 = (load_u32_le(m3 + 9) >> 6) & 0x3ffffffu;
            b4 = (load_u32_le(m3 + 12) >> 8) | (1u << 24);

            d0 += (uint64_t)b0*r0 + (uint64_t)b1*s4 + (uint64_t)b2*s3 + (uint64_t)b3*s2 + (uint64_t)b4*s1;
            d1 += (uint64_t)b0*r1 + (uint64_t)b1*r0 + (uint64_t)b2*s4 + (uint64_t)b3*s3 + (uint64_t)b4*s2;
            d2 += (uint64_t)b0*r2 + (uint64_t)b1*r1 + (uint64_t)b2*r0 + (uint64_t)b3*s4 + (uint64_t)b4*s3;
            d3 += (uint64_t)b0*r3 + (uint64_t)b1*r2 + (uint64_t)b2*r1 + (uint64_t)b3*r0 + (uint64_t)b4*s4;
            d4 += (uint64_t)b0*r4 + (uint64_t)b1*r3 + (uint64_t)b2*r2 + (uint64_t)b3*r1 + (uint64_t)b4*r0;

            uint32_t a0 = h0 + (load_u32_le(m0) & 0x3ffffffu);
            uint32_t a1 = h1 + ((load_u32_le(m0 + 3) >> 2) & 0x3ffffffu);
            uint32_t a2 = h2 + ((load_u32_le(m0 + 6) >> 4) & 0x3ffffffu);
            uint32_t a3 = h3 + ((load_u32_le(m0 + 9) >> 6) & 0x3ffffffu);
            uint32_t a4 = h4 + ((load_u32_le(m0 + 12) >> 8) | (1u << 24));

            d0 += (uint64_t)a0*f0 + (uint64_t)a1*sf4 + (uint64_t)a2*sf3 + (uint64_t)a3*sf2 + (uint64_t)a4*sf1;
            d1 += (uint64_t)a0*f1 + (uint64_t)a1*f0  + (uint64_t)a2*sf4 + (uint64_t)a3*sf3 + (uint64_t)a4*sf2;
            d2 += (uint64_t)a0*f2 + (uint64_t)a1*f1  + (uint64_t)a2*f0  + (uint64_t)a3*sf4 + (uint64_t)a4*sf3;
            d3 += (uint64_t)a0*f3 + (uint64_t)a1*f2  + (uint64_t)a2*f1  + (uint64_t)a3*f0  + (uint64_t)a4*sf4;
            d4 += (uint64_t)a0*f4 + (uint64_t)a1*f3  + (uint64_t)a2*f2  + (uint64_t)a3*f1  + (uint64_t)a4*f0;

            uint64_t c;
            c = d0 >> 26; h0 = (uint32_t)d0 & 0x3ffffffu; d1 += c;
            c = d1 >> 26; h1 = (uint32_t)d1 & 0x3ffffffu; d2 += c;
            c = d2 >> 26; h2 = (uint32_t)d2 & 0x3ffffffu; d3 += c;
            c = d3 >> 26; h3 = (uint32_t)d3 & 0x3ffffffu; d4 += c;
            c = d4 >> 26; h4 = (uint32_t)d4 & 0x3ffffffu;
            uint64_t u0 = (uint64_t)h0 + c * 5u;
            h0 = (uint32_t)u0 & 0x3ffffffu;
            h1 += (uint32_t)(u0 >> 26);

            offset += 64;
        }
        st->h0 = h0; st->h1 = h1; st->h2 = h2; st->h3 = h3; st->h4 = h4;
    }

    #pragma clang loop unroll(disable)
    while (offset + 16 <= len) {
        poly_block_scalar(st, data + offset);
        offset += 16;
    }

    uint32_t rem = len - offset;
    if (rem > 0) {
        uint8_t pad[16] = {0};
        #pragma clang loop unroll(disable) vectorize(disable)
        for (uint32_t i = 0; i < rem; i++) {
            pad[i] = data[offset + i];
        }
        poly_block_scalar(st, pad);
    }
}

static __attribute__((noinline)) void poly_finish(
    poly1305_state *st, uint32_t aad_len, uint32_t ct_len, uint8_t tag[16]
) {
    uint8_t lens[16];
    store_u64_le(lens, (uint64_t)aad_len);
    store_u64_le(lens + 8, (uint64_t)ct_len);
    poly_block_scalar(st, lens);

    uint32_t h0 = st->h0, h1 = st->h1, h2 = st->h2, h3 = st->h3, h4 = st->h4;
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    /* Branchless final reduction mod (2^130 - 5). */
    uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    uint32_t g4 = h4 + c - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1u;
    uint32_t nmask = ~mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    uint32_t f0 = (h0)       | (h1 << 26);
    uint32_t f1 = (h1 >> 6)  | (h2 << 20);
    uint32_t f2 = (h2 >> 12) | (h3 << 14);
    uint32_t f3 = (h3 >> 18) | (h4 << 8);

    uint64_t t;
    t = (uint64_t)f0 + st->pad0;             f0 = (uint32_t)t;
    t = (uint64_t)f1 + st->pad1 + (t >> 32); f1 = (uint32_t)t;
    t = (uint64_t)f2 + st->pad2 + (t >> 32); f2 = (uint32_t)t;
    t = (uint64_t)f3 + st->pad3 + (t >> 32); f3 = (uint32_t)t;

    store_u32_le(tag + 0,  f0);
    store_u32_le(tag + 4,  f1);
    store_u32_le(tag + 8,  f2);
    store_u32_le(tag + 12, f3);
}

/* =========================== Exported AEAD Entrypoints =========================== */

/*
 * Seal plaintext in DATA_OFF[0..pt_len) in-place and append 16-byte Poly1305 tag
 * at DATA_OFF[pt_len..pt_len+16). Returns 0 on success, -1 on invalid lengths.
 */
__attribute__((export_name("aead_seal")))
int32_t aead_seal(uint32_t n0, uint32_t n1, uint32_t n2, uint32_t pt_len, uint32_t aad_len) {
    if (pt_len > MAX_PT_LEN || aad_len > MAX_AAD_LEN) {
        secure_zero((uint8_t *)KEY_OFF, 32);
        return -1;
    }
    uint8_t *key = (uint8_t *)KEY_OFF;
    uint8_t *aad = (uint8_t *)AAD_OFF;
    uint8_t *data = (uint8_t *)DATA_OFF;
    uint8_t otk[32];

    chacha20_xor_inplace(key, n0, n1, n2, 1u, data, pt_len, otk);

    poly1305_state poly;
    poly_init(&poly, otk);
    if (aad_len == 16) {
        poly_block_scalar(&poly, aad);
    } else if (aad_len > 0) {
        poly_update_padded(&poly, aad, aad_len);
    }
    if (pt_len > 0) {
        poly_update_padded(&poly, data, pt_len);
    }
    poly_finish(&poly, aad_len, pt_len, data + pt_len);

    secure_zero(otk, sizeof(otk));
    secure_zero(&poly, sizeof(poly));
    secure_zero(key, 32);
    return 0;
}

/*
 * Verify 16-byte tag at DATA_OFF[ct_len-16..ct_len) in constant time BEFORE
 * decrypting DATA_OFF[0..ct_len-16) in-place. Returns plaintext length (>= 0)
 * on success, or -1 on authentication failure / invalid lengths.
 */
__attribute__((export_name("aead_open")))
int32_t aead_open(uint32_t n0, uint32_t n1, uint32_t n2, uint32_t ct_len, uint32_t aad_len) {
    if (ct_len < TAG_LEN || ct_len > MAX_CT_LEN || aad_len > MAX_AAD_LEN) {
        secure_zero((uint8_t *)KEY_OFF, 32);
        return -1;
    }
    uint32_t pt_len = ct_len - TAG_LEN;
    uint8_t *key = (uint8_t *)KEY_OFF;
    uint8_t *aad = (uint8_t *)AAD_OFF;
    uint8_t *data = (uint8_t *)DATA_OFF;
    uint8_t otk[64];
    uint8_t expected_tag[16];

    chacha20_block1(key, 0u, n0, n1, n2, otk);

    poly1305_state poly;
    poly_init(&poly, otk);
    if (aad_len == 16) {
        poly_block_scalar(&poly, aad);
    } else if (aad_len > 0) {
        poly_update_padded(&poly, aad, aad_len);
    }
    if (pt_len > 0) {
        poly_update_padded(&poly, data, pt_len);
    }
    poly_finish(&poly, aad_len, pt_len, expected_tag);

    uint32_t diff = ct_diff16(expected_tag, data + pt_len);

    secure_zero(otk, sizeof(otk));
    secure_zero(&poly, sizeof(poly));
    secure_zero(expected_tag, sizeof(expected_tag));

    if (diff != 0) {
        secure_zero(key, 32);
        return -1;
    }

    if (pt_len > 0) {
        chacha20_xor_inplace(key, n0, n1, n2, 1u, data, pt_len, (uint8_t *)0);
    }
    secure_zero(key, 32);
    return (int32_t)pt_len;
}

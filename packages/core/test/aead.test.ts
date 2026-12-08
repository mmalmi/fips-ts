import { createHash } from "node:crypto";

import { chacha20poly1305 } from "@noble/ciphers/chacha";
import { afterEach, describe, expect, it } from "vitest";

import {
  aeadOpen,
  aeadOpenExtract,
  aeadSeal,
  aeadSealInto,
  getAeadBackend,
  MAX_TRANSPORT_PLAINTEXT,
  noiseNonce,
} from "../src/crypto/aead.js";
import {
  _getWasmLinearMemoryForTests,
  _resetAeadBackendForTests,
  AEAD_WASM_DATA_OFF,
  AEAD_WASM_KEY_OFF,
  AEAD_WASM_MAX_AAD_LEN,
} from "../src/crypto/aeadWasm.js";
import {
  AEAD_WASM_BASE64,
  AEAD_WASM_BYTE_LENGTH,
  AEAD_WASM_SHA256,
} from "../src/crypto/aeadWasmBytes.js";
import { hkdfDerive } from "../src/index.js";
import { bytesEqual, fromHex, toHex } from "../src/codec/hex.js";

function deterministicBytes(seedInit: number, length: number): Uint8Array {
  let s = seedInit >>> 0;
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    out[i] = s >>> 24;
  }
  return out;
}

afterEach(() => {
  _resetAeadBackendForTests(null);
});

describe("WASM SIMD128 ChaCha20-Poly1305 AEAD", () => {
  it("activates wasm-simd128 with zero imports and verified embedded binary checksum", () => {
    const raw = Buffer.from(AEAD_WASM_BASE64, "base64");
    expect(raw.byteLength).toBe(AEAD_WASM_BYTE_LENGTH);
    expect(createHash("sha256").update(raw).digest("hex")).toBe(AEAD_WASM_SHA256);

    const mod = new WebAssembly.Module(raw);
    expect(WebAssembly.Module.imports(mod)).toEqual([]);
    const exportNames = new Set(WebAssembly.Module.exports(mod).map((e) => e.name));
    expect(exportNames.has("memory")).toBe(true);
    expect(exportNames.has("aead_seal")).toBe(true);
    expect(exportNames.has("aead_open")).toBe(true);

    expect(getAeadBackend()).toBe("wasm-simd128");
  });

  it("matches RFC 8439 Section 2.8.2 test vector directly on the WASM kernel", () => {
    const raw = Buffer.from(AEAD_WASM_BASE64, "base64");
    const inst = new WebAssembly.Instance(new WebAssembly.Module(raw));
    const { memory, aead_seal, aead_open } = inst.exports as {
      memory: WebAssembly.Memory;
      aead_seal: (n0: number, n1: number, n2: number, ptLen: number, aadLen: number) => number;
      aead_open: (n0: number, n1: number, n2: number, ctLen: number, aadLen: number) => number;
    };
    const mem = new Uint8Array(memory.buffer);
    const key = fromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const aad = fromHex("50515253c0c1c2c3c4c5c6c7");
    const pt = new TextEncoder().encode(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
    );
    const expected = fromHex(
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
      "3ff4def08e4b7a9de576d26586cec64b6116" +
      "1ae10b594f09e26a7e902ecbd0600691",
    );

    mem.set(key, AEAD_WASM_KEY_OFF);
    mem.set(aad, 0x01040);
    mem.set(pt, AEAD_WASM_DATA_OFF);
    expect(aead_seal(0x00000007, 0x43424140, 0x47464544, pt.length, aad.length)).toBe(0);
    expect(toHex(mem.slice(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + expected.length))).toBe(toHex(expected));

    mem.set(key, AEAD_WASM_KEY_OFF);
    mem.set(aad, 0x01040);
    mem.set(expected, AEAD_WASM_DATA_OFF);
    expect(aead_open(0x00000007, 0x43424140, 0x47464544, expected.length, aad.length)).toBe(pt.length);
    expect(toHex(mem.slice(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + pt.length))).toBe(toHex(pt));
  });

  it("matches @noble/ciphers bit-for-bit across all block, Poly1305, and u64 counter boundaries", () => {
    expect(getAeadBackend()).toBe("wasm-simd128");
    const ptLens = [
      0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65,
      127, 128, 129, 159, 160, 161, 191, 192, 193,
      255, 256, 257, 319, 320, 321, 511, 512, 513,
      1199, 1200, 1201, 4095, 4096, 16384, 65534, 65535,
    ];
    const aadLens = [0, 1, 12, 15, 16, 17, 63, 64, 65, 128, 192, 257];
    const counters = [
      0n,
      1n,
      0xffff_ffffn,
      0x1_0000_0000n,
      0x1234_5678_9abc_def0n,
      0xffff_ffff_ffff_fffen,
      0xffff_ffff_ffff_ffffn,
    ];

    let caseIdx = 1;
    for (const ptLen of ptLens) {
      for (const aadLen of aadLens) {
        const counter = counters[caseIdx % counters.length]!;
        const key = deterministicBytes(caseIdx * 31, 32);
        const pt = deterministicBytes(caseIdx * 97 + 7, ptLen);
        const aad = deterministicBytes(caseIdx * 131 + 3, aadLen);
        const ref = chacha20poly1305(key, noiseNonce(counter), aad).encrypt(pt);

        const sealed = aeadSeal(key, counter, pt, aad);
        expect(bytesEqual(sealed, ref)).toBe(true);

        const intoOut = new Uint8Array(ptLen + 16);
        aeadSealInto(key, counter, pt, aad, intoOut);
        expect(bytesEqual(intoOut, ref)).toBe(true);

        const opened = aeadOpen(key, counter, ref, aad);
        expect(bytesEqual(opened, pt)).toBe(true);

        const extracted = aeadOpenExtract(key, counter, ref, aad, (view) => view.slice());
        expect(bytesEqual(extracted, pt)).toBe(true);
        caseIdx += 1;
      }
    }
  });

  it("matches @noble/ciphers on extreme Poly1305 limb-carry stress patterns", () => {
    expect(getAeadBackend()).toBe("wasm-simd128");
    const patterns = [
      { key: new Uint8Array(32).fill(0xff), pt: new Uint8Array(1024).fill(0xff), aad: new Uint8Array(256).fill(0xff) },
      { key: new Uint8Array(32).fill(0x00), pt: new Uint8Array(1024).fill(0x00), aad: new Uint8Array(256).fill(0x00) },
      { key: new Uint8Array(32).fill(0xff), pt: new Uint8Array(1024).fill(0x00), aad: new Uint8Array(16).fill(0xff) },
      { key: new Uint8Array(32).fill(0x00), pt: new Uint8Array(1024).fill(0xff), aad: new Uint8Array(0) },
    ];
    for (let i = 0; i < patterns.length; i++) {
      const { key, pt, aad } = patterns[i]!;
      const counter = BigInt(i) * 0x0000_0001_0000_0001n;
      const ref = chacha20poly1305(key, noiseNonce(counter), aad).encrypt(pt);
      expect(aeadSeal(key, counter, pt, aad)).toEqual(ref);
      expect(aeadOpen(key, counter, ref, aad)).toEqual(pt);
    }
  });

  it("supports in-place and overlapping buffers in aeadSealInto", () => {
    expect(getAeadBackend()).toBe("wasm-simd128");
    const key = deterministicBytes(77, 32);
    const aad = deterministicBytes(88, 16);
    const pt = deterministicBytes(99, 1200);
    const expected = chacha20poly1305(key, noiseNonce(5n), aad).encrypt(pt);

    // Exact in-place (like FmpLink.encryptOutgoing and FspSession.sealMessage).
    const frame = new Uint8Array(16 + pt.length + 16);
    frame.set(aad, 0);
    frame.set(pt, 16);
    aeadSealInto(key, 5n, frame.subarray(16, 16 + pt.length), frame.subarray(0, 16), frame.subarray(16));
    expect(frame.subarray(16)).toEqual(expected);

    // Overlapping forward and backward views.
    const overlap = new Uint8Array(pt.length + 64);
    overlap.set(pt, 20);
    aeadSealInto(key, 5n, overlap.subarray(20, 20 + pt.length), aad, overlap.subarray(4, 4 + pt.length + 16));
    expect(overlap.subarray(4, 4 + pt.length + 16)).toEqual(expected);
  });

  it("rejects every single-bit forgery in tag, ciphertext, AAD, key, or counter", () => {
    expect(getAeadBackend()).toBe("wasm-simd128");
    const key = deterministicBytes(501, 32);
    const aad = deterministicBytes(502, 24);
    const pt = deterministicBytes(503, 500);
    const counter = 12345n;
    const ct = aeadSeal(key, counter, pt, aad);

    // Flip every byte in the 16-byte tag.
    for (let i = pt.length; i < ct.length; i++) {
      const bad = ct.slice();
      bad[i]! ^= 0x01;
      expect(() => aeadOpen(key, counter, bad, aad)).toThrow(/invalid tag/);
    }
    // Flip ciphertext bytes (first, middle, last).
    for (const pos of [0, 15, 64, 255, pt.length - 1]) {
      const bad = ct.slice();
      bad[pos]! ^= 0x80;
      expect(() => aeadOpen(key, counter, bad, aad)).toThrow(/invalid tag/);
    }
    // Flip AAD, key, and counter.
    const badAad = aad.slice();
    badAad[0]! ^= 1;
    expect(() => aeadOpen(key, counter, ct, badAad)).toThrow(/invalid tag/);

    const badKey = key.slice();
    badKey[31]! ^= 1;
    expect(() => aeadOpen(badKey, counter, ct, aad)).toThrow(/invalid tag/);

    expect(() => aeadOpen(key, counter + 1n, ct, aad)).toThrow(/invalid tag/);
    expect(() => aeadOpen(key, counter + (1n << 32n), ct, aad)).toThrow(/invalid tag/);
  });

  it("scrubs key and decrypted plaintext from WASM linear memory and never decrypts on bad tag", () => {
    expect(getAeadBackend()).toBe("wasm-simd128");
    const key = deterministicBytes(901, 32);
    const aad = deterministicBytes(902, 16);
    const pt = new Uint8Array(320).fill(0x5a);
    const ct = aeadSeal(key, 7n, pt, aad);

    const mem = _getWasmLinearMemoryForTests();
    expect(mem).not.toBeNull();
    // Key must be zeroed after seal.
    expect(mem!.subarray(AEAD_WASM_KEY_OFF, AEAD_WASM_KEY_OFF + 32).every((b) => b === 0)).toBe(true);

    // Valid open must zero both key and decrypted plaintext in linear memory.
    expect(aeadOpen(key, 7n, ct, aad)).toEqual(pt);
    expect(mem!.subarray(AEAD_WASM_KEY_OFF, AEAD_WASM_KEY_OFF + 32).every((b) => b === 0)).toBe(true);
    expect(mem!.subarray(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + pt.length).every((b) => b === 0)).toBe(true);

    // Even if extract throws, aeadOpenExtract must still scrub decrypted plaintext.
    expect(() =>
      aeadOpenExtract(key, 7n, ct, aad, () => {
        throw new Error("caller boom");
      }),
    ).toThrow("caller boom");
    expect(mem!.subarray(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + pt.length).every((b) => b === 0)).toBe(true);

    // Forged tag must reject BEFORE decrypting: DATA_OFF retains ciphertext, never plaintext.
    const badCt = ct.slice();
    badCt[badCt.length - 1]! ^= 0x01;
    expect(() => aeadOpen(key, 7n, badCt, aad)).toThrow(/invalid tag/);
    expect(mem!.subarray(AEAD_WASM_KEY_OFF, AEAD_WASM_KEY_OFF + 32).every((b) => b === 0)).toBe(true);
    expect(mem!.subarray(AEAD_WASM_DATA_OFF, AEAD_WASM_DATA_OFF + pt.length)).toEqual(badCt.subarray(0, pt.length));
  });

  it("matches @noble/ciphers input validation and handles AAD > 64 KiB via fallback", () => {
    const key = deterministicBytes(301, 32);
    const aad = new Uint8Array(16);
    const pt = new Uint8Array(32);

    for (const forceNoble of [false, true]) {
      _resetAeadBackendForTests(forceNoble ? { forceNoble: true } : null);
      expect(getAeadBackend()).toBe(forceNoble ? "noble" : "wasm-simd128");

      expect(() => aeadSeal(new Uint8Array(31), 0n, pt, aad)).toThrow("AEAD key must be 32 bytes");
      expect(() => aeadSeal(new Uint8Array(33), 0n, pt, aad)).toThrow("AEAD key must be 32 bytes");
      expect(() => aeadSeal(key, -1n, pt, aad)).toThrow(RangeError);
      expect(() => aeadSeal(key, 1n << 64n, pt, aad)).toThrow(RangeError);
      expect(() => aeadSeal(key, 1 as unknown as bigint, pt, aad)).toThrow(TypeError);
      expect(() => aeadSeal(key, 0n, new Uint8Array(MAX_TRANSPORT_PLAINTEXT + 1), aad)).toThrow(RangeError);
      expect(() => aeadOpen(key, 0n, new Uint8Array(MAX_TRANSPORT_PLAINTEXT + 17), aad)).toThrow(RangeError);
      expect(() => aeadOpen(key, 0n, new Uint8Array(15), aad)).toThrow(/smaller than tagLength=16/);
      expect(() => aeadSealInto(key, 0n, pt, aad, new Uint8Array(pt.length + 15))).toThrow(/invalid output length/);
      expect(() => aeadSealInto(key, 0n, pt, aad, new Uint8Array(pt.length + 17))).toThrow(/invalid output length/);
    }

    // Oversized AAD (> 64 KiB slab capacity) seamlessly falls back to Noble per-call.
    _resetAeadBackendForTests(null);
    const hugeAad = deterministicBytes(302, AEAD_WASM_MAX_AAD_LEN + 17);
    const ref = chacha20poly1305(key, noiseNonce(9n), hugeAad).encrypt(pt);
    expect(aeadSeal(key, 9n, pt, hugeAad)).toEqual(ref);
    expect(aeadOpen(key, 9n, ref, hugeAad)).toEqual(pt);
  });

  it("falls back silently to @noble/ciphers when WebAssembly is missing, CSP-blocked, or fails KAT", () => {
    const key = deterministicBytes(401, 32);
    const aad = deterministicBytes(402, 16);
    const pt = deterministicBytes(403, 200);
    const wasmCt = aeadSeal(key, 11n, pt, aad);

    // 1. WebAssembly undefined.
    _resetAeadBackendForTests({ WebAssembly: undefined });
    expect(getAeadBackend()).toBe("noble");
    expect(aeadOpen(key, 11n, wasmCt, aad)).toEqual(pt);
    expect(aeadSeal(key, 11n, pt, aad)).toEqual(wasmCt);

    // 2. Strict CSP / unsupported SIMD (CompileError).
    const cspBlocked = {
      Module: class {
        constructor() {
          throw new WebAssembly.CompileError("Wasm code generation disallowed by embedder");
        }
      },
      Instance: WebAssembly.Instance,
      Memory: WebAssembly.Memory,
    } as unknown as typeof WebAssembly;
    _resetAeadBackendForTests({ WebAssembly: cspBlocked });
    expect(getAeadBackend()).toBe("noble");
    expect(aeadOpen(key, 11n, wasmCt, aad)).toEqual(pt);
    const out = new Uint8Array(pt.length + 16);
    aeadSealInto(key, 11n, pt, aad, out);
    expect(out).toEqual(wasmCt);

    // 3. Corrupted WASM module (valid empty WASM missing exports / failing KAT).
    const emptyWasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    _resetAeadBackendForTests({ wasmBytes: emptyWasm });
    expect(getAeadBackend()).toBe("noble");
    expect(aeadOpen(key, 11n, wasmCt, aad)).toEqual(pt);
  });

  it("upgrades transparently via async WebAssembly.instantiate if sync compilation throws RangeError", async () => {
    const key = deterministicBytes(601, 32);
    const aad = deterministicBytes(602, 16);
    const pt = deterministicBytes(603, 256);

    let resolveInstantiate!: (val: WebAssembly.WebAssemblyInstantiatedSource) => void;
    const pending = new Promise<WebAssembly.WebAssemblyInstantiatedSource>((resolve) => {
      resolveInstantiate = resolve;
    });

    const syncLimited = {
      Module: class {
        constructor() {
          throw new RangeError("WebAssembly.Module(): Wasm compilation exceeds 4KB sync limit");
        }
      },
      Instance: WebAssembly.Instance,
      Memory: WebAssembly.Memory,
      instantiate: () => pending,
    } as unknown as typeof WebAssembly;

    _resetAeadBackendForTests({ WebAssembly: syncLimited });
    // Immediate synchronous call succeeds via Noble fallback without throwing.
    const ct1 = aeadSeal(key, 1n, pt, aad);
    expect(getAeadBackend()).toBe("noble");

    // Resolve async instantiation with the real compiled module.
    const raw = Buffer.from(AEAD_WASM_BASE64, "base64");
    resolveInstantiate(await WebAssembly.instantiate(raw));
    await pending;
    await Promise.resolve();

    expect(getAeadBackend()).toBe("wasm-simd128");
    expect(aeadOpen(key, 1n, ct1, aad)).toEqual(pt);
    expect(aeadSeal(key, 1n, pt, aad)).toEqual(ct1);
  });

  it("exports hkdfDerive matching RFC 5869 Test Case 1 (HKDF-SHA256)", () => {
    const ikm = fromHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const salt = fromHex("000102030405060708090a0b0c");
    const info = fromHex("f0f1f2f3f4f5f6f7f8f9");
    const okm = hkdfDerive(ikm, salt, info, 42);
    expect(toHex(okm)).toBe(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
  });
});

/**
 * Noise_IK / Noise_XK / CipherState unit tests and deterministic wire vectors.
 * Covers FIPS frame sizes, Rust noise/tests.rs parity & state-machine checks,
 * odd-parity x-only pre-message normalization, and byte-stable vector snapshots.
 *
 * Set REGENERATE_VECTORS=1 to update fixtures/rust-vectors/noise-handshakes.json.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { secp256k1 } from "@noble/curves/secp256k1";
import { describe, expect, it } from "vitest";

import {
  bytesEqual,
  fromHex,
  identityFromSecretKey,
  NoiseHandshake,
  toHex,
} from "../src/index.js";
import { CipherState } from "../src/noise/cipherState.js";

const FIXTURE_PATH = resolve(
  __dirname,
  "../../../fixtures/rust-vectors/noise-handshakes.json",
);

const EPOCH_PAYLOAD = new Uint8Array(8);
const E_INIT = new Uint8Array(32).fill(0x33);
const E_RESP = new Uint8Array(32).fill(0x44);
const E_OVR = new Uint8Array(32).fill(0xab);

const cachedIdentities = Promise.all([
  identityFromSecretKey(new Uint8Array(32).fill(0x11)),
  identityFromSecretKey(new Uint8Array(32).fill(0x22)),
  identityFromSecretKey(new Uint8Array(32).fill(0x33)),
  identityFromSecretKey(new Uint8Array(32).fill(0xa1)),
  identityFromSecretKey(new Uint8Array(32).fill(0xb2)),
  identityFromSecretKey(
    fromHex("b102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fb0"),
  ),
  identityFromSecretKey(
    fromHex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
  ),
]).then(([a, b, c, vecI, vecR, oddResp, evenInit]) => ({
  a,
  b,
  c,
  vecI,
  vecR,
  oddResp,
  evenInit,
}));

interface VectorFile {
  ik: { msg1: string; msg2: string; handshakeHash: string };
  xk: { msg1: string; msg2: string; msg3: string; handshakeHash: string };
  notes: string;
}

describe("Noise_IK_secp256k1_ChaChaPoly_SHA256", () => {
  it("produces the FIPS-spec frame sizes for an 8-byte epoch payload", async () => {
    const { a: initiator, b: responder } = await cachedIdentities;
    const hsI = new NoiseHandshake({
      pattern: "IK",
      role: "initiator",
      identity: initiator,
      remoteStatic: responder.publicKey,
      ephemeralOverride: E_INIT,
    });
    const hsR = new NoiseHandshake({
      pattern: "IK",
      role: "responder",
      identity: responder,
      ephemeralOverride: E_RESP,
    });

    const msg1 = hsI.writeMessage(EPOCH_PAYLOAD);
    expect(msg1.length).toBe(106);
    expect(bytesEqual(hsR.readMessage(msg1), EPOCH_PAYLOAD)).toBe(true);

    const msg2 = hsR.writeMessage(EPOCH_PAYLOAD);
    expect(msg2.length).toBe(57);
    expect(bytesEqual(hsI.readMessage(msg2), EPOCH_PAYLOAD)).toBe(true);

    const { tx: itx, rx: irx } = hsI.splitTxRx();
    const { tx: rtx, rx: rrx } = hsR.splitTxRx();

    const aad = new Uint8Array([1, 2, 3, 4]);
    const ct = itx.encryptWithAd(aad, new TextEncoder().encode("hi"));
    expect(new TextDecoder().decode(rrx.decryptWithAd(aad, ct))).toBe("hi");

    const ct2 = rtx.encryptWithAd(aad, new TextEncoder().encode("yo"));
    expect(new TextDecoder().decode(irx.decryptWithAd(aad, ct2))).toBe("yo");

    expect(toHex(hsI.getHandshakeHash())).toBe(toHex(hsR.getHandshakeHash()));
  });

  it("completes when responder has odd parity and initiator assumes even parity from x-only key", async () => {
    const { oddResp: responder, evenInit: initiator } = await cachedIdentities;
    expect(responder.publicKey[0]).toBe(0x03);

    const assumedEven = new Uint8Array(33);
    assumedEven[0] = 0x02;
    assumedEven.set(responder.xOnlyPubkey, 1);
    expect(toHex(assumedEven)).not.toBe(toHex(responder.publicKey));
    expect(() => secp256k1.ProjectivePoint.fromHex(toHex(assumedEven))).not.toThrow();

    const hsI = new NoiseHandshake({
      pattern: "IK",
      role: "initiator",
      identity: initiator,
      remoteStatic: assumedEven,
    });
    const hsR = new NoiseHandshake({
      pattern: "IK",
      role: "responder",
      identity: responder,
    });

    const msg1 = hsI.writeMessage(EPOCH_PAYLOAD);
    expect(msg1.length).toBe(106);
    expect(hsR.readMessage(msg1).length).toBe(8);

    const msg2 = hsR.writeMessage(EPOCH_PAYLOAD);
    expect(msg2.length).toBe(57);
    expect(hsI.readMessage(msg2).length).toBe(8);

    const { tx: itx } = hsI.splitTxRx();
    const { rx: rrx } = hsR.splitTxRx();
    const ct = itx.encryptWithAd(new Uint8Array(0), new TextEncoder().encode("parity test"));
    expect(new TextDecoder().decode(rrx.decryptWithAd(new Uint8Array(0), ct))).toBe("parity test");
  });
});

describe("Noise_XK_secp256k1_ChaChaPoly_SHA256", () => {
  it("produces the FIPS-spec frame sizes for 0/8/8 byte payloads", async () => {
    const { a: initiator, b: responder } = await cachedIdentities;
    const hsI = new NoiseHandshake({
      pattern: "XK",
      role: "initiator",
      identity: initiator,
      remoteStatic: responder.publicKey,
      ephemeralOverride: E_INIT,
    });
    const hsR = new NoiseHandshake({
      pattern: "XK",
      role: "responder",
      identity: responder,
      ephemeralOverride: E_RESP,
    });

    const msg1 = hsI.writeMessage(new Uint8Array(0));
    expect(msg1.length).toBe(33);
    expect(hsR.readMessage(msg1).length).toBe(0);

    const msg2 = hsR.writeMessage(EPOCH_PAYLOAD);
    expect(msg2.length).toBe(57);
    expect(hsI.readMessage(msg2).length).toBe(8);

    const msg3 = hsI.writeMessage(EPOCH_PAYLOAD);
    expect(msg3.length).toBe(73);
    expect(hsR.readMessage(msg3).length).toBe(8);

    const { tx: itx } = hsI.splitTxRx();
    const { rx: rrx } = hsR.splitTxRx();
    const ct = itx.encryptWithAd(new Uint8Array(), new TextEncoder().encode("xk"));
    expect(new TextDecoder().decode(rrx.decryptWithAd(new Uint8Array(), ct))).toBe("xk");
    expect(toHex(hsI.getHandshakeHash())).toBe(toHex(hsR.getHandshakeHash()));
  });
});

describe("Noise vector snapshots", () => {
  it("IK and XK handshake bytes are byte-stable", async () => {
    const { vecI: initiator, vecR: responder } = await cachedIdentities;
    const initE = new Uint8Array(32).fill(0xc3);
    const respE = new Uint8Array(32).fill(0xd4);

    const ikI = new NoiseHandshake({
      pattern: "IK",
      role: "initiator",
      identity: initiator,
      remoteStatic: responder.publicKey,
      ephemeralOverride: initE,
    });
    const ikR = new NoiseHandshake({
      pattern: "IK",
      role: "responder",
      identity: responder,
      ephemeralOverride: respE,
    });
    const ikMsg1 = ikI.writeMessage(EPOCH_PAYLOAD);
    ikR.readMessage(ikMsg1);
    const ikMsg2 = ikR.writeMessage(EPOCH_PAYLOAD);
    ikI.readMessage(ikMsg2);

    const xkI = new NoiseHandshake({
      pattern: "XK",
      role: "initiator",
      identity: initiator,
      remoteStatic: responder.publicKey,
      ephemeralOverride: initE,
    });
    const xkR = new NoiseHandshake({
      pattern: "XK",
      role: "responder",
      identity: responder,
      ephemeralOverride: respE,
    });
    const xkMsg1 = xkI.writeMessage(new Uint8Array(0));
    xkR.readMessage(xkMsg1);
    const xkMsg2 = xkR.writeMessage(EPOCH_PAYLOAD);
    xkI.readMessage(xkMsg2);
    const xkMsg3 = xkI.writeMessage(EPOCH_PAYLOAD);
    xkR.readMessage(xkMsg3);

    const fresh: VectorFile = {
      ik: {
        msg1: toHex(ikMsg1),
        msg2: toHex(ikMsg2),
        handshakeHash: toHex(ikI.getHandshakeHash()),
      },
      xk: {
        msg1: toHex(xkMsg1),
        msg2: toHex(xkMsg2),
        msg3: toHex(xkMsg3),
        handshakeHash: toHex(xkI.getHandshakeHash()),
      },
      notes:
        "Inputs: initiator_sk=0xa1*32, responder_sk=0xb2*32, initiator_e=0xc3*32, responder_e=0xd4*32, epoch=8×0. " +
        "Produced by packages/core/test/noise.test.ts. Compare with Rust FIPS once vectors are exported there.",
    };

    if (process.env.REGENERATE_VECTORS === "1") {
      writeFileSync(FIXTURE_PATH, JSON.stringify(fresh, null, 2) + "\n");
    }
    const onDisk = JSON.parse(readFileSync(FIXTURE_PATH, "utf8")) as VectorFile;
    expect(fresh.ik).toEqual(onDisk.ik);
    expect(fresh.xk).toEqual(onDisk.xk);
    expect(fresh.ik.handshakeHash).toMatch(/^[0-9a-f]{64}$/);
    expect(fresh.xk.handshakeHash).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("Noise defensive and state-machine coverage", () => {
  it("fails decryption when initiator targets the wrong responder static key", async () => {
    const { a, b, c } = await cachedIdentities;
    const hsI = new NoiseHandshake({
      pattern: "IK",
      role: "initiator",
      identity: a,
      remoteStatic: c.publicKey,
      ephemeralOverride: E_OVR,
    });
    const hsR = new NoiseHandshake({ pattern: "IK", role: "responder", identity: b });
    const msg1 = hsI.writeMessage(EPOCH_PAYLOAD);
    expect(() => hsR.readMessage(msg1)).toThrow();
  });

  it("learns initiator static after IK msg1 and only after XK msg3", async () => {
    const { a, b } = await cachedIdentities;

    const ikI = new NoiseHandshake({
      pattern: "IK",
      role: "initiator",
      identity: a,
      remoteStatic: b.publicKey,
      ephemeralOverride: E_OVR,
    });
    const ikR = new NoiseHandshake({ pattern: "IK", role: "responder", identity: b });
    expect(ikR.getRemoteStatic()).toBeUndefined();
    ikR.readMessage(ikI.writeMessage(EPOCH_PAYLOAD));
    expect(bytesEqual(ikR.getRemoteStatic()!, a.publicKey)).toBe(true);

    const xkI = new NoiseHandshake({
      pattern: "XK",
      role: "initiator",
      identity: a,
      remoteStatic: b.publicKey,
    });
    const xkR = new NoiseHandshake({ pattern: "XK", role: "responder", identity: b });
    expect(xkR.getRemoteStatic()).toBeUndefined();
    xkR.readMessage(xkI.writeMessage(new Uint8Array(0)));
    expect(xkR.getRemoteStatic()).toBeUndefined();
    xkI.readMessage(xkR.writeMessage(EPOCH_PAYLOAD));
    expect(xkR.getRemoteStatic()).toBeUndefined();
    xkR.readMessage(xkI.writeMessage(EPOCH_PAYLOAD));
    expect(bytesEqual(xkR.getRemoteStatic()!, a.publicKey)).toBe(true);
  });

  it("advances TX/RX cipher nonces independently in order", async () => {
    const { a, b } = await cachedIdentities;
    const hsI = new NoiseHandshake({
      pattern: "IK",
      role: "initiator",
      identity: a,
      remoteStatic: b.publicKey,
      ephemeralOverride: E_OVR,
    });
    const hsR = new NoiseHandshake({ pattern: "IK", role: "responder", identity: b });
    hsR.readMessage(hsI.writeMessage(EPOCH_PAYLOAD));
    hsI.readMessage(hsR.writeMessage(EPOCH_PAYLOAD));
    const { tx: aTx, rx: aRx } = hsI.splitTxRx();
    const { tx: bTx, rx: bRx } = hsR.splitTxRx();

    for (let i = 0; i < 100; i++) {
      const ct = aTx.encryptWithAd(new Uint8Array(0), new TextEncoder().encode(`a${i}`));
      expect(new TextDecoder().decode(bRx.decryptWithAd(new Uint8Array(0), ct))).toBe(`a${i}`);
      const ct2 = bTx.encryptWithAd(new Uint8Array(0), new TextEncoder().encode(`b${i}`));
      expect(new TextDecoder().decode(aRx.decryptWithAd(new Uint8Array(0), ct2))).toBe(`b${i}`);
    }
    expect(aTx.nonce).toBe(100n);
    expect(bRx.nonce).toBe(100n);
  });

  it("enforces role turns, rejects invalid pubkeys, and separates IK/XK handshake hashes", async () => {
    const { a, b } = await cachedIdentities;

    const ikInit = new NoiseHandshake({ pattern: "IK", role: "initiator", identity: a, remoteStatic: b.publicKey });
    expect(() => ikInit.readMessage(new Uint8Array(106))).toThrow();
    expect(() => {
      ikInit.writeMessage(EPOCH_PAYLOAD);
      ikInit.writeMessage(EPOCH_PAYLOAD);
    }).toThrow(/not our turn/);

    const ikResp = new NoiseHandshake({ pattern: "IK", role: "responder", identity: b });
    expect(() => ikResp.readMessage(new Uint8Array(106))).toThrow();

    const xkInit = new NoiseHandshake({ pattern: "XK", role: "initiator", identity: a, remoteStatic: b.publicKey });
    expect(() => xkInit.readMessage(new Uint8Array(33))).toThrow();

    const xkResp = new NoiseHandshake({ pattern: "XK", role: "responder", identity: b });
    expect(() => xkResp.writeMessage(new Uint8Array(0))).toThrow();

    const freshIk = new NoiseHandshake({ pattern: "IK", role: "initiator", identity: a, remoteStatic: b.publicKey });
    expect(toHex(freshIk.getHandshakeHash())).not.toBe(toHex(xkInit.getHandshakeHash()));
  });
});

describe("Noise CipherState", () => {
  it("uses the reserved u64 nonce for ChaChaPoly rekey without resetting the message nonce", () => {
    const key = Uint8Array.from({ length: 32 }, (_, index) => index);
    const tx = CipherState.withKey(key);
    tx.encryptWithAd(new Uint8Array(), new Uint8Array([1]));
    tx.rekey();
    expect(toHex(tx.getKey())).toBe("50835543a205b22c9323f2022bc4f67d838f90e61d5ccf33c4513e01f85b5042");
    expect(tx.nonce).toBe(1n);
  });

  it("stops at nonce exhaustion before the reserved nonce or any wraparound", () => {
    const key = new Uint8Array(32).fill(3);
    const tx = CipherState.withKey(key);
    const rx = CipherState.withKey(key);
    Reflect.set(tx, "n", 0xffff_ffff_ffff_fffen);
    Reflect.set(rx, "n", 0xffff_ffff_ffff_fffen);
    const payload = new Uint8Array([1, 2, 3]);
    const frame = tx.encryptWithAd(new Uint8Array(), payload);
    expect(rx.decryptWithAd(new Uint8Array(), frame)).toEqual(payload);
    expect(() => tx.encryptWithAd(new Uint8Array(), payload)).toThrow(/nonce exhausted/);
    expect(() => rx.decryptWithAd(new Uint8Array(), frame)).toThrow(/nonce exhausted/);
    expect(tx.nonce).toBe(0xffff_ffff_ffff_ffffn);
    expect(rx.nonce).toBe(0xffff_ffff_ffff_ffffn);
  });
});

/**
 * Full-stack session/transport tests ported from Rust
 * ~/src/fips/crates/fips-core/src/noise/tests.rs.
 *
 *   test_multiple_messages
 *   test_session_replay_protection
 */

import { describe, expect, it } from "vitest";

import {
  bytesEqual,
  identityFromSecretKey,
  NoiseHandshake,
} from "../src/index.js";

async function ikSessions(): Promise<{
  itx: ReturnType<NoiseHandshake["splitTxRx"]>["tx"];
  irx: ReturnType<NoiseHandshake["splitTxRx"]>["rx"];
  rtx: ReturnType<NoiseHandshake["splitTxRx"]>["tx"];
  rrx: ReturnType<NoiseHandshake["splitTxRx"]>["rx"];
}> {
  const a = await identityFromSecretKey(new Uint8Array(32).fill(0xaa));
  const b = await identityFromSecretKey(new Uint8Array(32).fill(0xbb));
  const hsI = new NoiseHandshake({
    pattern: "IK",
    role: "initiator",
    identity: a,
    remoteStatic: b.publicKey,
  });
  const hsR = new NoiseHandshake({
    pattern: "IK",
    role: "responder",
    identity: b,
  });
  hsR.readMessage(hsI.writeMessage(new Uint8Array(8)));
  hsI.readMessage(hsR.writeMessage(new Uint8Array(8)));
  const { tx: itx, rx: irx } = hsI.splitTxRx();
  const { tx: rtx, rx: rrx } = hsR.splitTxRx();
  return { itx, irx, rtx, rrx };
}

describe("Session transport (Rust noise/tests.rs integration)", () => {
  it("accepts a full Noise message and refuses larger messages before advancing either nonce", async () => {
    const { itx, rrx } = await ikSessions();
    const aad = new Uint8Array();
    const plaintext = new Uint8Array(65_535 - 16);
    expect(() => itx.encryptWithAd(aad, new Uint8Array(plaintext.length + 1))).toThrow(/too large/);
    expect(() => rrx.decryptWithAd(aad, new Uint8Array(65_536))).toThrow(/too large/);
    const encrypted = itx.encryptWithAd(aad, plaintext);
    expect(encrypted.length).toBe(65_535);
    expect(rrx.decryptWithAd(aad, encrypted)).toEqual(plaintext);
  });

  it("test_multiple_messages: 100 ciphertexts each way decrypt correctly, counters end at 100", async () => {
    const { itx, irx, rtx, rrx } = await ikSessions();
    const aad = new Uint8Array(0);
    for (let i = 0; i < 100; i++) {
      const fromA = new TextEncoder().encode(`Message ${i} from A`);
      const fromB = new TextEncoder().encode(`Message ${i} from B`);
      expect(
        new TextDecoder().decode(
          rrx.decryptWithAd(aad, itx.encryptWithAd(aad, fromA)),
        ),
      ).toBe(`Message ${i} from A`);
      expect(
        new TextDecoder().decode(
          irx.decryptWithAd(aad, rtx.encryptWithAd(aad, fromB)),
        ),
      ).toBe(`Message ${i} from B`);
    }
    expect(itx.nonce).toBe(100n);
    expect(rrx.nonce).toBe(100n);
    expect(rtx.nonce).toBe(100n);
    expect(irx.nonce).toBe(100n);
  });

  it("test_session_replay_protection: identical ciphertext can't be decrypted twice (CipherState level)", async () => {
    const { itx, rrx } = await ikSessions();
    const aad = new Uint8Array(0);
    const message = new TextEncoder().encode("test message");
    const ct = itx.encryptWithAd(aad, message);

    // First decryption succeeds.
    const pt = rrx.decryptWithAd(aad, ct);
    expect(bytesEqual(pt, message)).toBe(true);

    // Replay: CipherState's nonce has advanced past 0, so re-applying the
    // same ciphertext with nonce=0 (implicitly handled by AEAD nonce mismatch
    // after the counter moved) must fail.
    expect(() => rrx.decryptWithAd(aad, ct)).toThrow();
  });

  it("FspSession explicit-counter replay protection: replayed frame is rejected by ReplayWindow", async () => {
    const { FspSession } = await import("../src/fsp/session.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x55));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x77));

    const init = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const resp = new FspSession({ identity: b, role: "responder" });

    const m1 = init.buildMsg1(() => new Uint8Array(0));
    const m2 = resp.handleMsg1(m1, () => new Uint8Array(0));
    const m3 = init.handleMsg2(m2, () => new Uint8Array(0));
    resp.handleMsg3(m3);

    const frame = init.encryptDatagram({
      srcPort: 9000,
      dstPort: 9000,
      payload: new TextEncoder().encode("once"),
    });
    const forged = frame.slice();
    new DataView(forged.buffer).setBigUint64(4, 0xffff_ffff_ffff_fffen, true);
    expect(() => resp.decryptIncoming(forged)).toThrow();
    // Failed authentication must not move the receive window past this packet.
    const { data } = resp.decryptIncoming(frame);
    expect(new TextDecoder().decode(data!.payload)).toBe("once");

    // Replay: same encrypted FSP frame must be rejected by the ReplayWindow.
    expect(() => resp.decryptIncoming(frame)).toThrow(/replay|duplicate/i);

    expect(resp.decryptIncoming(init.encryptKeepalive()).payload).toEqual(new Uint8Array());
    // Reach the u64 boundary without sending 2^64 packets.
    Reflect.set(init, "txCounter", 0xffff_ffff_ffff_fffen);
    expect(resp.decryptIncoming(init.encryptKeepalive()).payload).toEqual(new Uint8Array());
    expect(() => init.encryptKeepalive()).toThrow(/nonce exhausted/);
    expect(() => init.encryptEndpointData(new Uint8Array())).toThrow(/nonce exhausted/);
    expect(() => init.encryptDatagram({ srcPort: 1, dstPort: 2, payload: new Uint8Array() }))
      .toThrow(/nonce exhausted/);
  });

  it("FspSession endpoint data carries opaque payloads without service ports", async () => {
    const { FspSession, FSP_MSG_ENDPOINT_DATA } = await import("../src/index.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x35));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x53));

    const init = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const resp = new FspSession({ identity: b, role: "responder" });

    const m1 = init.buildMsg1(() => new Uint8Array(0));
    const m2 = resp.handleMsg1(m1, () => new Uint8Array(0));
    const m3 = init.handleMsg2(m2, () => new Uint8Array(0));
    resp.handleMsg3(m3);

    const payload = new TextEncoder().encode("opaque hashtree frame");
    const frame = init.encryptEndpointData(payload);
    const result = resp.decryptIncoming(frame);

    expect(result.msgType).toBe(FSP_MSG_ENDPOINT_DATA);
    expect(result.endpointData).toEqual(payload);
    expect(result.data).toBeUndefined();
  });

  it("carries link negotiation through the existing DataPacket service", async () => {
    const {
      FspSession,
      FSP_MSG_DATA,
      LINK_NEGOTIATION_SERVICE_PORT,
    } = await import("../src/index.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x36));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x54));
    const initiator = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const responder = new FspSession({ identity: b, role: "responder" });
    const msg1 = initiator.buildMsg1(() => new Uint8Array(0));
    const msg2 = responder.handleMsg1(msg1, () => new Uint8Array(0));
    const msg3 = initiator.handleMsg2(msg2, () => new Uint8Array(0));
    responder.handleMsg3(msg3);

    const payload = new TextEncoder().encode('{"kind":"offer"}');
    const frame = initiator.encryptDatagram({
      srcPort: LINK_NEGOTIATION_SERVICE_PORT,
      dstPort: LINK_NEGOTIATION_SERVICE_PORT,
      payload,
    });
    const result = responder.decryptIncoming(frame);

    expect(result.msgType).toBe(FSP_MSG_DATA);
    expect(result.data).toEqual({
      srcPort: LINK_NEGOTIATION_SERVICE_PORT,
      dstPort: LINK_NEGOTIATION_SERVICE_PORT,
      payload,
    });
    expect(result.endpointData).toBeUndefined();
  });

  it("FspSession accepts only an exact SessionMsg3 replay after establishment", async () => {
    const { FspSession } = await import("../src/fsp/session.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x61));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x83));
    const init = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const resp = new FspSession({ identity: b, role: "responder" });

    const msg1 = init.buildSessionSetup(() => new Uint8Array(0), a.nodeAddr, b.nodeAddr);
    const msg2 = resp.handleSessionSetup(msg1, () => new Uint8Array(0), b.nodeAddr);
    const msg3 = init.handleSessionAck(msg2, () => new Uint8Array(0));
    resp.handleSessionMsg3(msg3);
    expect(() => resp.handleSessionMsg3(msg3)).not.toThrow();

    const changed = new Uint8Array(msg3);
    changed[changed.length - 1] ^= 1;
    expect(() => resp.handleSessionMsg3(changed)).toThrow(
      "unexpected FSP Msg3 after establishment",
    );
  });

  it("FspSession resends the original SessionAck for duplicate SessionSetup", async () => {
    const { FspSession } = await import("../src/fsp/session.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x24));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x42));
    const init = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const resp = new FspSession({ identity: b, role: "responder" });

    const msg1 = init.buildSessionSetup(() => new Uint8Array(0), a.nodeAddr, b.nodeAddr);
    const msg2 = resp.handleSessionSetup(msg1, () => new Uint8Array(0), b.nodeAddr);
    expect(resp.handleSessionSetup(msg1, () => new Uint8Array(0), b.nodeAddr)).toEqual(msg2);

    const msg3 = init.handleSessionAck(msg2, () => new Uint8Array(0));
    resp.handleSessionMsg3(msg3);
    expect(resp.handleSessionSetup(msg1, () => new Uint8Array(0), b.nodeAddr)).toEqual(msg2);

    const frame = init.encryptEndpointData(new TextEncoder().encode("still established"));
    expect(new TextDecoder().decode(resp.decryptIncoming(frame).endpointData)).toBe(
      "still established",
    );
  });

  it("keeps routed session handshake flags zero and uses baseline encrypted framing", async () => {
    const {
      decodeFspEstablished,
      decodeSessionAck,
      decodeSessionSetup,
      FspSession,
    } = await import("../src/index.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x28));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x82));
    const init = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const resp = new FspSession({ identity: b, role: "responder" });

    const setup = init.buildSessionSetup(() => new Uint8Array(0), a.nodeAddr, b.nodeAddr);
    expect(decodeSessionSetup(setup).flags).toBe(0);
    const ack = resp.handleSessionSetup(setup, () => new Uint8Array(0), b.nodeAddr);
    expect(decodeSessionAck(ack).flags).toBe(0);
    const msg3 = init.handleSessionAck(ack, () => new Uint8Array(0));
    resp.handleSessionMsg3(msg3);

    expect(init.remoteSupportsDirectFspTransport).toBe(false);
    expect(resp.remoteSupportsDirectFspTransport).toBe(false);
    const fromInitiator = init.encryptEndpointData(Uint8Array.of(1, 2, 3));
    const fromResponder = resp.encryptEndpointData(Uint8Array.of(4, 5, 6));
    expect(decodeFspEstablished(fromInitiator)).toMatchObject({ flags: 0, counter: 0n });
    expect(decodeFspEstablished(fromResponder)).toMatchObject({ flags: 0, counter: 0n });
    expect(resp.decryptIncoming(fromInitiator).endpointData).toEqual(Uint8Array.of(1, 2, 3));
    expect(init.decryptIncoming(fromResponder).endpointData).toEqual(Uint8Array.of(4, 5, 6));
  });

  it("falls back when a routed session peer does not advertise direct FSP transport", async () => {
    const {
      decodeSessionAck,
      decodeSessionSetup,
      encodeSessionAck,
      encodeSessionSetup,
      FspSession,
    } = await import("../src/index.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x29));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x92));
    const init = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const resp = new FspSession({ identity: b, role: "responder" });

    const setup = decodeSessionSetup(
      init.buildSessionSetup(() => new Uint8Array(0), a.nodeAddr, b.nodeAddr),
    );
    const legacySetup = encodeSessionSetup({ ...setup, flags: 0 });
    const ack = decodeSessionAck(
      resp.handleSessionSetup(legacySetup, () => new Uint8Array(0), b.nodeAddr),
    );
    const legacyAck = encodeSessionAck({ ...ack, flags: 0 });
    const msg3 = init.handleSessionAck(legacyAck, () => new Uint8Array(0));
    resp.handleSessionMsg3(msg3);

    expect(init.remoteSupportsDirectFspTransport).toBe(false);
    expect(resp.remoteSupportsDirectFspTransport).toBe(false);
  });

  it("FspSession resends the original SessionMsg3 for duplicate SessionAck", async () => {
    const { FspSession } = await import("../src/fsp/session.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x27));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x72));
    const init = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const resp = new FspSession({ identity: b, role: "responder" });

    const msg1 = init.buildSessionSetup(() => new Uint8Array(0), a.nodeAddr, b.nodeAddr);
    const msg2 = resp.handleSessionSetup(msg1, () => new Uint8Array(0), b.nodeAddr);
    const msg3 = init.handleSessionAck(msg2, () => new Uint8Array(0));
    expect(init.handleSessionAck(msg2, () => new Uint8Array(0))).toEqual(msg3);

    const changed = new Uint8Array(msg2);
    changed[changed.length - 1] ^= 1;
    expect(() => init.handleSessionAck(changed, () => new Uint8Array(0))).toThrow(
      "unexpected FSP SessionAck after establishment",
    );
  });

  it("FspSession does not consume a counter when authentication fails", async () => {
    const { FspSession } = await import("../src/fsp/session.js");
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x26));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x62));
    const init = new FspSession({
      identity: a,
      role: "initiator",
      remotePubkey: b.publicKey,
    });
    const resp = new FspSession({ identity: b, role: "responder" });

    const msg1 = init.buildMsg1(() => new Uint8Array(0));
    const msg2 = resp.handleMsg1(msg1, () => new Uint8Array(0));
    const msg3 = init.handleMsg2(msg2, () => new Uint8Array(0));
    resp.handleMsg3(msg3);

    const frame = init.encryptEndpointData(new TextEncoder().encode("authenticated"));
    const corrupted = new Uint8Array(frame);
    corrupted[corrupted.length - 1] ^= 1;
    expect(() => resp.decryptIncoming(corrupted)).toThrow();
    expect(new TextDecoder().decode(resp.decryptIncoming(frame).endpointData)).toBe(
      "authenticated",
    );
  });
});

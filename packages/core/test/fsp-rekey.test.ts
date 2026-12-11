import { describe, expect, it } from "vitest";

import {
  FSP_FLAG_DIRECT_TRANSPORT,
  FSP_FLAG_K,
  FipsNode,
  FspSession,
  identityFromSecretKey,
  nodeAddrToHex,
  toHex,
} from "../src/index.js";

describe("FipsNode FSP rekey epochs", () => {
  it("promotes an authenticated K-bit epoch and drains delayed old traffic", async () => {
    const initiatorIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x31));
    const responderIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
    const node = new FipsNode({ identity: responderIdentity, transports: [] });
    const oldInitiator = new FspSession({
      identity: initiatorIdentity,
      role: "initiator",
      remotePubkey: responderIdentity.publicKey,
    });
    const oldResponder = new FspSession({ identity: responderIdentity, role: "responder" });
    const oldSetup = oldInitiator.buildSessionSetup(
      () => new Uint8Array(0),
      initiatorIdentity.nodeAddr,
      responderIdentity.nodeAddr,
    );
    const oldAck = oldResponder.handleSessionSetup(
      oldSetup,
      () => new Uint8Array(0),
      responderIdentity.nodeAddr,
    );
    oldResponder.handleSessionMsg3(oldInitiator.handleSessionAck(oldAck, () => new Uint8Array(0)));

    const sourceKey = nodeAddrToHex(initiatorIdentity.nodeAddr);
    const session = {
      remoteNodeAddr: initiatorIdentity.nodeAddr,
      remotePubkey: initiatorIdentity.publicKey,
      remotePubkeyHex: toHex(initiatorIdentity.publicKey),
      fsp: oldResponder,
      currentKBit: false,
    };
    const internal = node as any;
    internal.sessionManager.sessions.set(sourceKey, session);
    let routedReply: Uint8Array | undefined;
    internal.routing.sendFspToward = async (_addr: Uint8Array, reply: Uint8Array) => {
      routedReply = new Uint8Array(reply);
    };
    internal.routing.sendFspReplyToward = async (_addr: Uint8Array, reply: Uint8Array) => {
      routedReply = new Uint8Array(reply);
    };
    const received: string[] = [];
    node.on("endpointData", (event) => {
      received.push(new TextDecoder().decode((event as { payload: Uint8Array }).payload));
    });

    const rekeyInitiator = new FspSession({
      identity: initiatorIdentity,
      role: "initiator",
      remotePubkey: responderIdentity.publicKey,
    });
    const rekeySetup = rekeyInitiator.buildSessionSetup(
      () => new Uint8Array(0),
      initiatorIdentity.nodeAddr,
      responderIdentity.nodeAddr,
    );
    await internal.sessionManager.handleFromPeer({}, initiatorIdentity.nodeAddr, rekeySetup);
    const rekeyAck = routedReply!;
    routedReply = undefined;
    await internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      rekeyInitiator.handleSessionAck(rekeyAck, () => new Uint8Array(0)),
    );

    const promotedResponder = session.fsp;
    expect(promotedResponder).not.toBe(oldResponder);
    expect(session.pendingResponderFsp).toBeUndefined();
    expect(session.currentKBit).toBe(true);
    expect(session.previousFsp?.fsp).toBe(oldResponder);

    const immediateReply = session.fsp.encryptEndpointData(
      new TextEncoder().encode("reply-immediately-after-msg3"),
      FSP_FLAG_DIRECT_TRANSPORT | FSP_FLAG_K,
    );
    expect(new TextDecoder().decode(rekeyInitiator.decryptIncoming(immediateReply).endpointData)).toBe(
      "reply-immediately-after-msg3",
    );

    await internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      oldInitiator.encryptEndpointData(
        new TextEncoder().encode("old-before-cutover"),
        FSP_FLAG_DIRECT_TRANSPORT,
      ),
    );
    expect(session.fsp).toBe(promotedResponder);

    await internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      rekeyInitiator.encryptEndpointData(
        new TextEncoder().encode("new-promotes"),
        FSP_FLAG_DIRECT_TRANSPORT | FSP_FLAG_K,
      ),
    );
    expect(session.currentKBit).toBe(true);
    expect(session.fsp).toBe(promotedResponder);
    expect(session.previousFsp?.fsp).toBe(oldResponder);

    await internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      oldInitiator.encryptEndpointData(
        new TextEncoder().encode("old-during-drain"),
        FSP_FLAG_DIRECT_TRANSPORT,
      ),
    );
    expect(received).toEqual(["old-before-cutover", "new-promotes", "old-during-drain"]);
    const report = new DataView(session.receiverReports!.build(performance.now())!.buffer);
    expect(report.getBigUint64(2, true)).toBe(0n); // Current epoch's only received counter
    expect(report.getBigUint64(10, true)).toBe(3n); // Includes both authenticated draining records
    expect(report.getUint32(58, true)).toBe(1);

    const reply = session.fsp.encryptEndpointData(
      new TextEncoder().encode("reply-on-new-epoch"),
      FSP_FLAG_DIRECT_TRANSPORT | (session.currentKBit ? FSP_FLAG_K : 0),
    );
    expect(new TextDecoder().decode(rekeyInitiator.decryptIncoming(reply).endpointData)).toBe(
      "reply-on-new-epoch",
    );
  });

  it("resets K to zero when the same remote identity restarts with a new epoch", async () => {
    const initiatorIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x41));
    const responderIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x83));
    const node = new FipsNode({ identity: responderIdentity, transports: [] });
    const oldInitiator = new FspSession({
      identity: initiatorIdentity,
      role: "initiator",
      remotePubkey: responderIdentity.publicKey,
      localEpoch: new Uint8Array(8).fill(1),
    });
    const oldResponder = new FspSession({
      identity: responderIdentity,
      role: "responder",
      localEpoch: new Uint8Array(8).fill(9),
    });
    const oldSetup = oldInitiator.buildSessionSetup(
      () => new Uint8Array(0),
      initiatorIdentity.nodeAddr,
      responderIdentity.nodeAddr,
    );
    const oldAck = oldResponder.handleSessionSetup(
      oldSetup,
      () => new Uint8Array(0),
      responderIdentity.nodeAddr,
    );
    oldResponder.handleSessionMsg3(oldInitiator.handleSessionAck(oldAck, () => new Uint8Array(0)));

    const sourceKey = nodeAddrToHex(initiatorIdentity.nodeAddr);
    const session = {
      remoteNodeAddr: initiatorIdentity.nodeAddr,
      remotePubkey: initiatorIdentity.publicKey,
      remotePubkeyHex: toHex(initiatorIdentity.publicKey),
      fsp: oldResponder,
      currentKBit: true,
      previousFsp: {
        fsp: oldResponder,
        kBit: false,
        expiresAtMs: Date.now() + 45_000,
      },
    };
    const internal = node as any;
    internal.sessionManager.sessions.set(sourceKey, session);
    let routedReply: Uint8Array | undefined;
    internal.routing.sendFspReplyToward = async (_addr: Uint8Array, reply: Uint8Array) => {
      routedReply = new Uint8Array(reply);
    };

    const restartedInitiator = new FspSession({
      identity: initiatorIdentity,
      role: "initiator",
      remotePubkey: responderIdentity.publicKey,
      localEpoch: new Uint8Array(8).fill(2),
    });
    const restartSetup = restartedInitiator.buildSessionSetup(
      () => new Uint8Array(0),
      initiatorIdentity.nodeAddr,
      responderIdentity.nodeAddr,
    );
    await internal.sessionManager.handleFromPeer({}, initiatorIdentity.nodeAddr, restartSetup);
    await internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      restartedInitiator.handleSessionAck(routedReply!, () => new Uint8Array(0)),
    );

    expect(session.fsp).not.toBe(oldResponder);
    expect(session.pendingResponderFsp).toBeUndefined();
    expect(session.previousFsp).toBeUndefined();
    expect(session.currentKBit).toBe(false);
    const reply = session.fsp.encryptEndpointData(
      new TextEncoder().encode("reply-after-restart"),
      FSP_FLAG_DIRECT_TRANSPORT,
    );
    expect(new TextDecoder().decode(restartedInitiator.decryptIncoming(reply).endpointData)).toBe(
      "reply-after-restart",
    );
  });

  it("adopts the K-bit of a frame that authenticates against the current session", async () => {
    const initiatorIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x31));
    const responderIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
    const node = new FipsNode({ identity: responderIdentity, transports: [] });
    const establish = () => {
      const initiator = new FspSession({
        identity: initiatorIdentity,
        role: "initiator",
        remotePubkey: responderIdentity.publicKey,
      });
      const responder = new FspSession({ identity: responderIdentity, role: "responder" });
      const ack = responder.handleSessionSetup(
        initiator.buildSessionSetup(() => new Uint8Array(0), initiatorIdentity.nodeAddr, responderIdentity.nodeAddr),
        () => new Uint8Array(0),
        responderIdentity.nodeAddr,
      );
      responder.handleSessionMsg3(initiator.handleSessionAck(ack, () => new Uint8Array(0)));
      return { initiator, responder };
    };
    const current = establish();
    const unrelated = establish();
    const session = {
      remoteNodeAddr: initiatorIdentity.nodeAddr,
      remotePubkey: initiatorIdentity.publicKey,
      remotePubkeyHex: toHex(initiatorIdentity.publicKey),
      fsp: current.responder,
      currentKBit: false,
    };
    const internal = node as any;
    internal.sessionManager.sessions.set(nodeAddrToHex(initiatorIdentity.nodeAddr), session);
    const received: string[] = [];
    node.on("endpointData", (event) => {
      received.push(new TextDecoder().decode((event as { payload: Uint8Array }).payload));
    });
    const send = (fsp: FspSession, text: string) => internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      fsp.encryptEndpointData(new TextEncoder().encode(text), FSP_FLAG_DIRECT_TRANSPORT | FSP_FLAG_K),
    );

    // A K=1 frame that does not authenticate is still refused and changes nothing.
    await expect(send(unrelated.initiator, "forged")).rejects.toThrow("FSP Established epoch mismatch");
    expect(session.currentKBit).toBe(false);

    await send(current.initiator, "after-peer-cutover");
    expect(received).toEqual(["after-peer-cutover"]);
    expect(session.currentKBit).toBe(true);
    expect(session.fsp).toBe(current.responder);
  });

  it("tries the current session when the K-bit points at a pending rekey that cannot open the frame", async () => {
    const initiatorIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x31));
    const responderIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
    const node = new FipsNode({ identity: responderIdentity, transports: [] });
    const establish = () => {
      const initiator = new FspSession({
        identity: initiatorIdentity,
        role: "initiator",
        remotePubkey: responderIdentity.publicKey,
      });
      const responder = new FspSession({ identity: responderIdentity, role: "responder" });
      const ack = responder.handleSessionSetup(
        initiator.buildSessionSetup(() => new Uint8Array(0), initiatorIdentity.nodeAddr, responderIdentity.nodeAddr),
        () => new Uint8Array(0),
        responderIdentity.nodeAddr,
      );
      responder.handleSessionMsg3(initiator.handleSessionAck(ack, () => new Uint8Array(0)));
      return { initiator, responder };
    };
    const current = establish();
    const pending = establish();
    const session = {
      remoteNodeAddr: initiatorIdentity.nodeAddr,
      remotePubkey: initiatorIdentity.publicKey,
      remotePubkeyHex: toHex(initiatorIdentity.publicKey),
      fsp: current.responder,
      currentKBit: false,
      pendingResponderFsp: pending.responder as FspSession | undefined,
    };
    const internal = node as any;
    internal.sessionManager.sessions.set(nodeAddrToHex(initiatorIdentity.nodeAddr), session);
    const received: string[] = [];
    node.on("endpointData", (event) => {
      received.push(new TextDecoder().decode((event as { payload: Uint8Array }).payload));
    });
    const send = (fsp: FspSession, text: string, flags: number) => internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      fsp.encryptEndpointData(new TextEncoder().encode(text), FSP_FLAG_DIRECT_TRANSPORT | flags),
    );

    await send(current.initiator, "old-epoch-at-k1", FSP_FLAG_K);
    expect(session.fsp).toBe(current.responder);
    expect(session.pendingResponderFsp).toBe(pending.responder);
    expect(session.currentKBit).toBe(true);

    // The peer's cutover toggles from 1 to 0; the pending slot now carries 0.
    await send(pending.initiator, "new-epoch-at-k0", 0);
    expect(session.fsp).toBe(pending.responder);
    expect(session.pendingResponderFsp).toBeUndefined();
    expect(session.currentKBit).toBe(false);
    expect(received).toEqual(["old-epoch-at-k1", "new-epoch-at-k0"]);
  });

  it("queues a new-epoch frame at the current K-bit while the pending rekey is still handshaking", async () => {
    const initiatorIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x31));
    const responderIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
    const node = new FipsNode({ identity: responderIdentity, transports: [] });
    const handshake = () => {
      const initiator = new FspSession({
        identity: initiatorIdentity,
        role: "initiator",
        remotePubkey: responderIdentity.publicKey,
      });
      const responder = new FspSession({ identity: responderIdentity, role: "responder" });
      const ack = responder.handleSessionSetup(
        initiator.buildSessionSetup(() => new Uint8Array(0), initiatorIdentity.nodeAddr, responderIdentity.nodeAddr),
        () => new Uint8Array(0),
        responderIdentity.nodeAddr,
      );
      const msg3 = initiator.handleSessionAck(ack, () => new Uint8Array(0));
      return { initiator, responder, msg3 };
    };
    const current = handshake();
    current.responder.handleSessionMsg3(current.msg3);
    const pending = handshake();
    const session = {
      remoteNodeAddr: initiatorIdentity.nodeAddr,
      remotePubkey: initiatorIdentity.publicKey,
      remotePubkeyHex: toHex(initiatorIdentity.publicKey),
      fsp: current.responder,
      currentKBit: false,
      pendingResponderFsp: pending.responder as FspSession | undefined,
      earlyEstablishedRecords: undefined as unknown[] | undefined,
    };
    const internal = node as any;
    internal.sessionManager.sessions.set(nodeAddrToHex(initiatorIdentity.nodeAddr), session);
    const received: string[] = [];
    node.on("endpointData", (event) => {
      received.push(new TextDecoder().decode((event as { payload: Uint8Array }).payload));
    });

    // Advance current epoch's counter 0 first so counter-0 on the new epoch hits replay on current.
    await internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      current.initiator.encryptEndpointData(new TextEncoder().encode("old-epoch-0"), FSP_FLAG_DIRECT_TRANSPORT),
    );
    await internal.sessionManager.handleFromPeer(
      {},
      initiatorIdentity.nodeAddr,
      pending.initiator.encryptEndpointData(new TextEncoder().encode("before-our-msg3"), FSP_FLAG_DIRECT_TRANSPORT),
    );
    expect(pending.responder.state).toBe("handshaking");
    expect(session.earlyEstablishedRecords).toHaveLength(1);

    await internal.sessionManager.handleFromPeer({}, initiatorIdentity.nodeAddr, pending.msg3);
    expect(received).toEqual(["old-epoch-0", "before-our-msg3"]);
    expect(session.currentKBit).toBe(false);
  });

  it("keeps the replay error for a replayed frame on the hinted slot when no rekey is handshaking", async () => {
    const initiatorIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x31));
    const responderIdentity = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
    const node = new FipsNode({ identity: responderIdentity, transports: [] });
    const initiator = new FspSession({
      identity: initiatorIdentity,
      role: "initiator",
      remotePubkey: responderIdentity.publicKey,
    });
    const responder = new FspSession({ identity: responderIdentity, role: "responder" });
    const ack = responder.handleSessionSetup(
      initiator.buildSessionSetup(() => new Uint8Array(0), initiatorIdentity.nodeAddr, responderIdentity.nodeAddr),
      () => new Uint8Array(0),
      responderIdentity.nodeAddr,
    );
    responder.handleSessionMsg3(initiator.handleSessionAck(ack, () => new Uint8Array(0)));
    const session = {
      remoteNodeAddr: initiatorIdentity.nodeAddr,
      remotePubkey: initiatorIdentity.publicKey,
      remotePubkeyHex: toHex(initiatorIdentity.publicKey),
      fsp: responder,
      currentKBit: false,
    };
    const internal = node as any;
    internal.sessionManager.sessions.set(nodeAddrToHex(initiatorIdentity.nodeAddr), session);
    const frame = initiator.encryptEndpointData(new TextEncoder().encode("once"), FSP_FLAG_DIRECT_TRANSPORT);
    await internal.sessionManager.handleFromPeer({}, initiatorIdentity.nodeAddr, frame);
    await expect(internal.sessionManager.handleFromPeer({}, initiatorIdentity.nodeAddr, frame))
      .rejects.toThrow("FSP replay/duplicate counter");
  });
});

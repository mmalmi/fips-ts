import { afterEach, describe, expect, it, vi } from "vitest";

import {
  BinaryReader,
  BloomFilter,
  FipsNode,
  FmpLink,
  FSP_FLAG_CP,
  LinkMessageType,
  NoiseHandshake,
  buildFilterAnnounce,
  buildTreeAnnounce,
  decodeLinkNegotiationMessage,
  decodeTreeAnnounce,
  encodeFilterAnnounce,
  encodeFspEstablished,
  encodeLookupRequestPayload,
  encodeLookupResponsePayload,
  encodeSessionDatagram,
  encodeTreeAnnounce,
  fromHex,
  identityFromSecretKey,
  nodeAddrToHex,
  noopLogger,
  toHex,
  validateTreeAnnounceSemantics,
} from "../src/index.js";
import { DirectFspTransportReassembler } from "../src/fsp/directTransport.js";
import { FspSession } from "../src/fsp/session.js";
import { BloomRouting } from "../src/node/BloomRouting.js";
import { FipsRouting } from "../src/node/FipsRouting.js";
import { FmpTransportPacketProcessor } from "../src/node/FmpTransportPacketProcessor.js";
import { FspSessionManager } from "../src/node/FspSessionManager.js";
import type { AdjacentPeer } from "../src/node/PeerState.js";
import { transportAddressKey, type Transport } from "../src/transport/types.js";

const oddSecret = fromHex("b102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fb0");
const evenSecret = fromHex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));

const processors: FmpTransportPacketProcessor[] = [];
const managers: FspSessionManager[] = [];

afterEach(() => {
  for (const p of processors.splice(0)) p.clear();
  for (const m of managers.splice(0)) m.stop();
  vi.useRealTimers();
});

describe("security audit regressions: NoiseHandshake", () => {
  it("rejects unauthenticated 33-byte empty-payload IK msg2 and XK msg2", async () => {
    const a = await identityFromSecretKey(evenSecret);
    const b = await identityFromSecretKey(oddSecret);
    const fakeEphemeral = (await identityFromSecretKey(new Uint8Array(32).fill(0x77))).publicKey;

    const ik = new NoiseHandshake({ pattern: "IK", role: "initiator", identity: a, remoteStatic: b.publicKey });
    ik.writeMessage(new Uint8Array(8));
    expect(() => ik.readMessage(fakeEphemeral)).toThrow();

    const xk = new NoiseHandshake({ pattern: "XK", role: "initiator", identity: a, remoteStatic: b.publicKey });
    xk.writeMessage(new Uint8Array(0));
    expect(() => xk.readMessage(fakeEphemeral)).toThrow();
  });

  it("rejects premature splitTxRx and malformed responder static keys", async () => {
    const a = await identityFromSecretKey(evenSecret);
    const b = await identityFromSecretKey(oddSecret);
    const ik = new NoiseHandshake({ pattern: "IK", role: "initiator", identity: a, remoteStatic: b.publicKey });
    expect(() => ik.splitTxRx()).toThrow(/incomplete/);
    ik.writeMessage(new Uint8Array(8));
    expect(() => ik.splitTxRx()).toThrow(/incomplete/);

    expect(() => new NoiseHandshake({
      pattern: "IK", role: "initiator", identity: a, remoteStatic: b.xOnlyPubkey,
    })).toThrow(/33-byte compressed/);
  });
});

describe("security audit regressions: FMP packet processor", () => {
  it("never displaces or drains an established link belonging to a different identity", async () => {
    const local = await identityFromSecretKey(evenSecret);
    const peerB = await identityFromSecretKey(oddSecret);
    const peerC = await identityFromSecretKey(new Uint8Array(32).fill(0x42));
    const localEpoch = new Uint8Array(8).fill(1);
    const transport = {
      type: "ethernet", mtu: 1200, send: async () => {},
    } as unknown as Transport;

    // Establish a legitimate link with peerC at addrC.
    const linkC = new FmpLink({ identity: local, role: "responder", localEpoch, sessionIdx: 100 });
    const remoteC = new FmpLink({
      identity: peerC, role: "initiator", remotePubkey: local.publicKey,
      localEpoch: new Uint8Array(8).fill(3), sessionIdx: 200,
    });
    const m1c = remoteC.buildMsg1(rand).packet;
    const m2c = linkC.handleMsg1(m1c, rand).reply!;
    remoteC.handleMsg2(m2c);

    // Establish an initiator link with peerB at addrB.
    const linkB = new FmpLink({
      identity: local, role: "initiator", remotePubkey: peerB.publicKey, localEpoch, sessionIdx: 101,
    });
    const remoteB = new FmpLink({
      identity: peerB, role: "responder", localEpoch: new Uint8Array(8).fill(2), sessionIdx: 201,
    });
    linkB.handleMsg2(remoteB.handleMsg1(linkB.buildMsg1(rand).packet, rand).reply!);

    const addrC = { transport: "ethernet", addr: "aa:bb:cc:dd:ee:01" };
    const addrB = { transport: "ethernet", addr: "aa:bb:cc:dd:ee:02" };
    const entryC: AdjacentPeer = { pubkey: peerC.publicKey, pubkeyHex: toHex(peerC.publicKey), remoteAddr: addrC, transport, link: linkC };
    const entryB: AdjacentPeer = { pubkey: peerB.publicKey, pubkeyHex: toHex(peerB.publicKey), remoteAddr: addrB, transport, link: linkB };
    const peers = new Map([
      [transportAddressKey(addrC), entryC],
      [transportAddressKey(addrB), entryB],
    ]);
    const processor = new FmpTransportPacketProcessor({
      identity: local, startupEpoch: localEpoch, nextSessionIdx: () => 500, randomBytes: rand,
      logger: noopLogger, peers,
      peersByPubkey: new Map([[entryC.pubkeyHex, entryC], [entryB.pubkeyHex, entryB]]),
      peersByNodeAddr: new Map([[nodeAddrToHex(peerC.nodeAddr), entryC], [nodeAddrToHex(peerB.nodeAddr), entryB]]),
      routing: { scheduleTreeAnnounce() {}, handleLinkMessage: async () => {} } as never,
      sessionManager: { closePeerSessions() {} } as never,
      emitError() {}, emitPeer() {}, removePeerPath() {}, handlePeerRestart() {},
    });
    processors.push(processor);

    // Even if Msg2 for peerB arrived claiming addrC, peerC must NOT be displaced or drained onto peerB.
    (processor as unknown as { retireDisplacedMsg2Peer(addr: typeof addrC, peer: AdjacentPeer): void })
      .retireDisplacedMsg2Peer(addrC, entryB);

    expect(peers.get(transportAddressKey(addrC))).toBe(entryC);
    expect(entryB.drainingResponderLinks).toBeUndefined();
  });

  it("enforces retired-epoch replay protection and restart cleanup across key parity for odd-parity peers", async () => {
    const local = await identityFromSecretKey(evenSecret);
    const remote = await identityFromSecretKey(oddSecret);
    expect(remote.publicKey[0]).toBe(0x03);
    const evenAdvertised = Uint8Array.from(remote.publicKey);
    evenAdvertised[0] = 0x02;

    const localEpoch = new Uint8Array(8).fill(0x01);
    const epoch1 = new Uint8Array(8).fill(0x11);
    const epoch2 = new Uint8Array(8).fill(0x22);
    const sent: Uint8Array[] = [];
    const transport = {
      type: "memory", mtu: 1200, send: async (_addr: unknown, pkt: Uint8Array) => { sent.push(pkt); },
    } as unknown as Transport;

    // Initial link initiated with normalized 02... parity during epoch1.
    const initLink = new FmpLink({
      identity: local, role: "initiator", remotePubkey: evenAdvertised, localEpoch, sessionIdx: 1,
    });
    const remoteEpoch1 = new FmpLink({
      identity: remote, role: "responder", localEpoch: epoch1, sessionIdx: 2,
    });
    initLink.handleMsg2(remoteEpoch1.handleMsg1(initLink.buildMsg1(rand).packet, rand).reply!);
    const addr1 = { transport: "memory", addr: toHex(evenAdvertised) };
    const peer1: AdjacentPeer = { pubkey: evenAdvertised, pubkeyHex: toHex(evenAdvertised), remoteAddr: addr1, transport, link: initLink };
    const peers = new Map([[transportAddressKey(addr1), peer1]]);
    const peersByPubkey = new Map([[peer1.pubkeyHex, peer1]]);
    const peersByNodeAddr = new Map([[nodeAddrToHex(remote.nodeAddr), peer1]]);
    let nextIdx = 10;
    const processor = new FmpTransportPacketProcessor({
      identity: local, startupEpoch: localEpoch, nextSessionIdx: () => nextIdx++, randomBytes: rand,
      logger: noopLogger, peers, peersByPubkey, peersByNodeAddr,
      routing: { scheduleTreeAnnounce() {}, removePeer() {}, resetLookupBackoff() {}, replayPendingLookupsFor: async () => {}, handleLinkMessage: async () => {} } as never,
      sessionManager: { closePeerSessions() {} } as never,
      emitError() {}, emitPeer() {}, removePeerPath() {}, handlePeerRestart() {},
    });
    processors.push(processor);
    // Record epoch1 under the 02... initiator key.
    (processor as unknown as { rememberPeer(p: AdjacentPeer): void }).rememberPeer(peer1);

    // Remote restarts with epoch2 and sends Msg1 carrying its true 03... static key on a new address.
    const addr2 = { transport: "memory", addr: toHex(remote.publicKey) };
    const remoteEpoch2 = new FmpLink({
      identity: remote, role: "initiator", remotePubkey: local.publicKey, localEpoch: epoch2, sessionIdx: 3,
    });
    processor.process(transport, { transportType: "memory", remoteAddr: addr2, data: remoteEpoch2.buildMsg1(rand).packet, receivedAtMs: Date.now() });
    expect(sent).toHaveLength(1);
    // Restart cleanup must have removed the old 02... path and closed initLink.
    expect(peers.has(transportAddressKey(addr1))).toBe(false);
    expect(initLink.state).toBe("closed");

    // Now an attacker replays a captured Msg1 from retired epoch1 (with 03... parity).
    sent.length = 0;
    const replayedOld = new FmpLink({
      identity: remote, role: "initiator", remotePubkey: local.publicKey, localEpoch: epoch1, sessionIdx: 4,
    });
    processor.process(transport, {
      transportType: "memory",
      remoteAddr: { transport: "memory", addr: "replay-addr" },
      data: replayedOld.buildMsg1(rand).packet,
      receivedAtMs: Date.now(),
    });
    expect(sent).toHaveLength(0);
    // The active epoch2 link must remain intact.
    expect(peers.get(transportAddressKey(addr2))?.link.state).toBe("established");
  });

  it("does not leak peer entries in peers map when invalid Msg1 packets arrive from unknown addresses", async () => {
    const local = await identityFromSecretKey(evenSecret);
    const transport = { type: "ethernet", mtu: 1200, send: async () => {} } as unknown as Transport;
    const peers = new Map<string, AdjacentPeer>();
    const processor = new FmpTransportPacketProcessor({
      identity: local, startupEpoch: new Uint8Array(8).fill(1), nextSessionIdx: () => 1, randomBytes: rand,
      logger: noopLogger, peers, peersByPubkey: new Map(), peersByNodeAddr: new Map(),
      routing: { scheduleTreeAnnounce() {}, handleLinkMessage: async () => {} } as never,
      sessionManager: { closePeerSessions() {} } as never,
      emitError() {}, emitPeer() {}, removePeerPath() {}, handlePeerRestart() {},
    });
    processors.push(processor);

    // 114-byte malformed FMP Msg1 (phase=1, flags=0, payload_len=110, random garbage noise payload).
    const bogus = new Uint8Array(114);
    bogus[0] = 0x01;
    bogus[2] = 110;
    for (let i = 0; i < 20; i++) {
      processor.process(transport, {
        transportType: "ethernet",
        remoteAddr: { transport: "ethernet", addr: `02:00:00:00:00:${i.toString(16).padStart(2, "0")}` },
        data: bogus,
        receivedAtMs: Date.now(),
      });
    }
    expect(peers.size).toBe(0);
  });
});

describe("security audit regressions: Bloom filter anti-poisoning", () => {
  it("rejects mismatched hashCount in BloomFilter.merge and BloomRouting.handle", async () => {
    const f5 = BloomFilter.withParams(8192, 5);
    const f255 = BloomFilter.withParams(8192, 255);
    expect(() => f5.merge(f255)).toThrow(/hashCount mismatch/);

    const local = await identityFromSecretKey(evenSecret);
    const remote = await identityFromSecretKey(oddSecret);
    const peer = { pubkey: remote.publicKey, pubkeyHex: toHex(remote.publicKey), link: { state: "established" } } as AdjacentPeer;
    const routing = new BloomRouting({
      identity: local, forwarding: true, logger: noopLogger,
      getPeers: () => [peer], isTreePeer: () => true,
      sendLinkMessage: async () => {}, emitError: () => {},
    });

    // Craft a near-full filter with hashCount=255 whose FPR at k=255 is < 0.20,
    // which would poison a k=5 filter with ~96% FPR if merged.
    const poisonedBytes = new Uint8Array(1024).fill(0xff);
    poisonedBytes.fill(0x00, 0, 8); // 8128/8192 bits set -> (8128/8192)^255 = 0.135 <= 0.20
    const poisoned = BloomFilter.fromBytes(poisonedBytes, 255);
    const payload = encodeFilterAnnounce(buildFilterAnnounce(poisoned, 1n)).subarray(1);
    await routing.handle(peer, payload);
    expect(peer.inboundFilter).toBeUndefined();
    expect(peer.inboundFilterSequence).toBeUndefined();
    routing.stop();
  });
});

describe("security audit regressions: FSP session manager", () => {
  it("ignores replayed SessionMsg3 without reinforcing reverse routes or re-emitting established", async () => {
    const local = await identityFromSecretKey(evenSecret);
    const remote = await identityFromSecretKey(oddSecret);
    const honestPeer = { pubkey: remote.publicKey, pubkeyHex: toHex(remote.publicKey) } as AdjacentPeer;
    const attacker = await identityFromSecretKey(new Uint8Array(32).fill(0x99));
    const attackerPeer = { pubkey: attacker.publicKey, pubkeyHex: toHex(attacker.publicKey) } as AdjacentPeer;

    const replies: Uint8Array[] = [];
    const learned: AdjacentPeer[] = [];
    const events: string[] = [];
    const manager = new FspSessionManager({
      identity: local, localEpoch: new Uint8Array(8).fill(1), random: { bytes: rand }, logger: noopLogger,
      routing: {
        coords: [local.nodeAddr], hasUsableRoute: () => true, coordinatesFor: () => undefined,
        learnReverseRoute: (_dest: string, hop: AdjacentPeer) => { learned.push(hop); },
        sendFspReplyToward: async (_addr: Uint8Array, frame: Uint8Array) => { replies.push(frame); },
        sendFspToward: async () => {},
      } as never,
      getPeerByNodeAddr: () => undefined, emitDatagram() {}, emitEndpointData() {},
      handleLinkNegotiation: async () => {},
      emitSession: (ev) => { events.push(ev.state); },
    });
    managers.push(manager);

    const initiator = new FspSession({
      identity: remote, role: "initiator", remotePubkey: local.publicKey, localEpoch: new Uint8Array(8).fill(2),
    });
    const setup = initiator.buildSessionSetup(rand, [remote.nodeAddr], [local.nodeAddr]);
    await manager.handleFromPeer(honestPeer, remote.nodeAddr, setup);
    const msg3 = initiator.handleSessionAck(replies[0]!, rand);
    await manager.handleFromPeer(honestPeer, remote.nodeAddr, msg3);
    expect(learned).toEqual([honestPeer]);
    expect(events).toEqual(["establishing", "established"]);

    // Attacker replays exact captured Msg3 over attackerPeer.
    await manager.handleFromPeer(attackerPeer, remote.nodeAddr, msg3);
    expect(learned).toEqual([honestPeer]);
    expect(events).toEqual(["establishing", "established"]);
  });

  it("caps pending inbound FSP responder sessions and expires abandoned handshakes", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(evenSecret);
    const remote = await identityFromSecretKey(oddSecret);
    const peer = { pubkey: remote.publicKey, pubkeyHex: toHex(remote.publicKey) } as AdjacentPeer;

    const manager = new FspSessionManager({
      identity: local, localEpoch: new Uint8Array(8).fill(1), random: { bytes: rand }, logger: noopLogger,
      routing: {
        coords: [local.nodeAddr], hasUsableRoute: () => true, coordinatesFor: () => undefined,
        learnReverseRoute() {}, sendFspReplyToward: async () => {}, sendFspToward: async () => {},
      } as never,
      getPeerByNodeAddr: () => undefined, emitDatagram() {}, emitEndpointData() {},
      handleLinkNegotiation: async () => {}, emitSession() {},
    });
    managers.push(manager);

    const initiator = new FspSession({ identity: remote, role: "initiator", remotePubkey: local.publicKey });
    const setup = initiator.buildSessionSetup(rand, [remote.nodeAddr], [local.nodeAddr]);

    for (let i = 0; i < 128; i++) {
      const fakeSrc = new Uint8Array(16);
      fakeSrc[0] = i & 0xff;
      fakeSrc[1] = (i >>> 8) & 0xff;
      await manager.handleFromPeer(peer, fakeSrc, setup);
    }
    const overflowSrc = new Uint8Array(16).fill(0xff);
    await expect(manager.handleFromPeer(peer, overflowSrc, setup)).rejects.toThrow(/too many pending FSP responder/);

    // After the handshake timeout, abandoned responder sessions are cleaned up.
    await vi.advanceTimersByTimeAsync(15_000);
    const sessions = (manager as unknown as { sessions: Map<string, unknown> }).sessions;
    expect(sessions.size).toBe(0);
  }, 15_000);
});

describe("security audit regressions: FipsRouting & TreeAnnounce & codecs", () => {
  it("prevents unauthenticated FSP_FLAG_CP frames and SessionSetup from overwriting coordCache", async () => {
    const local = await identityFromSecretKey(evenSecret);
    const victim = await identityFromSecretKey(oddSecret);
    const root = await identityFromSecretKey(new Uint8Array(32).fill(0x01));
    const peer = { pubkey: victim.publicKey, pubkeyHex: toHex(victim.publicKey), link: { state: "established" } } as AdjacentPeer;

    const node = new FipsNode({ identity: local, transports: [], routingMode: "tree" });
    const internal = node as unknown as {
      routing: FipsRouting & { coordCache: Map<string, Uint8Array[]> };
    };
    const realCoords = [victim.nodeAddr, root.nodeAddr];
    internal.routing.coordCache.set(nodeAddrToHex(victim.nodeAddr), realCoords);

    // Forged FSP Established with FSP_FLAG_CP and bogus coordinates for victim and local.
    const bogusRoot = new Uint8Array(16).fill(0xee);
    const forged = encodeFspEstablished({
      flags: FSP_FLAG_CP, counter: 0n, payloadLen: 0,
      srcCoords: [victim.nodeAddr, bogusRoot], destCoords: [local.nodeAddr, bogusRoot],
      ciphertext: new Uint8Array(16),
    });
    const datagram = encodeSessionDatagram({
      ttl: 8, pathMtu: 1200, srcAddr: victim.nodeAddr, destAddr: local.nodeAddr, payload: forged,
    }).subarray(1);
    await internal.routing.handleLinkMessage(peer, LinkMessageType.SessionDatagram, datagram).catch(() => {});

    expect(internal.routing.coordinatesFor(nodeAddrToHex(victim.nodeAddr))).toEqual(realCoords);
    expect(internal.routing.coordinatesFor(nodeAddrToHex(local.nodeAddr))).toBeUndefined();

    // Spoofed SessionSetup must not overwrite victim's existing coordinates either.
    const spoofer = new FspSession({ identity: victim, role: "initiator", remotePubkey: local.publicKey });
    const spoofedSetup = spoofer.buildSessionSetup(rand, [victim.nodeAddr, bogusRoot], [local.nodeAddr, bogusRoot]);
    const setupDatagram = encodeSessionDatagram({
      ttl: 8, pathMtu: 1200, srcAddr: victim.nodeAddr, destAddr: local.nodeAddr, payload: spoofedSetup,
    }).subarray(1);
    await internal.routing.handleLinkMessage(peer, LinkMessageType.SessionDatagram, setupDatagram).catch(() => {});

    expect(internal.routing.coordinatesFor(nodeAddrToHex(victim.nodeAddr))).toEqual(realCoords);
    expect(internal.routing.coordinatesFor(nodeAddrToHex(local.nodeAddr))).toBeUndefined();
    await node.stop();
  });

  it("commits authenticated SessionSetup and FSP_FLAG_CP coordinates before callbacks", async () => {
    const local = await identityFromSecretKey(evenSecret);
    const remote = await identityFromSecretKey(oddSecret);
    const oldRoot = new Uint8Array(16).fill(0x01);
    const newRoot = new Uint8Array(16).fill(0x02);
    const thirdRoot = new Uint8Array(16).fill(0x03);
    const sentToPeer: Uint8Array[] = [];
    const peer = {
      pubkey: remote.publicKey,
      pubkeyHex: toHex(remote.publicKey),
      remoteAddr: { transport: "memory", addr: toHex(remote.publicKey) },
      transport: {
        type: "memory",
        mtu: 1400,
        send: async (_addr: unknown, frame: Uint8Array) => { sentToPeer.push(frame); },
      },
      link: {
        state: "established",
        encryptOutgoing: (payload: Uint8Array) => payload,
      },
    } as unknown as AdjacentPeer;

    const node = new FipsNode({ identity: local, transports: [], routingMode: "tree" });
    const internal = node as unknown as {
      routing: FipsRouting & { coordCache: Map<string, Uint8Array[]> };
    };
    const remoteHex = nodeAddrToHex(remote.nodeAddr);
    const staleCoords = [remote.nodeAddr, oldRoot];
    const freshCoords = [remote.nodeAddr, newRoot];
    const cpCoords = [remote.nodeAddr, thirdRoot];
    internal.routing.coordCache.set(remoteHex, staleCoords);

    let coordsOnEstablished: Uint8Array[] | undefined;
    node.on("session", (event) => {
      if (event.state === "established") coordsOnEstablished = internal.routing.coordinatesFor(remoteHex);
    });
    let coordsOnService: Uint8Array[] | undefined;
    node.registerService(9000, async () => {
      coordsOnService = internal.routing.coordinatesFor(remoteHex);
    });

    const initiator = new FspSession({ identity: remote, role: "initiator", remotePubkey: local.publicKey });
    const setup = initiator.buildSessionSetup(rand, freshCoords, [local.nodeAddr]);
    await internal.routing.handleLinkMessage(
      peer, LinkMessageType.SessionDatagram,
      encodeSessionDatagram({ ttl: 8, pathMtu: 1200, srcAddr: remote.nodeAddr, destAddr: local.nodeAddr, payload: setup }).subarray(1),
    );
    // Still unauthenticated before SessionMsg3: existing coordinates stay intact.
    expect(internal.routing.coordinatesFor(remoteHex)).toEqual(staleCoords);
    expect(sentToPeer).toHaveLength(1);

    // Unwrap SessionAck payload (skip SessionDatagram header: ttl(1)+mtu(2)+src(16)+dst(16) = 35 bytes).
    const ackPayload = sentToPeer[0]!.subarray(35);
    const msg3 = initiator.handleSessionAck(ackPayload, rand);
    await internal.routing.handleLinkMessage(
      peer, LinkMessageType.SessionDatagram,
      encodeSessionDatagram({ ttl: 8, pathMtu: 1200, srcAddr: remote.nodeAddr, destAddr: local.nodeAddr, payload: msg3 }).subarray(1),
    );
    // Once SessionMsg3 authenticates the handshake, fresh coordinates are visible before emitSession.
    expect(coordsOnEstablished).toEqual(freshCoords);

    // Authenticated FSP_FLAG_CP datagram updates coordCache before service dispatch.
    const cpFrame = initiator.encryptDatagram(
      { srcPort: 9000, dstPort: 9000, payload: new Uint8Array([1, 2, 3]) },
      0,
      { srcCoords: cpCoords, destCoords: [local.nodeAddr] },
    );
    await internal.routing.handleLinkMessage(
      peer, LinkMessageType.SessionDatagram,
      encodeSessionDatagram({ ttl: 8, pathMtu: 1200, srcAddr: remote.nodeAddr, destAddr: local.nodeAddr, payload: cpFrame }).subarray(1),
    );
    expect(coordsOnService).toEqual(cpCoords);
    await node.stop();
  });

  it("rejects forwarded LookupResponse from a peer that was never queried", async () => {
    const [origin, transit, queried, bystander, target] = await Promise.all(
      [0x11, 0x22, 0x33, 0x44, 0x55].map((b) => identityFromSecretKey(new Uint8Array(32).fill(b))),
    );
    const mkPeer = (id: typeof origin, filter?: BloomFilter) => ({
      pubkey: id.publicKey, pubkeyHex: toHex(id.publicKey),
      remoteAddr: { transport: "memory", addr: toHex(id.publicKey) },
      transport: { mtu: 1400 }, link: { state: "established" }, inboundFilter: filter,
    }) as AdjacentPeer;

    const matchFilter = BloomFilter.empty();
    matchFilter.insertBytes(target.nodeAddr);
    const originPeer = mkPeer(origin, BloomFilter.empty());
    const queriedPeer = mkPeer(queried, matchFilter);
    const bystanderPeer = mkPeer(bystander, BloomFilter.empty());
    const sent: Array<{ peer: AdjacentPeer; type: number }> = [];

    const routing = new FipsRouting({
      identity: transit, forwarding: true, routingMode: "reply_learned", transports: [],
      logger: noopLogger, randomBytes: rand,
      getPeers: () => [originPeer, queriedPeer, bystanderPeer],
      getPeerByPubkey: () => undefined, getPeerByNodeAddr: () => undefined,
      sendLinkMessage: async (peer, type) => { sent.push({ peer, type }); },
      connectKnownPeer: async () => {}, handleLocalSession: async () => {},
      emitError: () => {}, isStarted: () => true,
    });
    try {
      await routing.handleLinkMessage(originPeer, LinkMessageType.LookupRequest, encodeLookupRequestPayload({
        requestId: 12345n, target: target.nodeAddr, origin: origin.nodeAddr,
        ttl: 8, minMtu: 0, originCoords: [origin.nodeAddr],
      }));
      expect(sent.map((s) => s.peer)).toEqual([queriedPeer]);
      sent.length = 0;

      // Bystander injects a spoofed LookupResponse for requestId 12345n.
      const fakeResponse = encodeLookupResponsePayload({
        requestId: 12345n, target: target.nodeAddr, pathMtu: 1200,
        targetCoords: [target.nodeAddr], proof: new Uint8Array(64),
      });
      await routing.handleLinkMessage(bystanderPeer, LinkMessageType.LookupResponse, fakeResponse);
      expect(sent).toHaveLength(0);
      expect(routing.coordinatesFor(nodeAddrToHex(target.nodeAddr))).toBeUndefined();

      // Legitimate reply from queriedPeer still succeeds.
      await routing.handleLinkMessage(queriedPeer, LinkMessageType.LookupResponse, fakeResponse);
      expect(sent).toEqual([{ peer: originPeer, type: LinkMessageType.LookupResponse }]);
    } finally {
      routing.stop();
    }
  });

  it("rejects cyclic, oversized, and metadata-mismatched TreeAnnounce ancestries", async () => {
    const root = new Uint8Array(16).fill(0x00);
    const self = await identityFromSecretKey(oddSecret);
    const mid = new Uint8Array(16).fill(0x55);

    const cyclic = buildTreeAnnounce(self, mid, 1n, 1n, [
      { nodeAddr: self.nodeAddr, sequence: 1n, timestamp: 1n },
      { nodeAddr: mid, sequence: 1n, timestamp: 1n },
      { nodeAddr: self.nodeAddr, sequence: 1n, timestamp: 1n },
      { nodeAddr: root, sequence: 1n, timestamp: 1n },
    ]);
    expect(() => validateTreeAnnounceSemantics(cyclic)).toThrow(/duplicate/);

    const mismatchedMeta = buildTreeAnnounce(self, self.nodeAddr, 5n, 10n, [
      { nodeAddr: self.nodeAddr, sequence: 1n, timestamp: 10n },
    ]);
    expect(() => validateTreeAnnounceSemantics(mismatchedMeta)).toThrow(/metadata/);

    const deepEntries = [{ nodeAddr: self.nodeAddr, sequence: 1n, timestamp: 1n }];
    for (let i = 1; i < 65; i++) {
      const addr = new Uint8Array(16).fill(0x80);
      addr[15] = i;
      deepEntries.push({ nodeAddr: addr, sequence: 1n, timestamp: 1n });
    }
    deepEntries.push({ nodeAddr: root, sequence: 1n, timestamp: 1n });
    const tooDeep = buildTreeAnnounce(self, deepEntries[1]!.nodeAddr, 1n, 1n, deepEntries);
    expect(() => validateTreeAnnounceSemantics(tooDeep)).toThrow(/maximum depth/);
    expect(() => decodeTreeAnnounce(encodeTreeAnnounce(buildTreeAnnounce(self, self.nodeAddr, 1n, 1n, [
      { nodeAddr: self.nodeAddr, sequence: 1n, timestamp: 1n },
    ])))).not.toThrow();
  });

  it("rejects negative BinaryReader lengths, oversized link negotiation, and cleans malformed fragments", () => {
    const reader = new BinaryReader(new Uint8Array(16));
    expect(() => reader.bytes(-1)).toThrow(RangeError);

    expect(() => decodeLinkNegotiationMessage(new TextEncoder().encode("[]"))).toThrow(/object/);
    expect(() => decodeLinkNegotiationMessage(new Uint8Array(70 * 1024))).toThrow(/too large/);

    const reassembler = new DirectFspTransportReassembler();
    const makeFrag = (idx: number, bodyLen: number) => {
      const buf = new Uint8Array(20 + bodyLen);
      buf.set(Uint8Array.of(0x44, 0x46, 0x50, 0x31), 0);
      const view = new DataView(buf.buffer);
      view.setBigUint64(4, 1n, true);
      view.setUint32(12, 100, true); // claims 100 bytes total
      view.setUint16(16, idx, true);
      view.setUint16(18, 2, true);
      return buf;
    };
    expect(reassembler.ingest("src", makeFrag(0, 10), 1000)).toBeUndefined();
    expect(reassembler.ingest("src", makeFrag(1, 10), 1000)).toBeUndefined();
    const entries = (reassembler as unknown as { entries: Map<string, unknown> }).entries;
    expect(entries.size).toBe(0);
  });
});

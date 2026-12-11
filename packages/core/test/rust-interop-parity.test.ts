import { describe, expect, it } from "vitest";
import {
  DisconnectReason,
  FMP_ESTABLISHED_HEADER_LEN,
  FMP_FLAG_KEY_EPOCH,
  FMP_INNER_KEEPALIVE,
  FSP_FLAG_U,
  FSP_MSG_COORDS_REQUIRED,
  FSP_MSG_MTU_EXCEEDED,
  FSP_MSG_PATH_BROKEN,
  FipsNode,
  FmpLink,
  LinkMessageType,
  decodeDisconnect,
  decodeLookupResponse,
  decodeSessionSetup,
  encodeDisconnect,
  encodeLookupResponsePayload,
  encodeSessionSetup,
  identityFromSecretKey,
  lookupResponseProofBytes,
  nodeAddrToHex,
  parseFspRoutingError,
  signSchnorr,
  toHex,
  type Transport,
  type TransportAddress,
  type TransportContext,
} from "../src/index.js";
import { encodeSessionDatagramPayload, parseSessionDatagramPayload } from "../src/protocol/link.js";
import { sha256 } from "@noble/hashes/sha256";
import { aeadSealInto } from "../src/crypto/aead.js";
import { parseFmpEstablished, writeFmpEstablishedHeader } from "../src/fmp/wire.js";
import { writeU16le, writeU32le } from "../src/codec/binary.js";

function sealFmpFrameWithFlags(link: FmpLink, msgType: number, payload: Uint8Array, flags: number): Uint8Array {
  const internal = link as unknown as {
    tx: { getKey(): Uint8Array };
    txCounter: bigint;
    remoteSessionIdx: number;
  };
  const counter = internal.txCounter++;
  const innerLen = 5 + payload.length;
  const out = new Uint8Array(FMP_ESTABLISHED_HEADER_LEN + innerLen + 16);
  writeFmpEstablishedHeader(out, { flags, receiverIdx: internal.remoteSessionIdx, counter }, innerLen);
  writeU32le(out, FMP_ESTABLISHED_HEADER_LEN, 100);
  out[FMP_ESTABLISHED_HEADER_LEN + 4] = msgType;
  out.set(payload, FMP_ESTABLISHED_HEADER_LEN + 5);
  aeadSealInto(
    internal.tx.getKey(),
    counter,
    out.subarray(FMP_ESTABLISHED_HEADER_LEN, FMP_ESTABLISHED_HEADER_LEN + innerLen),
    out.subarray(0, FMP_ESTABLISHED_HEADER_LEN),
    out.subarray(FMP_ESTABLISHED_HEADER_LEN),
  );
  return out;
}

function buildFspRoutingErrorFrame(
  msgType: number,
  destAddr: Uint8Array,
  reporter: Uint8Array,
  extra?: Uint8Array,
): Uint8Array {
  const bodyLen = 34 + (extra?.length ?? 0);
  const out = new Uint8Array(4 + bodyLen);
  out[0] = 0x00;
  out[1] = FSP_FLAG_U;
  writeU16le(out, 2, bodyLen);
  out[4] = msgType;
  out[5] = 0x00;
  out.set(destAddr, 6);
  out.set(reporter, 22);
  if (extra) out.set(extra, 38);
  return out;
}

class InteropCarrier implements Transport {
  context?: TransportContext;
  readonly sent: Uint8Array[] = [];
  constructor(
    readonly type: string,
    readonly mtu: number,
    private readonly network: Map<string, InteropCarrier>,
  ) {}
  async start(context: TransportContext): Promise<void> {
    this.context = context;
    this.network.set(`${this.type}:${toHex(context.localIdentity.publicKey)}`, this);
  }
  async stop(): Promise<void> {
    if (this.context) this.network.delete(`${this.type}:${toHex(this.context.localIdentity.publicKey)}`);
    this.context = undefined;
  }
  async connect(): Promise<void> {}
  async send(addr: TransportAddress, data: Uint8Array): Promise<void> {
    this.sent.push(data.slice());
    const remote = this.network.get(`${this.type}:${addr.addr}`);
    if (!remote?.context || !this.context) throw new Error("peer offline");
    remote.context.onPacket({
      transportType: this.type,
      remoteAddr: { transport: this.type, addr: toHex(this.context.localIdentity.publicKey) },
      data: data.slice(),
      receivedAtMs: Date.now(),
    });
  }
}

describe("Rust interop protocol parity", () => {
  it("tracks, adopts, and emits FMP K-bit across authenticated frames and rekeys", async () => {
    const a = await identityFromSecretKey(new Uint8Array(32).fill(0x21));
    const b = await identityFromSecretKey(new Uint8Array(32).fill(0x22));
    const init = new FmpLink({
      identity: a, remotePubkey: b.publicKey, role: "initiator", sessionIdx: 11, localEpoch: new Uint8Array(8).fill(1),
    });
    const resp = new FmpLink({
      identity: b, role: "responder", sessionIdx: 22, localEpoch: new Uint8Array(8).fill(2),
    });
    const { packet: msg1 } = init.buildMsg1(() => new Uint8Array(32));
    const { reply: msg2 } = resp.handleMsg1(msg1, () => new Uint8Array(32));
    init.handleMsg2(msg2!);

    // Initial epoch starts at K=0.
    expect(parseFmpEstablished(resp.encryptKeepalive()).flags & FMP_FLAG_KEY_EPOCH).toBe(0);

    // Forged K=1 packet must fail AEAD and leave currentKBit at 0.
    const validK1 = sealFmpFrameWithFlags(init, FMP_INNER_KEEPALIVE, new Uint8Array(0), FMP_FLAG_KEY_EPOCH);
    const forgedK1 = validK1.slice();
    forgedK1[forgedK1.length - 1] ^= 0xff;
    expect(() => resp.decryptIncoming(forgedK1)).toThrow();
    expect(resp.currentKBit).toBe(false);

    // Authenticated K=1 packet flips responder outgoing flags to K=1.
    expect(resp.decryptIncoming(validK1).msgType).toBe(FMP_INNER_KEEPALIVE);
    expect(resp.currentKBit).toBe(true);
    expect(parseFmpEstablished(resp.encryptKeepalive()).flags & FMP_FLAG_KEY_EPOCH).toBe(FMP_FLAG_KEY_EPOCH);

    // Authenticated K=0 packet flips back to K=0.
    const validK0 = sealFmpFrameWithFlags(init, FMP_INNER_KEEPALIVE, new Uint8Array(0), 0);
    resp.decryptIncoming(validK0);
    expect(resp.currentKBit).toBe(false);
    expect(parseFmpEstablished(resp.encryptKeepalive()).flags & FMP_FLAG_KEY_EPOCH).toBe(0);
  });

  it("handles LinkMessageType.Disconnect immediately and supports new disconnect reasons", async () => {
    expect(decodeDisconnect(encodeDisconnect({ reason: DisconnectReason.ConfigurationChange }).subarray(1)).reason)
      .toBe(DisconnectReason.ConfigurationChange);
    expect(decodeDisconnect(encodeDisconnect({ reason: DisconnectReason.Timeout }).subarray(1)).reason)
      .toBe(DisconnectReason.Timeout);

    const network = new Map<string, InteropCarrier>();
    const [aId, bId] = await Promise.all([0x31, 0x32].map((v) => identityFromSecretKey(new Uint8Array(32).fill(v))));
    const aNet = new InteropCarrier("memory", 1400, network);
    const bNet = new InteropCarrier("memory", 1400, network);
    const aNode = new FipsNode({ identity: aId, transports: [aNet] });
    const bNode = new FipsNode({ identity: bId, transports: [bNet] });
    const events: string[] = [];
    aNode.on("peer", (event) => events.push(event.state));
    await Promise.all([aNode.start(), bNode.start()]);
    try {
      await aNode.connect({ transport: "memory", addr: toHex(bId.publicKey) });
      expect(events).toContain("connected");
      const bInternal = bNode as unknown as {
        peers: Map<string, unknown>;
        sendLinkMessage: (peer: unknown, type: number, payload: Uint8Array) => Promise<void>;
      };
      const peerA = [...bInternal.peers.values()][0]!;
      await bInternal.sendLinkMessage(peerA, LinkMessageType.Disconnect, new Uint8Array([DisconnectReason.Shutdown]));
      expect(events.at(-1)).toBe("disconnected");
    } finally {
      await Promise.all([aNode.stop(), bNode.stop()]);
    }
  });

  it("parses and handles plaintext FSP routing error signals without throwing", async () => {
    const [srcId, relayId, dstId] = await Promise.all([0x41, 0x42, 0x43].map((v) =>
      identityFromSecretKey(new Uint8Array(32).fill(v))));
    const coordsReq = buildFspRoutingErrorFrame(FSP_MSG_COORDS_REQUIRED, dstId.nodeAddr, relayId.nodeAddr);
    expect(parseFspRoutingError(coordsReq).kind).toBe("coordsRequired");
    const pathBroken = buildFspRoutingErrorFrame(FSP_MSG_PATH_BROKEN, dstId.nodeAddr, relayId.nodeAddr, new Uint8Array([0, 0]));
    expect(parseFspRoutingError(pathBroken).kind).toBe("pathBroken");
    const mtuFrame = buildFspRoutingErrorFrame(FSP_MSG_MTU_EXCEEDED, dstId.nodeAddr, relayId.nodeAddr, new Uint8Array([0x00, 0x04]));
    const parsedMtu = parseFspRoutingError(mtuFrame);
    expect(parsedMtu.kind).toBe("mtuExceeded");
    if (parsedMtu.kind === "mtuExceeded") expect(parsedMtu.mtu).toBe(1024);

    const network = new Map<string, InteropCarrier>();
    const srcNet = new InteropCarrier("memory", 1400, network);
    const relayNet = new InteropCarrier("memory", 1400, network);
    const dstNet = new InteropCarrier("memory", 1400, network);
    const srcNode = new FipsNode({ identity: srcId, transports: [srcNet], routingMode: "reply_learned" });
    const relayNode = new FipsNode({ identity: relayId, transports: [relayNet], forwarding: true, routingMode: "reply_learned" });
    const dstNode = new FipsNode({ identity: dstId, transports: [dstNet], routingMode: "reply_learned" });
    const errors: unknown[] = [];
    srcNode.on("error", (err) => errors.push(err));
    await Promise.all([srcNode.start(), relayNode.start(), dstNode.start()]);
    try {
      await srcNode.connect({ transport: "memory", addr: toHex(relayId.publicKey) });
      await relayNode.connect({ transport: "memory", addr: toHex(dstId.publicKey) });
      await srcNode.sendEndpointData({ dst: toHex(dstId.publicKey), payload: new Uint8Array([1, 2, 3]) });

      const srcInternal = srcNode as unknown as {
        peers: Map<string, unknown>;
        routing: {
          handleLinkMessage: (peer: unknown, type: number, payload: Uint8Array) => Promise<void>;
          coordinatesFor: (hex: string) => Uint8Array[] | undefined;
          learnedRoutes: { pathMtu: (dst: string, hop: string, now: number) => number | undefined };
        };
        sessionManager: { sessions: Map<string, { routeWarmup?: unknown }> };
      };
      const relayPeer = [...srcInternal.peers.values()][0]!;
      const dstHex = nodeAddrToHex(dstId.nodeAddr);
      const relayHex = nodeAddrToHex(relayId.nodeAddr);

      // CoordsRequired clears routeWarmup without emitting an error.
      srcInternal.sessionManager.sessions.get(dstHex)!.routeWarmup = { peer: relayPeer, remaining: 0 };
      await srcInternal.routing.handleLinkMessage(
        relayPeer,
        LinkMessageType.SessionDatagram,
        encodeSessionDatagramPayload({
          ttl: 64, pathMtu: 1400, srcAddr: relayId.nodeAddr, destAddr: srcId.nodeAddr, payload: coordsReq,
        }),
      );
      expect(srcInternal.sessionManager.sessions.get(dstHex)!.routeWarmup).toBeUndefined();

      // MtuExceeded clamps the learned route's path MTU.
      await srcInternal.routing.handleLinkMessage(
        relayPeer,
        LinkMessageType.SessionDatagram,
        encodeSessionDatagramPayload({
          ttl: 64, pathMtu: 1400, srcAddr: relayId.nodeAddr, destAddr: srcId.nodeAddr, payload: mtuFrame,
        }),
      );
      expect(srcInternal.routing.learnedRoutes.pathMtu(dstHex, relayHex, performance.now())).toBe(1024);

      // PathBroken from adjacent reporter invalidates cached coords.
      await srcInternal.routing.handleLinkMessage(
        relayPeer,
        LinkMessageType.SessionDatagram,
        encodeSessionDatagramPayload({
          ttl: 64, pathMtu: 1400, srcAddr: relayId.nodeAddr, destAddr: srcId.nodeAddr, payload: pathBroken,
        }),
      );
      expect(srcInternal.routing.coordinatesFor(dstHex)).toBeUndefined();
      expect(errors).toEqual([]);
    } finally {
      await Promise.all([srcNode.stop(), relayNode.stop(), dstNode.stop()]);
    }
  });

  it("min-folds SessionDatagram pathMtu on transit forwarding and originates with link capacity", async () => {
    const [srcId, midId, dstId] = await Promise.all([0x51, 0x52, 0x53].map((v) =>
      identityFromSecretKey(new Uint8Array(32).fill(v))));
    const network = new Map<string, InteropCarrier>();
    const srcWs = new InteropCarrier("websocket", 2000, network);
    const midWs = new InteropCarrier("websocket", 2000, network);
    const midRtc = new InteropCarrier("webrtc", 1200, network);
    const dstRtc = new InteropCarrier("webrtc", 1200, network);
    const srcNode = new FipsNode({ identity: srcId, transports: [srcWs], routingMode: "reply_learned" });
    const midNode = new FipsNode({ identity: midId, transports: [midWs, midRtc], forwarding: true, routingMode: "reply_learned" });
    const dstNode = new FipsNode({ identity: dstId, transports: [dstRtc], routingMode: "reply_learned" });
    const observedPathMtus: number[] = [];
    const dstInternal = dstNode as unknown as {
      routing: {
        handleLinkMessage: (peer: unknown, type: number, payload: Uint8Array) => Promise<void>;
      };
    };
    const origHandle = dstInternal.routing.handleLinkMessage.bind(dstInternal.routing);
    dstInternal.routing.handleLinkMessage = (peer, type, payload) => {
      if (type === LinkMessageType.SessionDatagram) {
        observedPathMtus.push(parseSessionDatagramPayload(payload).pathMtu);
      }
      return origHandle(peer, type, payload);
    };
    await Promise.all([srcNode.start(), midNode.start(), dstNode.start()]);
    try {
      await srcNode.connect({ transport: "websocket", addr: toHex(midId.publicKey) });
      await midNode.connect({ transport: "webrtc", addr: toHex(dstId.publicKey) });
      await srcNode.sendEndpointData({ dst: toHex(dstId.publicKey), payload: new Uint8Array([7]) });
      expect(observedPathMtus.length).toBeGreaterThan(0);
      expect(observedPathMtus.every((mtu) => mtu === 1200)).toBe(true);
    } finally {
      await Promise.all([srcNode.stop(), midNode.stop(), dstNode.stop()]);
    }
  });

  it("enforces MAX_WIRE_COORD_DEPTH = 64 and rejects empty session coordinates", async () => {
    const id = await identityFromSecretKey(new Uint8Array(32).fill(0x61));
    const validSetup = encodeSessionSetup({
      srcCoords: [id.nodeAddr], destCoords: [id.nodeAddr], flags: 0, handshakePayload: new Uint8Array(96),
    });
    expect(decodeSessionSetup(validSetup).srcCoords).toHaveLength(1);

    // Patch srcCoords count to 0 -> must reject.
    const emptyCoords = validSetup.slice();
    writeU16le(emptyCoords, 4, 0);
    expect(() => decodeSessionSetup(emptyCoords)).toThrow(/out of range/);

    // LookupResponse with 65 coordinates -> must reject on encode and decode.
    const tooDeep = Array.from({ length: 65 }, () => id.nodeAddr);
    expect(() => encodeLookupResponsePayload({
      requestId: 1n, target: id.nodeAddr, pathMtu: 1200, targetCoords: tooDeep,
      proof: signSchnorr(id, sha256(lookupResponseProofBytes(1n, id.nodeAddr, [id.nodeAddr]))),
    })).toThrow(/out of range/);
    const rawDeep = new Uint8Array(8 + 16 + 2 + 2 + 65 * 16 + 64);
    writeU16le(rawDeep, 26, 65);
    expect(() => decodeLookupResponse(rawDeep)).toThrow(/out of range/);
  });

  it("ignores foreign-root LookupResponse in tree mode and completes once matching root arrives", async () => {
    const [originId, peerId, targetId, foreignRootId] = await Promise.all([0x71, 0x72, 0x73, 0x74].map((v) =>
      identityFromSecretKey(new Uint8Array(32).fill(v))));
    const network = new Map<string, InteropCarrier>();
    const originNet = new InteropCarrier("memory", 1400, network);
    const peerNet = new InteropCarrier("memory", 1400, network);
    const originNode = new FipsNode({ identity: originId, transports: [originNet], routingMode: "tree" });
    const peerNode = new FipsNode({ identity: peerId, transports: [peerNet], forwarding: true, routingMode: "tree" });
    await Promise.all([originNode.start(), peerNode.start()]);
    try {
      await originNode.connect({ transport: "memory", addr: toHex(peerId.publicKey) });
      const internal = originNode as unknown as {
        peers: Map<string, unknown>;
        routing: {
          treeState: { root: Uint8Array };
          originLookups: { get: (hex: string) => { requestId: bigint } | undefined };
          handleLinkMessage: (peer: unknown, type: number, payload: Uint8Array) => Promise<void>;
          ensureFirstContactRoute: (target: Uint8Array, hex: string, pubkey: Uint8Array) => Promise<void>;
          coordinatesFor: (hex: string) => Uint8Array[] | undefined;
        };
      };
      const peer = [...internal.peers.values()][0]!;
      const targetHex = nodeAddrToHex(targetId.nodeAddr);
      const lookupPromise = internal.routing.ensureFirstContactRoute(targetId.nodeAddr, targetHex, targetId.publicKey);
      const pending = internal.routing.originLookups.get(targetHex)!;

      // Foreign-root response must be ignored rather than resolving with an unusable route.
      const foreignCoords = [targetId.nodeAddr, foreignRootId.nodeAddr];
      await internal.routing.handleLinkMessage(peer, LinkMessageType.LookupResponse, encodeLookupResponsePayload({
        requestId: pending.requestId, target: targetId.nodeAddr, pathMtu: 1200, targetCoords: foreignCoords,
        proof: signSchnorr(targetId, sha256(lookupResponseProofBytes(pending.requestId, targetId.nodeAddr, foreignCoords))),
      }));
      expect(internal.routing.coordinatesFor(targetHex)).toBeUndefined();

      // Matching-root response resolves the pending lookup cleanly.
      const localRoot = internal.routing.treeState.root;
      const validCoords = [targetId.nodeAddr, peerId.nodeAddr, localRoot];
      await internal.routing.handleLinkMessage(peer, LinkMessageType.LookupResponse, encodeLookupResponsePayload({
        requestId: pending.requestId, target: targetId.nodeAddr, pathMtu: 1200, targetCoords: validCoords,
        proof: signSchnorr(targetId, sha256(lookupResponseProofBytes(pending.requestId, targetId.nodeAddr, validCoords))),
      }));
      await lookupPromise;
      expect(internal.routing.coordinatesFor(targetHex)).toHaveLength(3);
    } finally {
      await Promise.all([originNode.stop(), peerNode.stop()]);
    }
  });
});

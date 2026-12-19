import { expect, it, vi } from "vitest";
import { FspSession } from "../src/fsp/session.js";
import { decodeFspEstablished, FSP_FLAG_CP, FSP_MSG_ENDPOINT_DATA, FSP_MSG_RECEIVER_REPORT } from "../src/fsp/wire.js";
import { identityFromSecretKey } from "../src/identity/index.js";
import { nodeAddrToHex } from "../src/nodeaddr/index.js";
import { toHex } from "../src/codec/hex.js";
import { FipsNode } from "../src/node/FipsNode.js";
import { decodeSessionDatagramPayload, LinkMessageType } from "../src/protocol/link.js";

// Keep the real session manager, routing, and FSP encryption; only the carrier is a sink.
async function setup(adaptiveMultipath?: boolean) {
  const [local, remote, first, second] = await Promise.all([0x31, 0x32, 0x33, 0x34]
    .map((value) => identityFromSecretKey(new Uint8Array(32).fill(value))));
  const initiator = new FspSession({ identity: local, role: "initiator", remotePubkey: remote.publicKey });
  const responder = new FspSession({ identity: remote, role: "responder" });
  responder.handleMsg3(initiator.handleMsg2(
    responder.handleMsg1(initiator.buildMsg1(() => new Uint8Array()), () => new Uint8Array()),
    () => new Uint8Array(),
  ));
  const node = new FipsNode({ identity: local, transports: [], routingMode: "reply_learned", adaptiveMultipath });
  const internal = node as any;
  const destination = nodeAddrToHex(remote.nodeAddr);
  internal.sessionManager.sessions.set(destination, {
    remoteNodeAddr: remote.nodeAddr, remotePubkey: remote.publicKey,
    remotePubkeyHex: toHex(remote.publicKey), fsp: initiator, currentKBit: false,
  });
  internal.routing.coordCache.set(destination, [remote.nodeAddr, first.nodeAddr]);
  const packets: Uint8Array[] = [];
  const makePeer = (identity: typeof first) => ({
    pubkey: identity.publicKey, pubkeyHex: toHex(identity.publicKey),
    remoteAddr: { transport: "sink", addr: toHex(identity.publicKey) },
    link: { state: "established", encryptOutgoing: (payload: Uint8Array) => payload },
    transport: { mtu: 1200, send: async (_addr: unknown, payload: Uint8Array) => { packets.push(payload); } },
  });
  const peer1 = makePeer(first);
  const peer2 = makePeer(second);
  internal.peersByNodeAddr.set(nodeAddrToHex(first.nodeAddr), peer1);
  internal.peersByNodeAddr.set(nodeAddrToHex(second.nodeAddr), peer2);
  internal.routing.learnReverseRoute(destination, peer1);
  const dst = toHex(remote.publicKey);
  return { node, internal, destination, packets, responder, peer1, peer2, remote, dst, first, second, local };
}

it("warms a changed transit before its first payload and stops after the bounded burst", async () => {
  const { node, internal, destination, packets, responder, peer1, peer2, remote, first, second, local } = await setup();
  const send = () => node.sendEndpointData({ dst: toHex(remote.publicKey), payload: new Uint8Array([7]) });
  for (const peer of [peer1, peer2]) {
    internal.routing.learnedRoutes.clear();
    internal.routing.learnReverseRoute(destination, peer);
    for (let index = 0; index < 7; index++) {
      packets.length = 0;
      await send();
      expect(packets).toHaveLength(index < 5 ? 2 : 1);
      const frames = packets.map((packet) => decodeSessionDatagramPayload(packet).payload);
      const data = responder.decryptIncoming(frames.at(-1)!);
      expect(data.msgType).toBe(FSP_MSG_ENDPOINT_DATA);
      expect(data.endpointData).toEqual(new Uint8Array([7]));
      expect(decodeFspEstablished(frames.at(-1)!).flags & FSP_FLAG_CP).toBe(0);
      if (index < 5) {
        const warmup = decodeFspEstablished(frames[0]!);
        expect(warmup.flags & FSP_FLAG_CP).toBe(FSP_FLAG_CP);
        expect(warmup.srcCoords).toEqual(internal.routing.coords);
        expect(warmup.destCoords).toEqual([remote.nodeAddr, first.nodeAddr]);
        expect(responder.decryptIncoming(frames[0]!).msgType).toBe(0x14);
        // A cold forwarder learns both sides without seeing the original handshake.
        const transit = new FipsNode({ identity: second, transports: [] });
        await (transit as any).routing.handleLinkMessage(peer1, LinkMessageType.SessionDatagram, packets[0]);
        expect((transit as any).routing.coordinatesFor(destination)).toEqual(warmup.destCoords);
        expect((transit as any).routing.coordinatesFor(nodeAddrToHex(local.nodeAddr))).toEqual(warmup.srcCoords);
      }
    }
  }
});

it.each([true, false])("service data uses bounded warmup and permits reverse delivery (explicit=%s)", async explicit => {
  const { node, internal, destination, packets, responder, peer1, peer2, dst } = await setup();
  const paths = [peer1, peer2].map(p => ({ nextHop: p.pubkeyHex, bytesPerSecond: 1024, delayMs: 8 }));
  if (explicit) {
    node.setSourcePaths(dst, paths);
    expect(() => node.setSourcePaths(dst, [paths[0], paths[0]])).toThrow();
  } else {
    internal.routing.learnReverseRoute(destination, peer2);
  }
  const sends = [0, 0];
  for (const [i, peer] of [peer1, peer2].entries()) {
    peer.transport.send = async (_addr, payload) => { sends[i]++; packets.push(payload); };
  }
  for (let i = 0; i < 40; i++) {
    await node.sendDatagram({ dst, dstPort: 42, payload: Uint8Array.of(i) });
  }
  if (explicit) expect(sends).toEqual([25, 25]);
  else expect(sends.sort((a, b) => a - b)).toEqual([0, 45]);
  const frames = packets.map(packet => decodeSessionDatagramPayload(packet).payload).reverse();
  const received = frames.flatMap(frame => {
    const record = responder.decryptIncoming(frame);
    return record.data ? [record.data.payload[0]] : [];
  });
  expect(received).toEqual(Array.from({ length: 40 }, (_, i) => 39 - i));
  expect(() => responder.decryptIncoming(frames[0])).toThrow(/replay/);
  if (!explicit) return;
  peer1.transport.mtu = 300;
  await node.sendEndpointData({ dst, payload: new Uint8Array(500) });
  expect(sends).toEqual([25, 26]);
  peer2.link.state = "closed";
  await expect(node.sendEndpointData({ dst, payload: new Uint8Array(500) })).rejects.toThrow(/bound/);
  peer1.transport.mtu = 1200;
  peer1.clientOnly = true;
  await expect(node.sendEndpointData({ dst, payload: new Uint8Array(1) })).rejects.toThrow(/bound/);
  expect(sends).toEqual([25, 26]);
  peer1.clientOnly = false;
  node.setSourcePaths(dst, []);
  await node.sendEndpointData({ dst, payload: new Uint8Array(1) });
  expect(sends).toEqual([26, 26]);
});

it.each([undefined, false, true])("learned routes use authenticated delivery feedback (adaptive=%s)", async enabled => {
  let now = 100;
  const clock = vi.spyOn(performance, "now").mockImplementation(() => now);
  try {
    const { node, internal, destination, peer1, peer2, responder, dst } = await setup(enabled);
    internal.routing.learnReverseRoute(destination, peer2);
    const manager = internal.sessionManager;
    const session = manager.sessions.get(destination);
    let primary = 0, other = 0;
    for (const peer of [peer1, peer2]) {
      peer.transport.send = async (_addr, packet) => {
        const result = responder.decryptIncoming(decodeSessionDatagramPayload(packet).payload);
        if (!result.data) return;
        if (peer === peer1) primary++;
        else other++;
      };
    }
    const send = async (size: number) => {
      now += 10;
      await node.sendDatagram({ dst, dstPort: 42, payload: new Uint8Array(size) });
    };
    for (let second = 1; second <= 3; second++) {
      for (let i = 0; i < 100; i++) await send(900);
      const body = new Uint8Array(66);
      const sample = new DataView(body.buffer);
      sample.setBigUint64(2, BigInt(100 * second), true);
      sample.setBigUint64(10, BigInt(100 * second), true);
      sample.setBigUint64(18, BigInt(91000 * second), true);
      sample.setUint32(26, second * 1000 - 20, true);
      const report = responder.encryptMessage(FSP_MSG_RECEIVER_REPORT, body, 0);
      await manager.handleEstablished(peer1, destination, session, report);
    }
    expect(primary + other).toBe(300);
    expect(Math.min(primary, other)).toBe(0);
    for (let i = 0; i < 16; i++) await send(900);
    expect(Math.min(primary, other)).toBe(enabled ? 2 : 0);
    expect(internal.routing.adaptive.size).toBe(enabled ? 1 : 0);
    if (enabled) {
      const wasOther = other;
      for (let i = 0; i < 16; i++) await send(20);
      expect(other - wasOther).toBe(primary > other ? 0 : 16);
      const secondary = primary > other ? peer2 : peer1;
      secondary.link.state = "closed";
      const before = Math.min(primary, other);
      for (let i = 0; i < 20; i++) await send(900);
      expect(Math.min(primary, other)).toBe(before);
    }
  } finally { clock.mockRestore(); }
});

it("keeps a learned primary across score changes and immediately promotes a live backup", async () => {
  const { node, internal, destination, peer1, peer2, responder, dst } = await setup();
  const delivered: number[] = [];
  for (const [index, peer] of [peer1, peer2].entries()) {
    peer.transport.send = async (_addr, packet) => {
      const result = responder.decryptIncoming(decodeSessionDatagramPayload(packet).payload);
      if (result.data || result.endpointData) delivered.push(index);
    };
  }
  const send = async () => {
    await node.sendEndpointData({ dst, payload: new Uint8Array(900) });
    await node.sendDatagram({ dst, dstPort: 42, payload: new Uint8Array(900) });
  };
  await send();
  for (let i = 0; i < 10; i++) internal.routing.learnReverseRoute(destination, peer2);
  await send();
  expect(delivered.splice(0)).toEqual([0, 0, 0, 0]);
  peer1.link.state = "closed";
  await send();
  expect(delivered.splice(0)).toEqual([1, 1]);
  peer1.link.state = "established";
  for (let i = 0; i < 20; i++) internal.routing.learnReverseRoute(destination, peer1);
  await send();
  expect(delivered.splice(0)).toEqual([1, 1]);
  internal.routing.handlePathBroken(destination, peer2, false);
  await send();
  expect(delivered).toEqual([0, 0]);
  expect(internal.routing.adaptive.size).toBe(0);
});

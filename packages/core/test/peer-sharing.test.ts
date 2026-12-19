import { describe, expect, it } from "vitest";
import { encodeSessionDatagram, identityFromSecretKey, LinkMessageType, nodeAddrToHex,
  noopLogger, PeerSharing, toHex } from "../src/index.js";
import { FipsRouting } from "../src/node/FipsRouting.js";
import type { AdjacentPeer } from "../src/node/PeerState.js";
import vectors from "../../../fixtures/sharing.json";

describe("peer sharing", () => {
  for (const { name, options, steps } of vectors) {
    it(name, () => {
      let now = 0;
      const sharing = new PeerSharing({ ...options, now: () => now });
      for (const [ms, op, id, n, expected] of steps) {
        now = Number(ms);
        const peer = String(id);
        if (op === "earn") sharing.recordContribution(peer, Number(n));
        if (op === "credit") sharing.setCredit(peer, Number(n));
        if (op === "send") expect(sharing.reserve(peer, Number(n)).delayMs === 0).toBe(Boolean(expected));
        if (op === "balance") expect(sharing.balance(peer)).toBe(n);
      }
    });
  }

  it("does not mint credit on partial writes, replayed refunds or revocation", () => {
    const b = new PeerSharing();
    b.setCredit("p", 100);
    const r = b.reserve("p", 100, false, true);
    b.setCredit("p", 0);
    r.refund!(100);
    expect(b.balance("p")).toBe(0);
    b.recordContribution("p", 100);
    const other = b.reserve("p", 110, false, true);
    other.refund!(42);
    other.refund!(42);
    expect(b.balance("p")).toBe(32);
  });

  it("charges the authenticated neighbor across source changes and leaves local delivery alone", async () => {
    const [local, remote, dest] = await Promise.all([1, 2, 3].map(n => identityFromSecretKey(new Uint8Array(32).fill(n))));
    const peerOf = (id: typeof local) => ({ pubkey: id.publicKey, pubkeyHex: toHex(id.publicKey),
      transport: { mtu: 1400 }, link: { state: "established" } }) as AdjacentPeer;
    const peer = peerOf(remote), target = peerOf(dest);
    const sharing = new PeerSharing({ freeTotalBurst: 0 });
    const outputs: string[] = [];
    const routing = new FipsRouting({
      identity: local, forwarding: true, sharing, routingMode: "reply_learned", transports: [],
      logger: noopLogger, randomBytes: n => new Uint8Array(n), getPeers: () => [peer, target],
      getPeerByPubkey: () => undefined, getPeerByNodeAddr: id => id === nodeAddrToHex(dest.nodeAddr) ? target : undefined,
      sendLinkMessage: async () => { outputs.push("transit"); }, connectKnownPeer: async () => {},
      handleLocalSession: () => { outputs.push("local"); }, emitError: () => {}, isStarted: () => true,
    });
    const send = (srcAddr: Uint8Array, destAddr: Uint8Array) => routing.handleLinkMessage(peer,
      LinkMessageType.SessionDatagram, encodeSessionDatagram({
        ttl: 3, pathMtu: 1280, srcAddr, destAddr, payload: new Uint8Array(100),
      }).subarray(1));
    sharing.setCredit(toHex(local.publicKey), 100);
    await send(local.nodeAddr, dest.nodeAddr);
    expect(outputs).toEqual([]);
    sharing.recordContribution(toHex(remote.xOnlyPubkey), 100);
    await send(remote.nodeAddr, dest.nodeAddr);
    await send(local.nodeAddr, dest.nodeAddr);
    await send(remote.nodeAddr, local.nodeAddr);
    expect(outputs).toEqual(["transit", "local"]);
    routing.stop();
  });
});

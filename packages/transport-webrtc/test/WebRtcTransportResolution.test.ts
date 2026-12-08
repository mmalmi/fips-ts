import { afterEach, describe, expect, it, vi } from "vitest";

import {
  deriveNodeAddr,
  identityFromSecretKey,
  nodeAddrToHex,
  toHex,
  type FipsIdentity,
  type LinkNegotiationMessage,
  type TransportContext,
} from "@fips/core";

import {
  FIPS_ADVERT_D_TAG,
  FIPS_ADVERT_KIND,
  DEFAULT_FIPS_ADVERT_TTL_MS,
  FIPS_PROTOCOL_VERSION,
  WebRtcTransport,
  signEvent,
  type FipsAdvertContent,
  type NostrEvent,
  type NostrFilter,
  type NostrRelayClient,
} from "../src/index.js";
import {
  advertExpiryMs,
  incomingOfferReplacesPendingDial,
} from "../src/WebRtcTransportSupport.js";

class FakeRelay {
  readonly url = "ws://resolver.test";
  readonly published: NostrEvent[] = [];
  private subscriptions: Array<{
    filter: NostrFilter;
    handler: (event: NostrEvent) => void;
  }> = [];

  async connect(): Promise<void> {}
  async publish(event: NostrEvent): Promise<void> {
    this.published.push(event);
  }

  async subscribe(
    filter: NostrFilter,
    callbacks: { onEvent: (event: NostrEvent) => void },
  ): Promise<() => void> {
    const subscription = { filter, handler: callbacks.onEvent };
    this.subscriptions.push(subscription);
    return () => {
      this.subscriptions = this.subscriptions.filter((entry) => entry !== subscription);
    };
  }

  emit(event: NostrEvent): void {
    for (const { filter, handler } of this.subscriptions) {
      if (!filter.kinds || filter.kinds.includes(event.kind)) handler(event);
    }
  }
}

class FakeRtcPeerConnection {}

function relayClient(relay: FakeRelay): NostrRelayClient {
  return relay as unknown as NostrRelayClient;
}

function transportContext(identity: FipsIdentity): TransportContext {
  return { localIdentity: identity, onPacket: () => undefined };
}

function advertEvent(
  identity: FipsIdentity,
  expirationOffsetSeconds = 60,
): NostrEvent {
  const now = Math.floor(Date.now() / 1_000);
  const advert: FipsAdvertContent = {
    identifier: FIPS_ADVERT_D_TAG,
    version: 1,
    endpoints: [{ transport: "webrtc", addr: toHex(identity.publicKey) }],
    stunServers: [],
  };
  return signEvent(identity, {
    created_at: now,
    kind: FIPS_ADVERT_KIND,
    tags: [
      ["d", FIPS_ADVERT_D_TAG],
      ["protocol", FIPS_ADVERT_D_TAG],
      ["version", FIPS_PROTOCOL_VERSION],
      ["expiration", String(now + expirationOffsetSeconds)],
    ],
    content: JSON.stringify(advert),
  });
}

afterEach(() => {
  vi.useRealTimers();
});

describe("WebRtcTransport NodeAddr resolution", () => {
  it.each([
    { name: "recovered signaling", failedSignaling: true, recovery: "same", retriesEarly: true },
    { name: "unreachable signaling", failedSignaling: true, recovery: "none", retriesEarly: false },
    { name: "unreachable ICE path", failedSignaling: false, recovery: "same", retriesEarly: false },
    { name: "another peer recovering", failedSignaling: true, recovery: "other", retriesEarly: false },
  ])("only bypasses cooldown for $name when authenticated signaling recovered", async ({
    failedSignaling, recovery, retriesEarly,
  }) => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
    const remote = await identityFromSecretKey(new Uint8Array(32).fill(0x75));
    const relay = new FakeRelay();
    class SignalOnlyPeerConnection {
      iceGatheringState = "complete";
      localDescription?: RTCSessionDescriptionInit;
      createDataChannel() { return new EventTarget(); }
      async createOffer() { return { type: "offer", sdp: "test-offer" }; }
      async setLocalDescription(description: RTCSessionDescriptionInit) {
        this.localDescription = description;
      }
      addEventListener() {}
      close() {}
    }
    const sendOffer = vi.fn(async () => {
      if (failedSignaling) throw new Error("FSP handshake timeout");
    });
    const transport = new WebRtcTransport({
      relays: [relay.url], relayClients: [relayClient(relay)],
      rtcPeerConnection: SignalOnlyPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true, connectTimeoutMs: 100,
    });
    await transport.start({ ...transportContext(local), sendLinkNegotiation: sendOffer });
    const consume = (async () => {
      for await (const peer of transport.discover()) {
        void transport.connect(peer.remoteAddr).catch(() => undefined);
      }
    })();
    try {
      relay.emit(advertEvent(remote, 3_600));
      await vi.advanceTimersByTimeAsync(1_000);
      expect(sendOffer).toHaveBeenCalledTimes(1);
      if (recovery !== "none") {
        transport.handleSessionEstablished(toHex(
          recovery === "same" ? remote.publicKey : local.publicKey,
        ));
      }
      await vi.advanceTimersByTimeAsync(1_000);
      expect(sendOffer).toHaveBeenCalledTimes(retriesEarly ? 2 : 1);
      await vi.advanceTimersByTimeAsync(29_000);
      expect(sendOffer).toHaveBeenCalledTimes(2);
    } finally {
      await transport.stop();
      await consume;
    }
  });

  it("lets exactly one x-only identity auto-connect while both retain the advert", async () => {
    vi.useFakeTimers();
    const identities = await Promise.all([
      identityFromSecretKey(new Uint8Array(32).fill(0x31)),
      identityFromSecretKey(new Uint8Array(32).fill(0x32)),
    ]);
    const [lower, higher] = identities.sort((a, b) => (
      toHex(a.publicKey).slice(2).localeCompare(toHex(b.publicKey).slice(2))
    ));
    const relay = new FakeRelay();
    const queued: Array<{ local: string; remote: string }> = [];
    const transports = [lower!, higher!].map((identity) => new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      acceptConnections: true,
      logger: {
        debug: (...args) => {
          if (args[0] === "webrtc auto-connect queued" && typeof args[1] === "string") {
            queued.push({ local: toHex(identity.publicKey), remote: args[1] });
          }
        },
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      },
    }));

    await Promise.all(transports.map((transport, index) => (
      transport.start(transportContext([lower!, higher!][index]!))
    )));
    try {
      transports.forEach((transport) => transport.discover()[Symbol.asyncIterator]());
      relay.emit(advertEvent(lower!));
      relay.emit(advertEvent(higher!));
      await vi.advanceTimersByTimeAsync(2_000);

      expect(queued).toEqual([{
        local: toHex(lower!.publicKey),
        remote: toHex(higher!.publicKey),
      }]);
      await expect(transports[0]!.resolve(higher!.nodeAddr)).resolves.toBeDefined();
      await expect(transports[1]!.resolve(lower!.nodeAddr)).resolves.toBeDefined();
    } finally {
      await Promise.all(transports.map((transport) => transport.stop()));
    }
  });

  it("applies capacity policy only to its lexicographic auto-connect side", async () => {
    vi.useFakeTimers();
    const [lower, local, higher] = (await Promise.all([0x33, 0x34, 0x35].map(
      (byte) => identityFromSecretKey(new Uint8Array(32).fill(byte)),
    ))).sort((a, b) => (
      toHex(a.publicKey).slice(2).localeCompare(toHex(b.publicKey).slice(2))
    ));
    const relay = new FakeRelay();
    const queued: string[] = [];
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      acceptConnections: true,
      maxConnections: 1,
      maxAutoConnections: 1,
      preferredAutoConnectPeers: [toHex(lower!.publicKey)],
      logger: {
        debug: (...args) => {
          if (args[0] === "webrtc auto-connect queued" && typeof args[1] === "string") {
            queued.push(args[1]);
          }
        },
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      },
    });

    await transport.start(transportContext(local!));
    try {
      transport.discover()[Symbol.asyncIterator]();
      relay.emit(advertEvent(lower!));
      relay.emit(advertEvent(higher!));
      await vi.advanceTimersByTimeAsync(2_000);

      expect(queued).toEqual([toHex(higher!.publicKey)]);
      await expect(transport.resolve(lower!.nodeAddr)).resolves.toBeDefined();
      await expect(transport.resolve(higher!.nodeAddr)).resolves.toBeDefined();
    } finally {
      await transport.stop();
    }
  });

  it("starts without public relays for authenticated in-FIPS negotiation", async () => {
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x57));
    const transport = new WebRtcTransport({
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
    });
    await expect(transport.start(transportContext(local))).resolves.toBeUndefined();
    await transport.stop();
  });

  it("requires a relay only when signed Nostr advertisements are enabled", () => {
    expect(() => new WebRtcTransport({
      advertiseOnNostr: true,
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
    })).toThrow("advertiseOnNostr requires at least one Nostr relay");
  });

  it("rejects an unsolicited offer when inbound acceptance was not enabled", async () => {
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x58));
    const remote = await identityFromSecretKey(new Uint8Array(32).fill(0x59));
    const relay = new FakeRelay();
    const replies: LinkNegotiationMessage[] = [];
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
    });
    await transport.start({
      localIdentity: local,
      onPacket: () => undefined,
      sendLinkNegotiation: async (_peer, message) => {
        replies.push(message);
      },
    });
    try {
      const now = Date.now();
      await transport.handleLinkNegotiation(toHex(remote.publicKey), {
        version: 1,
        negotiationId: "unsolicited",
        linkType: "webrtc",
        kind: "offer",
        createdAtMs: now,
        expiresAtMs: now + 60_000,
        payload: { sdp: "v=0" },
      });

      expect(replies).toMatchObject([{
        negotiationId: "unsolicited",
        linkType: "webrtc",
        kind: "reject",
      }]);
    } finally {
      await transport.stop();
    }
  });

  it("applies application peer authorization before allocating inbound WebRTC", async () => {
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x5a));
    const remote = await identityFromSecretKey(new Uint8Array(32).fill(0x5b));
    const relay = new FakeRelay();
    const replies: LinkNegotiationMessage[] = [];
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      acceptConnections: true,
      allowIncomingPeer: () => false,
    });
    await transport.start({
      localIdentity: local,
      onPacket: () => undefined,
      sendLinkNegotiation: async (_peer, message) => {
        replies.push(message);
      },
    });
    try {
      const now = Date.now();
      await transport.handleLinkNegotiation(toHex(remote.publicKey), {
        version: 1,
        negotiationId: "unauthorized",
        linkType: "webrtc",
        kind: "offer",
        createdAtMs: now,
        expiresAtMs: now + 60_000,
        payload: { sdp: "v=0" },
      });

      expect(replies[0]).toMatchObject({
        negotiationId: "unauthorized",
        kind: "reject",
      });
    } finally {
      await transport.stop();
    }
  });

  it.each(["revoked", "restarted"])("discards an asynchronous offer after its context is %s", async reason => {
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x5a));
    const remote = await identityFromSecretKey(new Uint8Array(32).fill(0x5b));
    const relay = new FakeRelay();
    let finish!: (allowed: boolean) => void;
    const admission = vi.fn(() => new Promise<boolean>(resolve => { finish = resolve; }));
    let allowed = true;
    const replies: LinkNegotiationMessage[] = [];
    const allocate = vi.fn();
    class UnexpectedRtc { constructor() { allocate(); throw new Error("revoked offer allocated WebRTC"); } }
    const transport = new WebRtcTransport({
      relays: [relay.url], relayClients: [relayClient(relay)], acceptConnections: true,
      rtcPeerConnection: UnexpectedRtc as unknown as typeof RTCPeerConnection, allowIncomingPeer: admission,
    });
    const context = (): TransportContext => ({ localIdentity: local, onPacket: () => {},
      allowPeer: () => allowed, sendLinkNegotiation: async (_peer, message) => { replies.push(message); } });
    await transport.start(context());
    try {
      const now = Date.now();
      const offer = transport.handleLinkNegotiation(toHex(remote.publicKey), {
        version: 1, negotiationId: "pending-admission", linkType: "webrtc", kind: "offer",
        createdAtMs: now, expiresAtMs: now + 60_000, payload: { sdp: "v=0" },
      });
      await vi.waitFor(() => expect(admission).toHaveBeenCalledOnce());
      if (reason === "revoked") {
        allowed = false;
      } else {
        await transport.stop();
        await transport.start(context());
      }
      finish(true);
      await offer;
      expect(allocate).not.toHaveBeenCalled();
      expect(replies).toEqual([]);
    } finally { finish?.(false); await transport.stop(); }
  });

  it("resolves simultaneous WebRTC dials to the lower public-key initiator", () => {
    const lower = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const higher = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    expect(incomingOfferReplacesPendingDial(higher, lower)).toBe(true);
    expect(incomingOfferReplacesPendingDial(lower, higher)).toBe(false);
  });

  it("honors the Rust-compatible one-hour advert freshness window", () => {
    const now = Date.now();
    const createdAt = Math.floor((now - 45 * 60 * 1_000) / 1_000);
    const event = {
      created_at: createdAt,
      tags: [["expiration", String(Math.floor((now + 15 * 60 * 1_000) / 1_000))]],
    } as NostrEvent;

    expect(advertExpiryMs(event, DEFAULT_FIPS_ADVERT_TTL_MS, now)).toBeGreaterThan(now);
  });

  it("refreshes its Nostr advert before the published advert expires", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x60));
    const relay = new FakeRelay();
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      advertiseOnNostr: true,
      advertTtlMs: 2_000,
    });

    await transport.start(transportContext(local));
    expect(relay.published).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(relay.published).toHaveLength(2);
    await transport.stop();
    await vi.advanceTimersByTimeAsync(2_000);
    expect(relay.published).toHaveLength(2);
  });

  it("routes a validated advert through the relay that delivered it", async () => {
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x61));
    const remote = await identityFromSecretKey(new Uint8Array(32).fill(0x62));
    const relay = new FakeRelay();
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
    });

    await transport.start(transportContext(local));
    try {
      relay.emit(advertEvent(remote, 60));
      const resolved = await transport.resolve(remote.nodeAddr);

      expect(resolved).toEqual({
        remoteAddr: { transport: "webrtc", addr: toHex(remote.publicKey) },
        publicKey: remote.publicKey,
        meta: {
          source: "nostr-advert",
          relayUrl: "ws://resolver.test/",
        },
      });
    } finally {
      await transport.stop();
    }
  });

  it("waits for a later valid advert and ignores an invalid signed identity", async () => {
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x71));
    const remote = await identityFromSecretKey(new Uint8Array(32).fill(0x72));
    const relay = new FakeRelay();
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
    });

    await transport.start(transportContext(local));
    try {
      const resolving = transport.resolve(remote.nodeAddr);
      relay.emit(advertEvent(remote, -1));
      const invalid = advertEvent(remote);
      invalid.content = invalid.content.replace("webrtc", "tampered");
      relay.emit(invalid);
      await Promise.resolve();

      relay.emit(advertEvent(remote));
      const resolved = await resolving;

      expect(nodeAddrToHex(deriveNodeAddr(resolved!.publicKey!))).toBe(
        nodeAddrToHex(remote.nodeAddr),
      );
    } finally {
      await transport.stop();
    }
  });

  it("rotates to another cached advert when an auto-connected candidate fails", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
    const stale = await identityFromSecretKey(new Uint8Array(32).fill(0x74));
    const live = await identityFromSecretKey(new Uint8Array(32).fill(0x75));
    const relay = new FakeRelay();
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      maxConnections: 1,
    });

    await transport.start(transportContext(local));
    try {
      const discovered = transport.discover()[Symbol.asyncIterator]();
      relay.emit(advertEvent(stale));
      relay.emit(advertEvent(live));
      await vi.advanceTimersByTimeAsync(750);
      const first = await discovered.next();
      expect(first.value?.remoteAddr.addr).toBe(toHex(stale.publicKey));

      await transport.close(first.value!.remoteAddr);
      const replacement = await discovered.next();
      expect(replacement.value?.remoteAddr.addr).toBe(toHex(live.publicKey));
    } finally {
      await transport.stop();
    }
  });

  it("tries every unseen advert before retrying an earlier failed candidate", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x79));
    const candidates = await Promise.all([0x7a, 0x7b, 0x7c, 0x7d].map(
      (byte) => identityFromSecretKey(new Uint8Array(32).fill(byte)),
    ));
    const relay = new FakeRelay();
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      maxConnections: 1,
    });

    await transport.start(transportContext(local));
    try {
      const discovered = transport.discover()[Symbol.asyncIterator]();
      for (const candidate of candidates) relay.emit(advertEvent(candidate, 3_600));
      await vi.advanceTimersByTimeAsync(2_000);

      const first = await discovered.next();
      expect(first.value?.remoteAddr.addr).toBe(toHex(candidates[0]!.publicKey));
      await transport.close(first.value!.remoteAddr);
      await vi.advanceTimersByTimeAsync(1_300);

      const second = await discovered.next();
      expect(second.value?.remoteAddr.addr).toBe(toHex(candidates[1]!.publicKey));
      await vi.advanceTimersByTimeAsync(31_000);
      await transport.close(second.value!.remoteAddr);
      await vi.advanceTimersByTimeAsync(1_300);

      const third = await discovered.next();
      expect(third.value?.remoteAddr.addr).toBe(toHex(candidates[2]!.publicKey));
    } finally {
      await transport.stop();
    }
  });

  it("settles the initial relay backlog before choosing the freshest advert", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x76));
    const shorter = await identityFromSecretKey(new Uint8Array(32).fill(0x77));
    const fresher = await identityFromSecretKey(new Uint8Array(32).fill(0x78));
    const relay = new FakeRelay();
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      maxConnections: 1,
    });

    await transport.start(transportContext(local));
    try {
      const discovered = transport.discover()[Symbol.asyncIterator]();
      relay.emit(advertEvent(shorter, 60));
      relay.emit(advertEvent(fresher, 120));
      await vi.advanceTimersByTimeAsync(750);
      expect((await discovered.next()).value?.remoteAddr.addr).toBe(toHex(fresher.publicKey));
    } finally {
      await transport.stop();
    }
  });

  it("keeps queued auto-connect reservations when adverts resolve before connect", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x41));
    const candidates = await Promise.all([0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49]
      .map((byte) => identityFromSecretKey(new Uint8Array(32).fill(byte))));
    const relay = new FakeRelay();
    const queued: string[] = [];
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      maxConnections: 8,
      logger: {
        debug: (...args) => {
          if (args[0] === "webrtc auto-connect queued" && typeof args[1] === "string") {
            queued.push(args[1]);
          }
        },
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      },
    });

    await transport.start(transportContext(local));
    try {
      transport.discover()[Symbol.asyncIterator]();
      for (const candidate of candidates) relay.emit(advertEvent(candidate, 3_600));
      await vi.advanceTimersByTimeAsync(2_000);
      expect(queued).toHaveLength(4);

      await Promise.all(candidates.slice(0, 4).map((candidate) =>
        transport.resolve(candidate.nodeAddr)));
      relay.emit(advertEvent(candidates[4]!, 3_600));
      await vi.advanceTimersByTimeAsync(2_000);

      expect(queued).toHaveLength(4);
    } finally {
      await transport.stop();
    }
  });

  it("reserves connection capacity for requested inbound peers", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x51));
    const candidates = await Promise.all([0x52, 0x53, 0x54, 0x55]
      .map((byte) => identityFromSecretKey(new Uint8Array(32).fill(byte))));
    const relay = new FakeRelay();
    const queued: string[] = [];
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      maxConnections: 4,
      maxAutoConnections: 2,
      logger: {
        debug: (...args) => {
          if (args[0] === "webrtc auto-connect queued" && typeof args[1] === "string") {
            queued.push(args[1]);
          }
        },
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      },
    });

    await transport.start(transportContext(local));
    try {
      transport.discover()[Symbol.asyncIterator]();
      for (const candidate of candidates) relay.emit(advertEvent(candidate, 3_600));
      await vi.advanceTimersByTimeAsync(2_000);

      expect(queued).toHaveLength(2);
    } finally {
      await transport.stop();
    }
  });

  it("prioritizes a previously successful auto-connect ingress", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x71));
    const arbitrary = await identityFromSecretKey(new Uint8Array(32).fill(0x72));
    const preferred = await identityFromSecretKey(new Uint8Array(32).fill(0x73));
    const relay = new FakeRelay();
    const queued: string[] = [];
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      maxConnections: 4,
      maxAutoConnections: 1,
      preferredAutoConnectPeers: [toHex(preferred.publicKey)],
      logger: {
        debug: (...args) => {
          if (args[0] === "webrtc auto-connect queued" && typeof args[1] === "string") {
            queued.push(args[1]);
          }
        },
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      },
    });

    await transport.start(transportContext(local));
    try {
      transport.discover()[Symbol.asyncIterator]();
      relay.emit(advertEvent(arbitrary));
      relay.emit(advertEvent(preferred));
      await vi.advanceTimersByTimeAsync(2_000);

      expect(queued).toEqual([toHex(preferred.publicKey)]);
    } finally {
      await transport.stop();
    }
  });

  it("retries a preferred ingress without the arbitrary-peer cooldown", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x74));
    const preferred = await identityFromSecretKey(new Uint8Array(32).fill(0x75));
    const relay = new FakeRelay();
    const queued: string[] = [];
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      maxConnections: 1,
      preferredAutoConnectPeers: [toHex(preferred.publicKey)],
      logger: {
        debug: (...args) => {
          if (args[0] === "webrtc auto-connect queued" && typeof args[1] === "string") {
            queued.push(args[1]);
          }
        },
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      },
    });

    await transport.start(transportContext(local));
    try {
      const discovered = transport.discover()[Symbol.asyncIterator]();
      relay.emit(advertEvent(preferred, 3_600));
      await vi.advanceTimersByTimeAsync(2_500);
      const first = await discovered.next();
      expect(first.value?.remoteAddr.addr).toBe(toHex(preferred.publicKey));

      await transport.close(first.value!.remoteAddr);
      await vi.advanceTimersByTimeAsync(2_500);
      expect(queued).toEqual([toHex(preferred.publicKey), toHex(preferred.publicKey)]);
    } finally {
      await transport.stop();
    }
  });

  it("reserves an auto-connect slot for a preferred ingress discovered later", async () => {
    vi.useFakeTimers();
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x74));
    const arbitrary = await Promise.all([0x75, 0x76]
      .map((byte) => identityFromSecretKey(new Uint8Array(32).fill(byte))));
    const preferred = await identityFromSecretKey(new Uint8Array(32).fill(0x77));
    const relay = new FakeRelay();
    const queued: string[] = [];
    const transport = new WebRtcTransport({
      relays: [relay.url],
      relayClients: [relayClient(relay)],
      rtcPeerConnection: FakeRtcPeerConnection as unknown as typeof RTCPeerConnection,
      autoConnect: true,
      maxConnections: 4,
      maxAutoConnections: 2,
      preferredAutoConnectPeers: [toHex(preferred.publicKey)],
      logger: {
        debug: (...args) => {
          if (args[0] === "webrtc auto-connect queued" && typeof args[1] === "string") {
            queued.push(args[1]);
          }
        },
        info: () => undefined,
        warn: () => undefined,
        error: () => undefined,
      },
    });

    await transport.start(transportContext(local));
    try {
      transport.discover()[Symbol.asyncIterator]();
      arbitrary.forEach((candidate) => relay.emit(advertEvent(candidate)));
      await vi.advanceTimersByTimeAsync(2_000);
      expect(queued).toHaveLength(1);

      relay.emit(advertEvent(preferred));
      await vi.advanceTimersByTimeAsync(2_000);
      expect(queued).toContain(toHex(preferred.publicKey));
      expect(queued).toHaveLength(2);
    } finally {
      await transport.stop();
    }
  });
});

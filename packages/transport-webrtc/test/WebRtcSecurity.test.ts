import { describe, expect, it } from "vitest";
import { identityFromSecretKey, toHex } from "@fips/core";

import { NostrPeerDiscovery } from "../src/NostrPeerDiscovery.js";
import { NostrRelayClient, type NostrEvent } from "../src/NostrRelayClient.js";
import { SignalValidationError, validateWebRtcSignal } from "../src/WebRtcSignal.js";
import { WebRtcTransport } from "../src/WebRtcTransport.js";

class FakeRelaySocket extends EventTarget {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static last?: FakeRelaySocket;

  readyState = FakeRelaySocket.CONNECTING;
  binaryType = "arraybuffer";
  readonly sent: string[] = [];

  constructor(public readonly url: string) {
    super();
    FakeRelaySocket.last = this;
  }

  open(): void {
    this.readyState = FakeRelaySocket.OPEN;
    this.dispatchEvent(new Event("open"));
  }

  receive(payload: unknown): void {
    this.dispatchEvent(new MessageEvent("message", { data: JSON.stringify(payload) }));
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(): void {
    this.readyState = FakeRelaySocket.CLOSED;
    this.dispatchEvent(new Event("close"));
  }
}

describe("WebRTC transport security regressions", () => {
  it("drops malformed and oversized Nostr EVENT frames without crashing", async () => {
    const identity = await identityFromSecretKey(new Uint8Array(32).fill(0x21));
    const relay = new NostrRelayClient({
      url: "wss://relay.example",
      webSocket: FakeRelaySocket as unknown as typeof WebSocket,
    });
    const discovery = new NostrPeerDiscovery({ identity, relays: [relay] });
    const received: NostrEvent[] = [];

    const subPromise = discovery.subscribeAdverts((event) => { received.push(event); });
    await Promise.resolve();
    const socket = FakeRelaySocket.last!;
    socket.open();
    const unsub = await subPromise;
    const subId = JSON.parse(socket.sent[0]!)[1] as string;

    // None of these malformed frames should throw uncaught exceptions.
    socket.receive(["EVENT", subId, null]);
    socket.receive(["EVENT", subId, {}]);
    socket.receive(["EVENT", subId, { kind: 37195, tags: [null] }]);
    socket.receive(["EVENT", subId, {
      id: "00".repeat(32), pubkey: "11".repeat(32), sig: "22".repeat(64),
      created_at: Math.floor(Date.now() / 1000), kind: 37195,
      tags: [["d", "fips-overlay-v1"], ["protocol", "fips-overlay-v1"]],
      content: "x".repeat(20_000),
    }]);

    expect(received).toEqual([]);
    unsub();
    discovery.stop();
    relay.close();
  });

  it("rejects malformed WebRTC candidate elements, array payloads, and inverted lifetimes", () => {
    const baseCtx = {
      knownNegotiationIds: new Set(["neg-1"]),
      seenNegotiationIds: new Set<string>(),
      nowMs: 10_000,
    };

    expect(() => validateWebRtcSignal({
      version: 1, negotiationId: "neg-1", linkType: "webrtc", kind: "offer",
      createdAtMs: 10_000, expiresAtMs: 70_001, payload: { sdp: "v=0" },
    }, baseCtx)).toThrow(/lifetime/);

    expect(() => validateWebRtcSignal({
      version: 1, negotiationId: "neg-1", linkType: "webrtc", kind: "candidate",
      createdAtMs: 9_000, expiresAtMs: 20_000,
      payload: { candidates: [null] },
    }, baseCtx)).toThrow(SignalValidationError);

    expect(() => validateWebRtcSignal({
      version: 1, negotiationId: "neg-1", linkType: "webrtc", kind: "candidate",
      createdAtMs: 9_000, expiresAtMs: 20_000,
      payload: { candidates: [{ candidate: 123 }] },
    }, baseCtx)).toThrow(SignalValidationError);

    expect(() => validateWebRtcSignal({
      version: 1, negotiationId: "neg-1", linkType: "webrtc", kind: "offer",
      createdAtMs: 9_000, expiresAtMs: 20_000,
      payload: [],
    }, baseCtx)).toThrow(SignalValidationError);

    expect(() => validateWebRtcSignal({
      version: 1, negotiationId: "neg-1", linkType: "webrtc", kind: "offer",
      createdAtMs: 20_000, expiresAtMs: 20_000,
      payload: { sdp: "v=0" },
    }, baseCtx)).toThrow(SignalValidationError);

    // Rust answers echo the browser offer's expiresAtMs alongside Rust's own
    // createdAtMs; a small positive browser clock skew must still validate.
    const skewedAnswer = validateWebRtcSignal({
      version: 1, negotiationId: "neg-1", linkType: "webrtc", kind: "answer",
      createdAtMs: 5_000, expiresAtMs: 70_000,
      payload: { sdp: "v=0" },
    }, baseCtx);
    expect(skewedAnswer.kind).toBe("answer");

    // Answers still cannot extend expiry past SIGNAL_TTL_MS ahead of local now.
    expect(() => validateWebRtcSignal({
      version: 1, negotiationId: "neg-1", linkType: "webrtc", kind: "answer",
      createdAtMs: 10_000, expiresAtMs: 70_001,
      payload: { sdp: "v=0" },
    }, baseCtx)).toThrow(/lifetime/);
  });

  it("rejects cross-peer reject signals for another peer's pending dial", async () => {
    const local = await identityFromSecretKey(new Uint8Array(32).fill(0x31));
    const target = await identityFromSecretKey(new Uint8Array(32).fill(0x32));
    const intruder = await identityFromSecretKey(new Uint8Array(32).fill(0x33));

    class StubPc extends EventTarget {
      connectionState = "new";
      iceConnectionState = "new";
      iceGatheringState = "complete";
      signalingState = "stable";
      localDescription: { type: string; sdp: string } | null = null;
      remoteDescription: { type: string; sdp: string } | null = null;
      createDataChannel() { return new EventTarget() as unknown as RTCDataChannel; }
      async createOffer() { return { type: "offer", sdp: "v=0\r\n" }; }
      async setLocalDescription(desc: { type: string; sdp: string }) { this.localDescription = desc; }
      close() { this.connectionState = "closed"; }
    }

    let sentNegotiationId = "";
    const transport = new WebRtcTransport({
      stunServers: [],
      rtcPeerConnection: StubPc as unknown as typeof RTCPeerConnection,
    });
    await transport.start({
      localIdentity: local,
      onPacket: () => {},
      sendLinkNegotiation: async (_remote, message) => { sentNegotiationId = message.negotiationId; },
    });

    const dialPromise = transport.connect({ transport: "webrtc", addr: toHex(target.publicKey) });
    await new Promise<void>((resolve) => { setTimeout(resolve, 10); });
    expect(sentNegotiationId).not.toBe("");

    // Intruder attempts to cancel target's dial using the same negotiationId.
    const now = Date.now();
    await expect(transport.handleLinkNegotiation(toHex(intruder.publicKey), {
      version: 1, negotiationId: sentNegotiationId, linkType: "webrtc", kind: "reject",
      createdAtMs: now, expiresAtMs: now + 60_000, payload: {},
    })).rejects.toThrow(/identity mismatch/);

    // Target's own reject must still be accepted (replay slot was not burned by intruder).
    await transport.handleLinkNegotiation(toHex(target.publicKey), {
      version: 1, negotiationId: sentNegotiationId, linkType: "webrtc", kind: "reject",
      createdAtMs: now, expiresAtMs: now + 60_000, payload: {},
    });
    await expect(dialPromise).rejects.toThrow(/peer rejected/);
    await transport.stop();
  });
});

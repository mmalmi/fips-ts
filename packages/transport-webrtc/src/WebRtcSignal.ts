import type { LinkNegotiationMessage } from "@fips/core";

export interface IceCandidateJson {
  candidate: string;
  sdpMid?: string | null;
  sdpMLineIndex?: number | null;
}

export interface WebRtcSignalPayload {
  sdp?: string;
  candidates?: IceCandidateJson[];
}

export type WebRtcSignal = LinkNegotiationMessage<WebRtcSignalPayload> & {
  linkType: "webrtc";
};

export interface WebRtcSignalValidationContext {
  knownNegotiationIds: Set<string>;
  seenNegotiationIds: Set<string>;
  nowMs: number;
}

export class SignalValidationError extends Error {}

const SIGNAL_TTL_MS = 60_000;
const MAX_SEEN_SIGNALS = 1_024;
const MAX_SDP_LENGTH = 48 * 1_024;
const MAX_CANDIDATES = 32;
const MAX_CANDIDATE_LENGTH = 2_048;

export function createWebRtcSignal(
  negotiationId: string,
  kind: WebRtcSignal["kind"],
  payload: WebRtcSignalPayload = {},
): WebRtcSignal {
  const createdAtMs = Date.now();
  return {
    version: 1, negotiationId, linkType: "webrtc", kind,
    createdAtMs, expiresAtMs: createdAtMs + SIGNAL_TTL_MS, payload,
  };
}

/** Retry only answers rejected by routing, never successfully sent signals. */
export async function sendAnswerWithRouteRetry(
  send: () => Promise<void>,
  isPending: () => boolean,
): Promise<void> {
  for (let attempt = 0; isPending(); attempt++) {
    try {
      await send();
      return;
    } catch (error) {
      if (!(error instanceof Error) || !error.message.startsWith("no route to ") || attempt === 3) throw error;
      await new Promise<void>((resolve) => { setTimeout(resolve, 1_000 * 2 ** attempt); });
    }
  }
}

export function validateWebRtcSignal(
  message: LinkNegotiationMessage,
  ctx: WebRtcSignalValidationContext,
): WebRtcSignal {
  if (message.linkType !== "webrtc") {
    throw new SignalValidationError(`bad link type ${message.linkType}`);
  }
  if (message.expiresAtMs < ctx.nowMs) {
    throw new SignalValidationError("signal expired");
  }
  if (message.expiresAtMs <= message.createdAtMs) {
    throw new SignalValidationError("signal expiresAtMs must be after createdAtMs");
  }
  if (!Number.isSafeInteger(message.expiresAtMs) || !Number.isSafeInteger(message.createdAtMs)) {
    throw new SignalValidationError("invalid WebRTC signal lifetime");
  }
  // Peers answering our offer may echo our offer's expiresAtMs alongside their
  // own createdAtMs; allow bounded clock skew on non-offer replies while still
  // capping expiry to SIGNAL_TTL_MS ahead of our local clock.
  const maxLifetimeMs = message.kind === "offer" ? SIGNAL_TTL_MS : SIGNAL_TTL_MS * 2;
  if (
    message.expiresAtMs - message.createdAtMs > maxLifetimeMs
    || (message.kind !== "offer" && message.expiresAtMs > ctx.nowMs + SIGNAL_TTL_MS)
  ) {
    throw new SignalValidationError("invalid WebRTC signal lifetime");
  }
  if (message.createdAtMs > ctx.nowMs + SIGNAL_TTL_MS) {
    throw new SignalValidationError("signal createdAtMs in future");
  }
  if (typeof message.payload !== "object" || message.payload === null || Array.isArray(message.payload)) {
    throw new SignalValidationError("WebRTC negotiation payload must be an object");
  }
  const signal = message as WebRtcSignal;
  validateSignalBody(signal);
  validateSignalSession(signal, ctx);
  return signal;
}

function validateSignalBody(signal: WebRtcSignal): void {
  if (signal.kind === "offer" || signal.kind === "answer") {
    if (typeof signal.payload.sdp !== "string" || signal.payload.sdp.length === 0) {
      throw new SignalValidationError("offer/answer requires sdp");
    }
    if (signal.payload.sdp.length > MAX_SDP_LENGTH) {
      throw new SignalValidationError("offer/answer SDP is too large");
    }
  } else if (signal.kind === "candidate") {
    if (!Array.isArray(signal.payload.candidates) || signal.payload.candidates.length === 0) {
      throw new SignalValidationError("candidate signal requires candidates[]");
    }
    if (
      signal.payload.candidates.length > MAX_CANDIDATES
      || signal.payload.candidates.some(
        (candidate) =>
          typeof candidate !== "object"
          || candidate === null
          || Array.isArray(candidate)
          || typeof candidate.candidate !== "string"
          || candidate.candidate.length > MAX_CANDIDATE_LENGTH
          || (candidate.sdpMid != null && typeof candidate.sdpMid !== "string")
          || (candidate.sdpMLineIndex != null && !Number.isInteger(candidate.sdpMLineIndex)),
      )
    ) {
      throw new SignalValidationError("candidate signal exceeds limits");
    }
  }
}

function validateSignalSession(
  signal: WebRtcSignal,
  ctx: WebRtcSignalValidationContext,
): void {
  if (
    signal.kind === "answer"
    || signal.kind === "candidate"
    || signal.kind === "reject"
  ) {
    if (!ctx.knownNegotiationIds.has(signal.negotiationId)) {
      throw new SignalValidationError("unknown negotiationId for answer/candidate");
    }
  }
  const replayKey = `${signal.negotiationId}:${signal.kind}`;
  if (ctx.seenNegotiationIds.has(replayKey)) {
    throw new SignalValidationError("duplicate signal in replay window");
  }
}


export interface CachedSignal {
  remote: string;
  sdp: string;
  expiresAtMs: number;
  inFlight: boolean;
  retryable: boolean;
  lastAttemptAtMs: number;
  response?: WebRtcSignal;
  responseIsLive?: () => boolean;
}

/** Bounded idempotency for authenticated retransmissions of the same SDP. */
export class WebRtcSignalCache {
  private readonly entries = new Map<string, CachedSignal>();
  // Small replay records outlive eviction of the larger cached SDP responses.
  private readonly seenUntil = new Map<string, number>();

  checkReplaySlot(signal: WebRtcSignal, now: number): void {
    const key = `${signal.negotiationId}:${signal.kind}`;
    // A negotiation ID stays spent until expired entries are reclaimed for new IDs.
    if (this.seenUntil.has(key)) {
      throw new SignalValidationError("duplicate signal in replay window");
    }
    if (this.seenUntil.size < MAX_SEEN_SIGNALS) return;
    for (const [id, expiry] of this.seenUntil) {
      if (expiry < now) this.seenUntil.delete(id);
    }
    if (this.seenUntil.size >= MAX_SEEN_SIGNALS) {
      throw new SignalValidationError("WebRTC negotiation replay cache full");
    }
  }

  markSeen(signal: WebRtcSignal): void {
    this.seenUntil.set(`${signal.negotiationId}:${signal.kind}`, signal.expiresAtMs);
  }

  duplicate(signal: WebRtcSignal, remote: string): CachedSignal | undefined {
    this.prune();
    const cached = this.entries.get(`${signal.negotiationId}:${signal.kind}`);
    return cached?.remote === remote && cached.sdp === signal.payload?.sdp ? cached : undefined;
  }

  remember(signal: WebRtcSignal, remote: string): CachedSignal | undefined {
    if (signal.kind !== "offer" && signal.kind !== "answer") return;
    this.prune();
    if (this.entries.size >= 64) {
      let evictKey: string | undefined;
      for (const [key, value] of this.entries) {
        if (!value.inFlight && !value.responseIsLive?.()) { evictKey = key; break; }
      }
      // Refused offers must not evict a response still needed by a live PC.
      if (evictKey === undefined) return;
      this.entries.delete(evictKey);
    }
    const now = Date.now();
    const cached: CachedSignal = {
      remote, sdp: signal.payload.sdp!, expiresAtMs: Math.min(signal.expiresAtMs, now + 60_000),
      inFlight: signal.kind === "offer", retryable: false, lastAttemptAtMs: now,
    };
    this.entries.set(`${signal.negotiationId}:${signal.kind}`, cached);
    return cached;
  }

  rememberResponse(cached: CachedSignal, response: WebRtcSignal, isLive?: () => boolean): void {
    // A stopped generation or expired entry cannot replace a newer record.
    if (this.entries.get(`${response.negotiationId}:offer`) !== cached) return;
    cached.response = response;
    cached.responseIsLive = isLive;
    cached.retryable = false;
  }

  clear(): void { this.entries.clear(); this.seenUntil.clear(); }

  private prune(): void {
    const now = Date.now();
    for (const [key, value] of this.entries) {
      if (value.expiresAtMs < now) this.entries.delete(key);
    }
  }
}

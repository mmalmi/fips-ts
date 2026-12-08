import { toHex } from "../codec/hex.js";

const SIGNAL_TTL_MS = 120_000;
const CLOCK_SKEW_MS = 60_000;
const decoder = new TextDecoder("utf-8", { fatal: true });
const encoder = new TextEncoder();

interface TraversalOffer {
  sessionId: string;
  nonce: string;
  issuedAt: number;
  expiresAt: number;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const isTimestamp = (value: unknown): value is number =>
  Number.isSafeInteger(value) && (value as number) >= 0;
const isIdentifier = (value: unknown): value is string =>
  typeof value === "string" && /^[!-~]{1,128}$/.test(value);
const isAddress = (value: unknown): boolean => isRecord(value)
  && typeof value.protocol === "string" && typeof value.ip === "string"
  && Number.isInteger(value.port) && (value.port as number) >= 0 && (value.port as number) <= 65535;

function parseTraversalOffer(
  body: Uint8Array,
  actualSenderNpub: string,
  localNpub: string,
): TraversalOffer | undefined {
  let offer: unknown;
  try { offer = JSON.parse(decoder.decode(body)); } catch { return; }
  if (!isRecord(offer) || offer.type !== "offer") return;
  if (!isIdentifier(offer.sessionId) || !isIdentifier(offer.nonce)) return;
  if (!isTimestamp(offer.issuedAt) || !isTimestamp(offer.expiresAt) || offer.expiresAt <= offer.issuedAt) return;
  if (offer.senderNpub !== actualSenderNpub || offer.recipientNpub !== localNpub) return;
  if (!Array.isArray(offer.localAddresses) || !offer.localAddresses.every(isAddress)) return;
  if (offer.reflexiveAddress != null && !isAddress(offer.reflexiveAddress)) return;
  if (offer.stunServer != null && typeof offer.stunServer !== "string") return;
  return { sessionId: offer.sessionId, nonce: offer.nonce, issuedAt: offer.issuedAt, expiresAt: offer.expiresAt };
}

/** Called only for an admitted, authenticated session destination. */
export function unsupportedTraversalAnswer(
  body: Uint8Array,
  now: number,
  actualSenderNpub: string,
  localNpub: string,
  random: (length: number) => Uint8Array,
): Uint8Array | undefined {
  if (body.length > 4096 || !isTimestamp(now) || !isTimestamp(now + SIGNAL_TTL_MS)) return;
  const offer = parseTraversalOffer(body, actualSenderNpub, localNpub);
  if (!offer) return;

  // Match native freshness: the sender can shorten, but cannot extend, our TTL.
  // JS rejects timestamps outside its exact integer range instead of rounding u64.
  const expiry = Math.min(offer.expiresAt, offer.issuedAt + SIGNAL_TTL_MS);
  if (offer.issuedAt - now > CLOCK_SKEW_MS || expiry + CLOCK_SKEW_MS <= now
    || now - offer.issuedAt > SIGNAL_TTL_MS + CLOCK_SKEW_MS) return;

  return encoder.encode(JSON.stringify({
    type: "answer", sessionId: offer.sessionId, issuedAt: now, expiresAt: now + SIGNAL_TTL_MS,
    nonce: `${now}-${toHex(random(8))}`, senderNpub: localNpub, recipientNpub: actualSenderNpub,
    inReplyTo: offer.nonce, accepted: false, reflexiveAddress: null, localAddresses: [],
    stunServer: null, punch: null, reason: "traversal-unsupported", offerReceivedAt: now,
  }));
}

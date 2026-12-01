export const LINK_NEGOTIATION_SERVICE_PORT = 257;
export const LINK_NEGOTIATION_VERSION = 1 as const;

export type LinkNegotiationKind = "offer" | "answer" | "candidate" | "reject";

export interface LinkNegotiationMessage<T = unknown> {
  version: typeof LINK_NEGOTIATION_VERSION;
  negotiationId: string;
  linkType: string;
  kind: LinkNegotiationKind;
  createdAtMs: number;
  expiresAtMs: number;
  payload: T;
}

export function encodeLinkNegotiationMessage(message: LinkNegotiationMessage): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(message));
}

const MAX_LINK_NEGOTIATION_BYTES = 64 * 1024;
const MAX_NEGOTIATION_ID_LEN = 128;
const MAX_LINK_TYPE_LEN = 64;

export function decodeLinkNegotiationMessage(payload: Uint8Array): LinkNegotiationMessage {
  if (payload.length > MAX_LINK_NEGOTIATION_BYTES) {
    throw new Error("link negotiation payload too large");
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder().decode(payload));
  } catch {
    throw new Error("invalid link-negotiation JSON");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("link negotiation must be an object");
  }
  const message = value as Partial<LinkNegotiationMessage>;
  if (message.version !== LINK_NEGOTIATION_VERSION) throw new Error("bad link-negotiation version");
  if (
    typeof message.negotiationId !== "string"
    || message.negotiationId.length === 0
    || message.negotiationId.length > MAX_NEGOTIATION_ID_LEN
  ) {
    throw new Error("missing link-negotiation id");
  }
  if (
    typeof message.linkType !== "string"
    || message.linkType.length === 0
    || message.linkType.length > MAX_LINK_TYPE_LEN
  ) {
    throw new Error("missing link-negotiation type");
  }
  if (!(["offer", "answer", "candidate", "reject"] as const).includes(
    message.kind as LinkNegotiationKind,
  )) {
    throw new Error("bad link-negotiation kind");
  }
  if (!Number.isSafeInteger(message.createdAtMs) || !Number.isSafeInteger(message.expiresAtMs)) {
    throw new Error("bad link-negotiation lifetime");
  }
  return message as LinkNegotiationMessage;
}

import { randomBytes, toHex, type DiscoveredPeer } from "@fips/core";

import type { NostrEvent } from "./NostrRelayClient.js";
import {
  DEFAULT_STUN_SERVERS,
  DEFAULT_ICE_GATHER_TIMEOUT_MS,
  type WebRtcTransportConfig,
} from "./WebRtcTransportConfig.js";

export type ResolvedWebRtcTransportConfig = Required<
  Pick<
    WebRtcTransportConfig,
    | "relays"
    | "stunServers"
    | "advertiseOnNostr"
    | "acceptConnections"
    | "autoConnect"
    | "mtu"
    | "maxConnections"
    | "maxAutoConnections"
    | "connectTimeoutMs"
    | "relayConnectTimeoutMs"
    | "iceGatherTimeoutMs"
    | "dataChannelLabel"
    | "ordered"
  >
> & WebRtcTransportConfig;

export function resolveWebRtcTransportConfig(config: WebRtcTransportConfig): ResolvedWebRtcTransportConfig {
  const maxConnections = config.maxConnections ?? 32;
  return {
    relays: [],
    advertiseOnNostr: false,
    acceptConnections: config.acceptConnections ?? config.advertiseOnNostr ?? false,
    autoConnect: false,
    mtu: 1200,
    maxConnections,
    maxAutoConnections: Math.min(
      maxConnections,
      Math.max(0, config.maxAutoConnections ?? maxConnections),
    ),
    connectTimeoutMs: 30_000,
    relayConnectTimeoutMs: 5_000,
    dataChannelLabel: "fips",
    ordered: true,
    ...config,
    stunServers: [...(config.stunServers ?? DEFAULT_STUN_SERVERS)],
    iceGatherTimeoutMs: config.iceGatherTimeoutMs ?? DEFAULT_ICE_GATHER_TIMEOUT_MS,
  };
}

export interface PendingInboundConnection {
  timer: ReturnType<typeof setTimeout>;
  remotePubkeyHex: string;
  pc: RTCPeerConnection;
}

export function randomId(): string {
  return toHex(randomBytes(16));
}

export function incomingOfferReplacesPendingDial(
  localPubkeyHex: string,
  remotePubkeyHex: string,
): boolean {
  // Rust FIPS orders the complete x-only identity, independent of the
  // compressed key's parity. Discovery advertises the even encoding.
  return localPubkeyHex.slice(2).toLowerCase() > remotePubkeyHex.slice(2).toLowerCase();
}

export function hasPendingInboundForPeer(
  pending: Iterable<{ remotePubkeyHex: string }>,
  remotePubkeyHex: string,
): boolean {
  return [...pending].some((item) => item.remotePubkeyHex === remotePubkeyHex);
}

export function waitForIceGatheringComplete(
  pc: RTCPeerConnection,
  timeoutMs: number,
): Promise<void> {
  if (pc.iceGatheringState === "complete" || pc.connectionState === "closed") return Promise.resolve();
  return new Promise((resolve) => {
    const finish = () => {
      clearTimeout(timer);
      pc.removeEventListener("icegatheringstatechange", onChange);
      pc.removeEventListener("connectionstatechange", onChange);
      resolve();
    };
    const timer = setTimeout(finish, timeoutMs);
    function onChange() {
      if (pc.iceGatheringState === "complete" || pc.connectionState === "closed") finish();
    }
    pc.addEventListener("icegatheringstatechange", onChange);
    pc.addEventListener("connectionstatechange", onChange);
  });
}

export function cloneDiscoveredPeer(peer: DiscoveredPeer): DiscoveredPeer {
  return {
    remoteAddr: { ...peer.remoteAddr },
    publicKey: peer.publicKey ? new Uint8Array(peer.publicKey) : undefined,
    meta: peer.meta
      ? Object.fromEntries(Object.entries(peer.meta).map(([key, value]) => [
        key,
        Array.isArray(value) ? [...value] : value,
      ]))
      : undefined,
  };
}

export function advertExpiryMs(
  event: NostrEvent,
  ttlMs: number,
  nowMs: number,
): number | undefined {
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) return undefined;
  const createdAtMs = event.created_at * 1_000;
  if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0) return undefined;
  const localExpiryMs = Math.min(createdAtMs + ttlMs, nowMs + ttlMs);
  const expiration = event.tags.find((tag) => tag[0] === "expiration")?.[1];
  if (expiration === undefined) return localExpiryMs;
  if (!/^\d+$/.test(expiration)) return undefined;
  const advertisedExpiryMs = Number(expiration) * 1_000;
  if (!Number.isSafeInteger(advertisedExpiryMs)) return undefined;
  return Math.min(localExpiryMs, advertisedExpiryMs);
}

export interface AdvertWaiter {
  resolve: (peer: DiscoveredPeer | undefined) => void;
  timer: ReturnType<typeof setTimeout>;
  signal?: AbortSignal;
  onAbort?: () => void;
}

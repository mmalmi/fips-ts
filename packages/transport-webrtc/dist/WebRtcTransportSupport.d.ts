import { type DiscoveredPeer } from "@fips/core";
import type { NostrEvent } from "./NostrRelayClient.js";
import { type WebRtcTransportConfig } from "./WebRtcTransportConfig.js";
export type ResolvedWebRtcTransportConfig = Required<Pick<WebRtcTransportConfig, "relays" | "stunServers" | "advertiseOnNostr" | "acceptConnections" | "autoConnect" | "mtu" | "maxConnections" | "maxAutoConnections" | "connectTimeoutMs" | "relayConnectTimeoutMs" | "iceGatherTimeoutMs" | "dataChannelLabel" | "ordered">> & WebRtcTransportConfig;
export declare function resolveWebRtcTransportConfig(config: WebRtcTransportConfig): ResolvedWebRtcTransportConfig;
export interface PendingInboundConnection {
    timer: ReturnType<typeof setTimeout>;
    remotePubkeyHex: string;
    pc: RTCPeerConnection;
}
export declare function randomId(): string;
export declare function incomingOfferReplacesPendingDial(localPubkeyHex: string, remotePubkeyHex: string): boolean;
export declare function hasPendingInboundForPeer(pending: Iterable<{
    remotePubkeyHex: string;
}>, remotePubkeyHex: string): boolean;
export declare function waitForIceGatheringComplete(pc: RTCPeerConnection, timeoutMs: number): Promise<void>;
export declare function cloneDiscoveredPeer(peer: DiscoveredPeer): DiscoveredPeer;
export declare function advertExpiryMs(event: NostrEvent, ttlMs: number, nowMs: number): number | undefined;
export interface AdvertWaiter {
    resolve: (peer: DiscoveredPeer | undefined) => void;
    timer: ReturnType<typeof setTimeout>;
    signal?: AbortSignal;
    onAbort?: () => void;
}

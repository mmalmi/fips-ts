import { type DiscoveredPeer, type LinkNegotiationMessage, type NodeAddr, type Transport, type TransportAddress, type TransportContext } from "@fips/core";
import type { WebRtcTransportConfig } from "./WebRtcTransportConfig.js";
export declare class WebRtcTransport implements Transport {
    readonly type = "webrtc";
    readonly mtu: number;
    private ctx?;
    private localPubkeyHex;
    private readonly cfg;
    private readonly logger;
    private readonly RTCPC;
    private peerDiscovery?;
    private relayClients;
    private ownsRelayClients;
    private readonly conns;
    private readonly supersededConnections;
    private readonly pendingDials;
    private readonly pendingInbound;
    private readonly pendingConnects;
    private readonly autoConnectPeers;
    private readonly pendingAutoConnects;
    private readonly knownSessionIds;
    private readonly signalCache;
    private readonly advertCache;
    private readonly peersWithTraffic;
    private readonly advertWaiters;
    private readonly autoReconnectTimers;
    private readonly autoConnectAttempts;
    private readonly autoConnectPolicy;
    private autoConnectAttemptSequence;
    private autoConnectFillTimer?;
    private discoveryStream?;
    private advertCleanup?;
    private advertRefreshTimer?;
    private stopping;
    constructor(config: WebRtcTransportConfig);
    start(ctx: TransportContext): Promise<void>;
    private initRelayClients;
    stop(): Promise<void>;
    private handleAdvert;
    /** Replace the identities auto-connect dials first. Newly preferred peers are dialed at once. */
    setPreferredAutoConnectPeers(peers: readonly string[]): void;
    /** A live peer republished its advert: lift any failure backoff toward it. */
    private handleAdvertRefresh;
    private fillAutoConnectSlots;
    private publishLocalAdvert;
    resolve(nodeAddr: NodeAddr, signal?: AbortSignal): Promise<DiscoveredPeer | undefined>;
    private resolveAdvertWaiters;
    private settleAdvertWaiter;
    discover(): AsyncIterable<DiscoveredPeer>;
    connect(addr: TransportAddress): Promise<void>;
    send(addr: TransportAddress, packet: Uint8Array): Promise<void>;
    close(addr: TransportAddress): Promise<void>;
    handlePeerRestart(remotePubkeyHex: string): Promise<void>;
    handleSessionEstablished(remotePubkeyHex: string, restarted?: boolean): void;
    private startInitiatorHandshake;
    private createConnection;
    private handleIncomingSignal;
    private handleDuplicateSignal;
    private processIncomingOffer;
    /**
     * Synchronous admission check + pending reservation: must not yield between
     * checking limits and calling `this.pendingInbound.set(...)`.
     */
    private reserveIncomingOffer;
    private handleIncomingOffer;
    private handleInboundConnectionState;
    private scheduleAutoReconnect;
    private ownedPeerAddress;
    private retireExistingConnection;
    private handleAutoConnectFailure;
    private clearPendingInbound;
    private rejectIncomingOffer;
    handleLinkNegotiation(remotePubkeyHex: string, message: LinkNegotiationMessage): Promise<void>;
    private sendWebRtcSignal;
    private peerAllowed;
    private speculativeAutoConnects;
    private autoConnectCapacityUsed;
    private abortPendingDial;
    private rememberKnownSession;
    private maxSpeculativeAutoConnects;
}

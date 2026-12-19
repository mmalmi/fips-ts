import type { PeerSharing } from "./PeerSharing.js";
import type { FipsIdentity } from "../identity/index.js";
import { type NodeAddr } from "../nodeaddr/index.js";
import { type SessionDatagram } from "../protocol/link.js";
import { type Logger, type Transport, type TransportAddress } from "../transport/types.js";
import { type SourcePath } from "./SourcePaths.js";
import { type AdjacentPeer } from "./PeerState.js";
type OutboundSessionDatagram = Omit<SessionDatagram, "payload"> & {
    payload: Uint8Array | ((nextHop: AdjacentPeer) => Uint8Array[]);
};
interface FipsRoutingConfig {
    identity: FipsIdentity;
    forwarding: boolean;
    strictClient?: boolean;
    sharing?: PeerSharing;
    assertNodeAllowed?: (nodeAddr: NodeAddr) => void;
    routingMode: "tree" | "reply_learned";
    defaultRoute?: string;
    adaptiveMultipath?: boolean;
    transports: Transport[];
    logger: Logger;
    randomBytes: (length: number) => Uint8Array;
    getPeers: () => Iterable<AdjacentPeer>;
    getPeerByPubkey: (pubkeyHex: string) => AdjacentPeer | undefined;
    getPeerByNodeAddr: (nodeAddrHex: string) => AdjacentPeer | undefined;
    sendLinkMessage: (peer: AdjacentPeer, msgType: number, payload: Uint8Array) => Promise<void>;
    connectKnownPeer: (transport: Transport, remoteAddr: TransportAddress, remotePubkey: Uint8Array) => Promise<void>;
    handleLocalSession: (peer: AdjacentPeer, srcNodeAddr: NodeAddr, payload: Uint8Array) => Promise<void | boolean> | void | boolean;
    onPeerDisconnect?: (peer: AdjacentPeer, reason: number) => void;
    emitError: (error: Error, where: string) => void;
    isStarted: () => boolean;
}
export declare class FipsRouting {
    private readonly cfg;
    private readonly treeState;
    private readonly pendingRouteResolutions;
    private readonly lookupReversePaths;
    private readonly originLookups;
    private readonly adaptive;
    private readonly sourcePaths;
    private readonly learnedRoutes;
    private readonly coordCache;
    private readonly treeHopCache;
    private readonly bloomRouting;
    private readonly lookup;
    private readonly localNodeAddrHex;
    private readonly debugEnabled;
    private cachedTreeAnnounce?;
    private pendingTreeBroadcast?;
    private treeBroadcastTimer?;
    private lastTreeBroadcastMs;
    private treeBurstUsed;
    private treeAnnounceSentSeq;
    private clientSequence;
    private pendingForwardRaw?;
    constructor(cfg: FipsRoutingConfig);
    get coords(): NodeAddr[];
    coordinatesFor(nodeAddrHex: string): NodeAddr[] | undefined;
    cacheAuthenticatedCoordinates(nodeAddr: NodeAddr, coords: NodeAddr[]): void;
    /** Whether a currently usable carrier can still route to this identity. */
    hasUsableRoute(nodeAddrHex: string): boolean;
    setSourcePaths(destination: string, paths: readonly SourcePath[]): void;
    noteSourceReport(destination: string, report: Uint8Array, nowMs: number, sessionMs: number): void;
    resetSourceFeedback(destination: string): void;
    isSourceCarrier(destination: string, peer: AdjacentPeer): boolean;
    hasSourcePaths(destination: string): boolean;
    /** Checking availability must not consume a scheduler turn. */
    peekNextHop(nodeAddrHex: string): AdjacentPeer | undefined;
    stop(): void;
    removePeer(peerNodeAddr: NodeAddr): void;
    handleLinkMessage(peer: AdjacentPeer, msgType: number, payload: Uint8Array): Promise<void>;
    private handleLegacyClientMessage;
    private handleExtensionMessage;
    private handleSessionDatagram;
    private deliverLocalWithCoords;
    sendTreeAnnounce(peer: AdjacentPeer, allowLegacyProbe?: boolean): Promise<void>;
    private handleClientRole;
    scheduleTreeAnnounce(peer: AdjacentPeer): void;
    /** Topology changed (new authenticated peer or tree coordinates): unreachable targets may now resolve. */
    resetLookupBackoff(): void;
    /** An authenticated session proves this node reachable; drop its lookup backoff. */
    noteSessionEstablished(nodeAddrHex: string): void;
    /** Reuse the authenticated heartbeat cadence for bounded capability retries. */
    refreshClientRole(): Promise<void>;
    replayPendingLookupsFor(peer: AdjacentPeer): Promise<void>;
    ensureFirstContactRoute(target: NodeAddr, targetHex: string, targetPubkey: Uint8Array): Promise<void>;
    sendFspToward(remoteNodeAddr: NodeAddr, fspFrame: OutboundSessionDatagram["payload"], options?: {
        allowTransportResolve?: boolean;
        targetPubkey?: Uint8Array;
        destNodeHex?: string;
        applicationBytes?: number;
    }): Promise<void>;
    private learnedApplicationHop;
    private selectAdaptiveHop;
    private sendBound;
    sendFspReplyToward(remoteNodeAddr: NodeAddr, fspFrame: Uint8Array, previousHop: AdjacentPeer): Promise<void>;
    private sendSessionDatagramVia;
    handlePathBroken(destHex: string, peer: AdjacentPeer, reporterIsAdjacent: boolean): void;
    handleMtuExceeded(destHex: string, peer: AdjacentPeer, mtu: number): void;
    refreshRouteFromError(destAddr: NodeAddr, destHex: string, targetPubkey: Uint8Array): void;
    learnReverseRoute(destinationNodeHex: string, nextHop: AdjacentPeer, pathMtu?: number, nowMs?: number): void;
    private broadcastTreeAnnounce;
    private sendTreeAnnounceToAll;
    private handleTreeAnnounce;
    private cacheSessionCoordinates;
    private cacheCoordinates;
    private sendSessionDatagram;
    private sendSessionDatagramSlow;
    private discoverNextHop;
    private ensureHopMtu;
    private pathMtuFor;
    private usableCarrier;
    private nextHopFor;
    private selectIndirectNextHop;
    private resolveRoute;
    /** Resolve only the identity: FSP signaling can be needed before its carrier exists. */
    resolveIdentity(nodeAddr: NodeAddr, abort: AbortController): Promise<Uint8Array>;
}
export {};

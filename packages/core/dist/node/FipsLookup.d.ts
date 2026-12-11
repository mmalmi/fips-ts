import { type FipsIdentity } from "../identity/index.js";
import { type NodeAddr } from "../nodeaddr/index.js";
import { type LookupRequest } from "../protocol/discovery.js";
import { type Logger, type Transport } from "../transport/types.js";
import type { OriginLookupRegistry } from "./OriginLookupRegistry.js";
import { type AdjacentPeer } from "./PeerState.js";
export interface LookupReversePath {
    peer: AdjacentPeer;
    expiresAtMs: number;
    forwardedNextHops: Set<string>;
    request: LookupRequest;
}
export interface FipsLookupConfig {
    identity: FipsIdentity;
    forwarding: boolean;
    routingMode: "tree" | "reply_learned";
    defaultRoute?: string;
    transports: Transport[];
    logger: Logger;
    randomBytes: (length: number) => Uint8Array;
    originLookups: OriginLookupRegistry;
    lookupReversePaths: Map<string, LookupReversePath>;
    assertNodeAllowed?: (nodeAddr: NodeAddr) => void;
    getCoords: () => NodeAddr[];
    treeRoot?: () => NodeAddr;
    getPeers: () => Iterable<AdjacentPeer>;
    getPeerByPubkey: (pubkeyHex: string) => AdjacentPeer | undefined;
    getPeerByNodeAddr: (nodeAddrHex: string) => AdjacentPeer | undefined;
    isTreePeer: (peerNodeAddr: NodeAddr, peerNodeHex: string) => boolean;
    nextHopFor: (destNodeHex: string, excludedPeer?: AdjacentPeer, minMtu?: number) => AdjacentPeer | undefined;
    cacheCoordinates: (nodeAddr: NodeAddr, coords: NodeAddr[]) => void;
    learnReverseRoute: (destNodeHex: string, nextHop: AdjacentPeer, pathMtu?: number, nowMs?: number) => void;
    resolveRoute: (destNodeAddr: NodeAddr, destNodeHex: string) => Promise<void>;
    sendLinkMessage: (peer: AdjacentPeer, msgType: number, payload: Uint8Array) => Promise<void>;
    emitError: (error: Error, where: string) => void;
    isStarted: () => boolean;
}
export declare class FipsLookup {
    private readonly cfg;
    private readonly lookupBackoff;
    private readonly lookupForwardLimiter;
    private readonly deferredLookupForwards;
    constructor(cfg: FipsLookupConfig);
    stop(): void;
    resetBackoff(): void;
    noteSessionEstablished(nodeAddrHex: string): void;
    hasOriginPeers(excludedPeer?: AdjacentPeer, minMtu?: number): boolean;
    handleIncomingRequest(peer: AdjacentPeer, payload: Uint8Array): Promise<void>;
    handleResponse(peer: AdjacentPeer, payload: Uint8Array): Promise<void>;
    replayPendingFor(peer: AdjacentPeer): Promise<void>;
    ensureFirstContactRoute(target: NodeAddr, targetHex: string, targetPubkey: Uint8Array): Promise<void>;
    refreshTransitRoute(target: NodeAddr, targetHex: string, previousHop?: AdjacentPeer, minMtu?: number, targetPubkey?: Uint8Array): Promise<string | undefined>;
    private assertLookupAllowed;
    private runOriginLookup;
    private handleRequest;
    private selectForwardTargets;
    private answerLocalLookup;
    private recordReversePath;
    private sendToNextHops;
    private fallbackPeers;
    private deferForward;
    private resolveAndForward;
    private forwardResponse;
    private handleOriginResponse;
    private originLookupPeers;
    private retryOriginLookup;
    private pruneReversePaths;
}

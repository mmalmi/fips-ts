import type { FspExtensions } from "../fsp/extensions.js";
import type { DecryptedFspRecord, FspSession } from "../fsp/session.js";
import { type ParsedFspEstablished } from "../fsp/wire.js";
import type { ReceiverReports } from "../mmp/receiverReports.js";
import { type NodeAddr } from "../nodeaddr/index.js";
import type { Logger } from "../transport/types.js";
import type { FipsRouting } from "./FipsRouting.js";
import { type AdjacentPeer } from "./PeerState.js";
export interface Session {
    remoteNodeAddr: NodeAddr;
    remoteNodeHex?: string;
    remotePubkeyHex?: string;
    remotePubkey?: Uint8Array;
    indexedPubkeys?: string[];
    fsp: FspSession;
    currentKBit: boolean;
    lastApplicationActivityMs?: number;
    pendingResponderFsp?: FspSession;
    pendingResponderTimer?: ReturnType<typeof setTimeout>;
    inboundTimer?: ReturnType<typeof setTimeout>;
    previousFsp?: {
        fsp: FspSession;
        kBit: boolean;
        expiresAtMs: number;
        awaitingKeyPhase: boolean;
    };
    earlyEstablishedRecords?: Array<{
        peer: AdjacentPeer;
        frame: Uint8Array;
    }>;
    earlyEstablishedBytes?: number;
    setupPromise?: Promise<void>;
    setupTimer?: ReturnType<typeof setTimeout>;
    setupResolve?: () => void;
    setupReject?: (err: Error) => void;
    receiverReports?: ReceiverReports;
    routeWarmup?: {
        peer: AdjacentPeer;
        remaining: number;
    };
    warmups?: WeakMap<AdjacentPeer, {
        peer: AdjacentPeer;
        remaining: number;
    }>;
    lastCoordsWarmupErrorMs?: number;
    extensions?: FspExtensions;
}
export interface OpenedSessionRecord {
    receiveFsp: FspSession;
    promotePending: boolean;
    adoptedKBit: boolean;
    result: DecryptedFspRecord;
}
export declare function expireDrainingEpoch(session: Session, nowMs: number): void;
/**
 * Treat the FSP K-bit as a lookup hint: try the expected current slot with
 * zero allocations first, then trial-decrypt remaining slots carrying the
 * received bit before opposite-bit slots. Failed attempts leave replay
 * windows untouched because `decryptParsed` accepts only after AEAD succeeds.
 */
export declare function decryptSessionRecord(session: Session, frame: ParsedFspEstablished): OpenedSessionRecord | undefined;
/**
 * Handle an unencrypted FSP routing error signal (FSP_FLAG_U) from a transit router.
 * Admitted only when it targets a locally active session and arrives on that
 * session's active next hop, mirroring Rust's routing-signal admission checks.
 */
export declare function handleFspRoutingErrorSignal(peer: AdjacentPeer, fspFrame: Uint8Array, sessions: Map<string, Session>, routing: FipsRouting, logger: Logger, sendWarmup: (session: Session, destHex: string) => void): void;

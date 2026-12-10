import type { FspExtensions } from "../fsp/extensions.js";
import type { FspSession } from "../fsp/session.js";
import { type ParsedFspEstablished } from "../fsp/wire.js";
import type { ReceiverReports } from "../mmp/receiverReports.js";
import type { NodeAddr } from "../nodeaddr/index.js";
import type { AdjacentPeer } from "./PeerState.js";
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
    extensions?: FspExtensions;
}
export declare function expireDrainingEpoch(session: Session, nowMs: number): void;
export declare function decryptSessionRecord(session: Session, selected: {
    receiveFsp: FspSession;
}, frame: ParsedFspEstablished): import("../fsp/session.js").DecryptedFspRecord;

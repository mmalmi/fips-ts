import type { FspExtensions } from "../fsp/extensions.js";
import type { FspSession } from "../fsp/session.js";
import { FSP_FLAG_K, type ParsedFspEstablished } from "../fsp/wire.js";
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
  previousFsp?: { fsp: FspSession; kBit: boolean; expiresAtMs: number; awaitingKeyPhase: boolean };
  earlyEstablishedRecords?: Array<{ peer: AdjacentPeer; frame: Uint8Array }>;
  earlyEstablishedBytes?: number;
  setupPromise?: Promise<void>;
  setupTimer?: ReturnType<typeof setTimeout>;
  setupResolve?: () => void;
  setupReject?: (err: Error) => void;
  receiverReports?: ReceiverReports;
  routeWarmup?: { peer: AdjacentPeer; remaining: number };
  extensions?: FspExtensions;
}

export function expireDrainingEpoch(session: Session, nowMs: number): void {
  if (session.previousFsp && session.previousFsp.expiresAtMs <= nowMs) {
    session.previousFsp.fsp.close();
    session.previousFsp = undefined;
  }
}

export function decryptSessionRecord(session: Session, selected: { receiveFsp: FspSession }, frame: ParsedFspEstablished) {
  try {
    return selected.receiveFsp.decryptParsed(frame);
  } catch (error) {
    // After one-sided expiry the initiator starts at K=0. Following a same-process
    // handshake, a zero bit can also identify delayed traffic under the old key.
    const previous = session.previousFsp;
    if ((frame.flags & FSP_FLAG_K) !== 0 || !previous?.awaitingKeyPhase || selected.receiveFsp !== previous.fsp) throw error;
    const result = session.fsp.decryptParsed(frame);
    previous.fsp.close();
    session.previousFsp = undefined;
    session.currentKBit = false;
    selected.receiveFsp = session.fsp;
    return result;
  }
}

import { bytesEqual } from "../codec/hex.js";
import { FSP_FLAG_K, parseFspRoutingError } from "../fsp/wire.js";
import { nodeAddrToHex } from "../nodeaddr/index.js";
import { peerNodeAddr } from "./PeerState.js";
export function expireDrainingEpoch(session, nowMs) {
    if (session.previousFsp && session.previousFsp.expiresAtMs <= nowMs) {
        session.previousFsp.fsp.close();
        session.previousFsp = undefined;
    }
}
/**
 * Treat the FSP K-bit as a lookup hint: try the expected current slot with
 * zero allocations first, then trial-decrypt remaining slots carrying the
 * received bit before opposite-bit slots. Failed attempts leave replay
 * windows untouched because `decryptParsed` accepts only after AEAD succeeds.
 */
export function decryptSessionRecord(session, frame) {
    const receivedKBit = (frame.flags & FSP_FLAG_K) !== 0;
    if (receivedKBit === session.currentKBit) {
        try {
            return {
                receiveFsp: session.fsp,
                promotePending: false,
                adoptedKBit: false,
                result: session.fsp.decryptParsed(frame),
            };
        }
        catch (currentError) {
            return trialDecryptFallback(session, frame, receivedKBit, currentError, true);
        }
    }
    return trialDecryptFallback(session, frame, receivedKBit, undefined, false);
}
function collectFallbackSlots(session, receivedKBit, triedCurrent) {
    const hinted = [];
    const other = [];
    const add = (slot) => (slot.kBit === receivedKBit ? hinted : other).push(slot);
    if (!triedCurrent) {
        add({ fsp: session.fsp, kBit: session.currentKBit, promotePending: false, adoptedKBit: true });
    }
    if (session.pendingResponderFsp?.state === "established") {
        add({ fsp: session.pendingResponderFsp, kBit: !session.currentKBit, promotePending: true, adoptedKBit: false });
    }
    if (session.previousFsp) {
        add({ fsp: session.previousFsp.fsp, kBit: session.previousFsp.kBit, promotePending: false, adoptedKBit: false });
    }
    if (hinted.length === 0)
        return other;
    if (other.length === 0)
        return hinted;
    return [...hinted, ...other];
}
function trialDecryptFallback(session, frame, receivedKBit, currentError, triedCurrent) {
    let hintedError = triedCurrent ? currentError : undefined;
    let hasHintedError = triedCurrent;
    let firstError = triedCurrent ? currentError : undefined;
    let hasFirstError = triedCurrent;
    for (const slot of collectFallbackSlots(session, receivedKBit, triedCurrent)) {
        try {
            return {
                receiveFsp: slot.fsp,
                promotePending: slot.promotePending,
                adoptedKBit: slot.adoptedKBit,
                result: slot.fsp.decryptParsed(frame),
            };
        }
        catch (error) {
            if (!hasFirstError) {
                firstError = error;
                hasFirstError = true;
            }
            if (slot.kBit === receivedKBit && !hasHintedError) {
                hintedError = error;
                hasHintedError = true;
            }
        }
    }
    if (session.pendingResponderFsp?.state === "handshaking")
        return undefined;
    if (hasHintedError)
        throw hintedError;
    throw new Error(`FSP Established epoch mismatch: receivedK=${Number(receivedKBit)} currentK=${Number(session.currentKBit)}`, hasFirstError ? { cause: firstError } : undefined);
}
const COORDS_WARMUP_ERROR_COOLDOWN_MS = 1_000;
/**
 * Handle an unencrypted FSP routing error signal (FSP_FLAG_U) from a transit router.
 * Admitted only when it targets a locally active session and arrives on that
 * session's active next hop, mirroring Rust's routing-signal admission checks.
 */
export function handleFspRoutingErrorSignal(peer, fspFrame, sessions, routing, logger, sendWarmup) {
    let signal;
    try {
        signal = parseFspRoutingError(fspFrame);
    }
    catch (error) {
        logger.debug("ignored malformed FSP routing error", error);
        return;
    }
    const destHex = nodeAddrToHex(signal.destAddr);
    const session = sessions.get(destHex);
    if (!session || (session.fsp.state !== "established" && session.fsp.state !== "handshaking"))
        return;
    const activeHop = routing.peekNextHop?.(destHex);
    // A warmup from a previous binding is not evidence of an active path.
    if (activeHop !== peer && session.routeWarmup?.peer !== peer
        && !(session.warmups?.has(peer) && routing.isSourceCarrier?.(destHex, peer)))
        return;
    if (signal.kind === "mtuExceeded") {
        routing.handleMtuExceeded?.(destHex, peer, signal.mtu);
        return;
    }
    session.warmups?.delete(peer);
    if (session.routeWarmup?.peer === peer)
        session.routeWarmup = undefined;
    if (signal.kind === "pathBroken") {
        routing.handlePathBroken?.(destHex, peer, bytesEqual(signal.reporter, peerNodeAddr(peer)));
    }
    const nowMs = performance.now();
    if (session.fsp.state === "established"
        && (session.lastCoordsWarmupErrorMs === undefined || nowMs - session.lastCoordsWarmupErrorMs >= COORDS_WARMUP_ERROR_COOLDOWN_MS)) {
        session.lastCoordsWarmupErrorMs = nowMs;
        sendWarmup(session, destHex);
    }
    if (session.remotePubkey)
        routing.refreshRouteFromError?.(session.remoteNodeAddr, destHex, session.remotePubkey);
}

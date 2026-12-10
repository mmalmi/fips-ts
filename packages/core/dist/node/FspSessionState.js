import { FSP_FLAG_K } from "../fsp/wire.js";
export function expireDrainingEpoch(session, nowMs) {
    if (session.previousFsp && session.previousFsp.expiresAtMs <= nowMs) {
        session.previousFsp.fsp.close();
        session.previousFsp = undefined;
    }
}
export function decryptSessionRecord(session, selected, frame) {
    try {
        return selected.receiveFsp.decryptParsed(frame);
    }
    catch (error) {
        // After one-sided expiry the initiator starts at K=0. Following a same-process
        // handshake, a zero bit can also identify delayed traffic under the old key.
        const previous = session.previousFsp;
        if ((frame.flags & FSP_FLAG_K) !== 0 || !previous?.awaitingKeyPhase || selected.receiveFsp !== previous.fsp)
            throw error;
        const result = session.fsp.decryptParsed(frame);
        previous.fsp.close();
        session.previousFsp = undefined;
        session.currentKBit = false;
        selected.receiveFsp = session.fsp;
        return result;
    }
}

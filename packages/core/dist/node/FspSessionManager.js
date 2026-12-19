import { bytesEqual, fromHex, toHex } from "../codec/hex.js";
import { decodeLinkNegotiationMessage, encodeLinkNegotiationMessage, LINK_NEGOTIATION_SERVICE_PORT, } from "../linkNegotiation.js";
import { segmentDirectFspTransportRecord } from "../fsp/directTransport.js";
import { decryptSessionRecord, expireDrainingEpoch, handleFspRoutingErrorSignal, } from "./FspSessionState.js";
import { FspSession } from "../fsp/session.js";
import { decodeFspExtensionCapabilities, FspExtensions } from "../fsp/extensions.js";
import { unsupportedTraversalAnswer } from "../fsp/unsupportedTraversal.js";
import { FSP_AEAD_TAG_LEN, FSP_ESTABLISHED_HEADER_LEN, FSP_FLAG_CP, FSP_FLAG_DIRECT_TRANSPORT, FSP_FLAG_K, FSP_FLAG_U, FSP_INNER_HEADER_LEN, FSP_MSG_COORDS_WARMUP, FSP_MSG_DATA, FSP_MSG_ENDPOINT_DATA, FSP_MSG_RECEIVER_REPORT, FSP_MSG_TRAVERSAL_ANSWER, FSP_MSG_TRAVERSAL_OFFER, FSP_PHASE_ESTABLISHED, parseFspEstablished, peekFspPhase, } from "../fsp/wire.js";
import { encodeNpub } from "../identity/nip19.js";
import { ReceiverReports } from "../mmp/receiverReports.js";
import { compareNodeAddr, deriveNodeAddr, nodeAddrToHex } from "../nodeaddr/index.js";
import { peerNodeAddr, sameCompressedIdentity } from "./PeerState.js";
import { RESOLVED_VOID } from "./routingHelpers.js";
const FRAME_BYTES = FSP_ESTABLISHED_HEADER_LEN + FSP_INNER_HEADER_LEN + FSP_AEAD_TAG_LEN;
const FSP_SESSION_IDLE_MS = 90_000;
const FSP_REKEY_DRAIN_MS = 45_000;
const FSP_HANDSHAKE_TIMEOUT_MS = 15_000;
const MAX_PENDING_INBOUND_SESSIONS = 128;
const MAX_MISSING_SESSION_RECOVERIES = 64;
const MISSING_SESSION_RETRY_MS = 15_000;
const FSP_DEFAULT_PATH_MTU = 1_200;
const MAX_EARLY_ESTABLISHED_RECORDS = 16;
const MAX_EARLY_ESTABLISHED_BYTES = 64 * 1024;
const EMPTY_BYTES = new Uint8Array(0);
export class FspSessionManager {
    cfg;
    services = new Map();
    sessions = new Map();
    sessionsByPubkey = new Map();
    localEpoch;
    localPubkeyHex;
    reportTimer;
    reportsEnabled = false;
    reportsSending = false;
    missingSessionRecoveries = new Map();
    recoveryGeneration = 0;
    randomBytes = (n) => this.cfg.random.bytes(n);
    constructor(cfg) {
        this.cfg = cfg;
        if (cfg.localEpoch.length !== 8)
            throw new Error("FSP local epoch must be 8 bytes");
        this.localEpoch = new Uint8Array(cfg.localEpoch);
        this.localPubkeyHex = toHex(cfg.identity.publicKey);
    }
    resetLocalEpoch() { this.localEpoch.set(this.cfg.localEpoch); }
    registerService(port, handler) {
        if (port === 256 || port === LINK_NEGOTIATION_SERVICE_PORT)
            throw new Error(`FSP service port ${port} is reserved`);
        this.services.set(port, handler);
        return () => { if (this.services.get(port) === handler)
            this.services.delete(port); };
    }
    start() { this.reportsEnabled = true; this.syncReportTimer(); }
    stop() {
        this.reportsEnabled = false;
        this.recoveryGeneration++;
        for (const recovery of this.missingSessionRecoveries.values())
            recovery.abort.abort();
        this.missingSessionRecoveries.clear();
        this.syncReportTimer();
        for (const [nodeHex, session] of [...this.sessions]) {
            if (session.setupPromise)
                this.rejectSessionSetup(session, nodeHex, new Error("FSP session manager stopped"));
            else
                this.closeSessionHandles(session);
        }
        this.sessions.clear();
        this.sessionsByPubkey.clear();
    }
    syncReportTimer() {
        if (this.reportsEnabled && this.sessions.size > 0) {
            this.reportTimer ??= setInterval(() => { void this.sendReceiverReports(); }, 1_000);
        }
        else if (this.reportTimer) {
            clearInterval(this.reportTimer);
            this.reportTimer = undefined;
        }
    }
    closePeerSessions(remotePubkeyHex) {
        if (!remotePubkeyHex)
            return; // A pending carrier may not know its peer yet.
        const remoteKey = fromHex(remotePubkeyHex);
        for (const [nodeHex, session] of this.sessions) {
            if (!session.remotePubkey || !sameCompressedIdentity(session.remotePubkey, remoteKey))
                continue;
            if (session.setupPromise) {
                this.rejectSessionSetup(session, nodeHex, new Error("remote FIPS peer restarted"));
                continue;
            }
            this.teardownSession(nodeHex, session, true, remotePubkeyHex);
        }
    }
    sendDatagram(args) {
        const allowTransportResolve = args.dstPort !== LINK_NEGOTIATION_SERVICE_PORT;
        const data = { srcPort: args.srcPort ?? 0, dstPort: args.dstPort, payload: args.payload };
        try {
            const session = this.getEstablishedSession(args.dst);
            if (session)
                return this.sendEstablishedDatagram(session, data, allowTransportResolve);
        }
        catch (error) {
            return Promise.reject(error);
        }
        return this.ensureSession(args.dst, allowTransportResolve)
            .then((session) => this.sendEstablishedDatagram(session, data, allowTransportResolve));
    }
    sendEstablishedDatagram(session, data, allowTransportResolve) {
        const sent = this.transmitDatagram(session, data, allowTransportResolve);
        return allowTransportResolve ? this.recordApplicationSend(session, sent) : sent;
    }
    recordApplicationSend(session, sent) {
        return sent.then(() => { session.lastApplicationActivityMs = performance.now(); });
    }
    transmitDatagram(session, data, allowTransportResolve) {
        const routeNeutral = data.dstPort === LINK_NEGOTIATION_SERVICE_PORT && !!decodeFspExtensionCapabilities(data);
        if (!routeNeutral) {
            const destHex = (session.remoteNodeHex ??= nodeAddrToHex(session.remoteNodeAddr));
            if (this.cfg.routing.hasSourcePaths?.(destHex)) {
                return this.sendEncryptedFrame(session, flags => session.fsp.encryptDatagram(data, flags), {
                    forceWrapped: true, allowTransportResolve, applicationBytes: FRAME_BYTES + 4 + data.payload.length,
                });
            }
            const directPeer = this.directPeerForSession(session);
            if (directPeer) {
                this.cfg.assertNodeAllowed?.(session.remoteNodeAddr);
                session.routeWarmup = undefined;
                return this.sendDirectFsp(directPeer, session.fsp.encryptDatagram(data, FSP_FLAG_DIRECT_TRANSPORT | (session.currentKBit ? FSP_FLAG_K : 0)));
            }
            const nextHop = this.cfg.routing.peekNextHop?.(destHex);
            if (nextHop && session.routeWarmup?.peer === nextHop && session.routeWarmup.remaining === 0) {
                this.cfg.assertNodeAllowed?.(session.remoteNodeAddr);
                return this.cfg.routing.sendFspToward(session.remoteNodeAddr, session.fsp.encryptDatagram(data, session.currentKBit ? FSP_FLAG_K : 0), { allowTransportResolve, targetPubkey: session.remotePubkey, destNodeHex: destHex });
            }
        }
        return this.sendEncryptedFrame(session, (flags) => session.fsp.encryptDatagram(data, flags), { routeNeutral, allowTransportResolve });
    }
    sendEndpointData(args) {
        try {
            const session = this.getEstablishedSession(args.dst);
            if (session)
                return this.sendSessionMessage(session, FSP_MSG_ENDPOINT_DATA, args.payload);
        }
        catch (error) {
            return Promise.reject(error);
        }
        return this.ensureSession(args.dst)
            .then((session) => this.sendSessionMessage(session, FSP_MSG_ENDPOINT_DATA, args.payload));
    }
    sendSessionMessage(session, msgType, payload, options = {}) {
        if (msgType === FSP_MSG_ENDPOINT_DATA && this.cfg.routing.hasSourcePaths?.(session.remoteNodeHex ??= nodeAddrToHex(session.remoteNodeAddr))) {
            options = { ...options, forceWrapped: true, applicationBytes: FRAME_BYTES + payload.length };
        }
        const sent = this.sendEncryptedFrame(session, (flags) => session.fsp.encryptMessage(msgType, payload, flags), options);
        return msgType === FSP_MSG_ENDPOINT_DATA ? this.recordApplicationSend(session, sent) : sent;
    }
    sendEncryptedFrame(session, encode, options = {}) {
        this.cfg.assertNodeAllowed?.(session.remoteNodeAddr);
        const directPeer = options.forceWrapped ? undefined : this.directPeerForSession(session);
        if (directPeer) {
            if (!options.routeNeutral)
                session.routeWarmup = undefined;
            return this.sendDirectFsp(directPeer, encode(FSP_FLAG_DIRECT_TRANSPORT | (session.currentKBit ? FSP_FLAG_K : 0)));
        }
        const destHex = (session.remoteNodeHex ??= nodeAddrToHex(session.remoteNodeAddr));
        return this.cfg.routing.sendFspToward(session.remoteNodeAddr, (nextHop) => {
            // Resolve the actual route before encrypting, including any key cutover while waiting.
            const flags = session.currentKBit ? FSP_FLAG_K : 0;
            const frames = [];
            if (!options.routeNeutral) {
                if (session.routeWarmup?.peer !== nextHop) {
                    // A striped stream alternates carriers. Warm each carrier once,
                    // without retaining disconnected peers or restarting on every turn.
                    const warmups = session.warmups ??= new WeakMap();
                    session.routeWarmup = warmups.get(nextHop) ?? { peer: nextHop, remaining: 5 };
                    warmups.set(nextHop, session.routeWarmup);
                }
                const destCoords = this.cfg.routing.coordinatesFor(destHex);
                if (session.routeWarmup.remaining > 0 && destCoords && !bytesEqual(peerNodeAddr(nextHop), session.remoteNodeAddr)) {
                    frames.push(session.fsp.encryptMessage(FSP_MSG_COORDS_WARMUP, EMPTY_BYTES, flags, {
                        srcCoords: this.cfg.routing.coords, destCoords,
                    }));
                    session.routeWarmup.remaining--;
                }
            }
            frames.push(encode(flags));
            return frames;
        }, {
            allowTransportResolve: options.allowTransportResolve, targetPubkey: session.remotePubkey,
            destNodeHex: destHex, applicationBytes: options.applicationBytes,
        });
    }
    async sendReceiverReports() {
        const now = performance.now();
        for (const session of this.sessions.values())
            this.expireIdleSession(session, now);
        if (this.reportsSending)
            return;
        if (this.sessions.size === 0) {
            this.syncReportTimer();
            return;
        }
        this.reportsSending = true;
        try {
            await Promise.all([...this.sessions.values()].map(async (session) => {
                if (session.fsp.state !== "established")
                    return;
                const report = session.receiverReports?.build(performance.now());
                if (!report)
                    return;
                try {
                    await this.sendSessionMessage(session, FSP_MSG_RECEIVER_REPORT, report, { allowTransportResolve: false });
                }
                catch (error) {
                    this.cfg.logger.warn("FSP receiver report send failed", error);
                }
            }));
        }
        finally {
            this.reportsSending = false;
        }
    }
    sendLinkNegotiation(remotePubkeyHex, message) {
        return this.sendDatagram({
            dst: remotePubkeyHex, srcPort: LINK_NEGOTIATION_SERVICE_PORT, dstPort: LINK_NEGOTIATION_SERVICE_PORT,
            payload: encodeLinkNegotiationMessage(message),
        });
    }
    handleFromPeer(peer, srcNodeAddr, fspFrame, knownSrcHex, directCarrier = false) {
        try {
            const result = this.handleFromPeerChecked(peer, srcNodeAddr, fspFrame, knownSrcHex, directCarrier);
            return result instanceof Promise ? result.then(() => undefined) : RESOLVED_VOID;
        }
        catch (error) {
            return Promise.reject(error);
        }
    }
    /** Returns true only when the frame cryptographically authenticated its sender. */
    handleFromPeerChecked(peer, srcNodeAddr, fspFrame, knownSrcHex, directCarrier = false) {
        this.cfg.assertNodeAllowed?.(srcNodeAddr);
        const phase = peekFspPhase(fspFrame);
        const srcNodeHex = knownSrcHex ?? nodeAddrToHex(srcNodeAddr);
        const session = this.sessions.get(srcNodeHex);
        if (phase === FSP_PHASE_ESTABLISHED) {
            if (fspFrame.length >= 2 && (fspFrame[1] & FSP_FLAG_U) !== 0) {
                handleFspRoutingErrorSignal(peer, fspFrame, this.sessions, this.cfg.routing, this.cfg.logger, (target, destHex) => {
                    const destCoords = this.cfg.routing.coordinatesFor(destHex);
                    if (!destCoords)
                        return;
                    void this.cfg.routing.sendFspToward(target.remoteNodeAddr, () => [
                        target.fsp.encryptMessage(FSP_MSG_COORDS_WARMUP, EMPTY_BYTES, target.currentKBit ? FSP_FLAG_K : 0, {
                            srcCoords: this.cfg.routing.coords, destCoords,
                        }),
                    ], { allowTransportResolve: false, targetPubkey: target.remotePubkey, destNodeHex: destHex })
                        .catch((error) => this.cfg.logger.debug("CoordsWarmup reply failed", error));
                });
                return false;
            }
            if (!session) {
                // Validate the envelope, then authenticate a new handshake; never clear
                // healthy sessions merely because a carrier or an offer disappeared.
                parseFspEstablished(fspFrame, false);
                return this.recoverMissingSession(srcNodeAddr, srcNodeHex).then(() => false);
            }
            return this.handleEstablished(peer, srcNodeHex, session, fspFrame, directCarrier);
        }
        return this.handleHandshakePhase(peer, srcNodeAddr, srcNodeHex, session, phase, fspFrame);
    }
    async handleHandshakePhase(peer, srcNodeAddr, srcNodeHex, session, phase, fspFrame) {
        if (phase === 1) {
            await this.handleSessionSetup(peer, srcNodeAddr, srcNodeHex, session, fspFrame);
            return false;
        }
        if (!session && (phase === 2 || phase === 3))
            throw new Error(`FSP msg${phase} with no session ${srcNodeHex}`);
        if (phase === 2) {
            await this.handleSessionAck(srcNodeAddr, srcNodeHex, session, fspFrame);
            return true;
        }
        if (phase === 3) {
            await this.handleSessionMsg3(peer, srcNodeAddr, srcNodeHex, session, fspFrame);
            return true;
        }
        throw new Error(`unknown FSP phase ${phase}`);
    }
    async handleSessionAck(srcNodeAddr, srcNodeHex, session, fspFrame) {
        const handshakeFsp = session.fsp;
        const wasEstablished = handshakeFsp.state === "established";
        const reply = handshakeFsp.handleSessionAck(fspFrame, this.randomBytes);
        if (handshakeFsp.authenticatedRemoteCoords) {
            this.cfg.routing.cacheAuthenticatedCoordinates?.(srcNodeAddr, handshakeFsp.authenticatedRemoteCoords);
        }
        const stillCurrent = () => this.sessions.get(srcNodeHex) === session
            && session.fsp === handshakeFsp && handshakeFsp.state === "established";
        try {
            await this.cfg.routing.sendFspToward(srcNodeAddr, reply, { targetPubkey: session.remotePubkey, destNodeHex: srcNodeHex });
        }
        catch (error) {
            if (!stillCurrent())
                return;
            if (!wasEstablished)
                this.rejectSessionSetup(session, srcNodeHex, toError(error));
            throw error;
        }
        if (!stillCurrent() || wasEstablished)
            return;
        session.lastApplicationActivityMs ??= performance.now();
        this.cfg.emitSession({ remotePubkey: session.remotePubkeyHex ?? srcNodeHex, peerId: handshakeFsp.peerId, state: "established" });
        this.resolveSessionSetup(session);
        // Optional capability I/O must not keep the authenticated setup deadline alive.
        void this.requestExtensions(session);
    }
    async recoverMissingSession(nodeAddr, nodeHex) {
        const now = performance.now();
        for (const [key, recovery] of this.missingSessionRecoveries) {
            if (recovery.expiresAtMs <= now) {
                recovery.abort.abort();
                this.missingSessionRecoveries.delete(key);
            }
        }
        const existing = this.missingSessionRecoveries.get(nodeHex);
        if (existing)
            return existing.promise;
        if (this.missingSessionRecoveries.size >= MAX_MISSING_SESSION_RECOVERIES)
            return;
        const abort = new AbortController();
        const generation = this.recoveryGeneration;
        const promise = this.cfg.routing.resolveIdentity(nodeAddr, abort)
            .then(async (identity) => {
            if (generation !== this.recoveryGeneration)
                return;
            await this.ensureSession(toHex(identity));
            if (generation === this.recoveryGeneration)
                this.missingSessionRecoveries.delete(nodeHex);
        }).catch((error) => {
            this.cfg.logger.debug("missing FSP session recovery failed", nodeHex, error);
            const recovery = this.missingSessionRecoveries.get(nodeHex);
            if (recovery?.abort === abort)
                recovery.expiresAtMs = performance.now() + MISSING_SESSION_RETRY_MS;
        });
        this.missingSessionRecoveries.set(nodeHex, { abort, expiresAtMs: Infinity, promise });
        await promise;
    }
    handleEstablished(peer, srcNodeHex, session, fspFrame, directCarrier = false) {
        if (session.fsp.state === "handshaking") {
            this.queueEarlyEstablishedRecord(session, peer, fspFrame, srcNodeHex);
            return false;
        }
        if (session.fsp.state !== "established")
            throw new Error(`FSP Established before handshake from ${srcNodeHex}`);
        const nowMs = performance.now();
        expireDrainingEpoch(session, nowMs);
        const established = parseFspEstablished(fspFrame, false);
        const receivedKBit = (established.flags & FSP_FLAG_K) !== 0;
        const opened = decryptSessionRecord(session, established);
        if (!opened) {
            this.queueEarlyEstablishedRecord(session, peer, fspFrame, srcNodeHex);
            return false;
        }
        const { receiveFsp, result } = opened;
        if (directCarrier)
            peer.lastAuthenticatedAtMs = nowMs;
        if (result.bytes >= FSP_INNER_HEADER_LEN) {
            this.applyOpenedEpoch(session, opened, receivedKBit, srcNodeHex, nowMs);
            (session.receiverReports ??= new ReceiverReports()).recordPacket(established.counter, result.timestamp, result.bytes, nowMs, false, receiveFsp === session.fsp);
        }
        if (result.error) {
            if (result.bytes >= FSP_INNER_HEADER_LEN)
                this.cfg.routing.learnReverseRoute(srcNodeHex, peer, undefined, nowMs);
            throw new Error(result.error);
        }
        if (result.msgType !== FSP_MSG_DATA || !result.data || !decodeFspExtensionCapabilities(result.data)) {
            this.cfg.routing.learnReverseRoute(srcNodeHex, peer, undefined, nowMs);
        }
        if ((established.flags & FSP_FLAG_CP) !== 0) {
            const withCoords = parseFspEstablished(fspFrame, true);
            if (withCoords.srcCoords)
                this.cfg.routing.cacheAuthenticatedCoordinates?.(session.remoteNodeAddr, withCoords.srcCoords);
        }
        const dispatched = this.dispatchAuthenticatedRecord(session, receiveFsp, srcNodeHex, result, nowMs);
        return dispatched ? dispatched.then(() => true) : true;
    }
    applyOpenedEpoch(session, opened, receivedKBit, srcNodeHex, nowMs) {
        if (opened.promotePending)
            this.promotePendingSession(session, opened.receiveFsp, receivedKBit, srcNodeHex, nowMs);
        else if (opened.adoptedKBit)
            this.adoptPeerKBit(session, receivedKBit, srcNodeHex);
        if (session.previousFsp && opened.receiveFsp === session.fsp)
            session.previousFsp.awaitingKeyPhase = false;
    }
    adoptPeerKBit(session, receivedKBit, srcNodeHex) {
        if (session.previousFsp?.awaitingKeyPhase) {
            session.previousFsp.fsp.close();
            session.previousFsp = undefined;
        }
        session.currentKBit = receivedKBit;
        this.cfg.logger.debug("adopted authenticated FSP K-bit", srcNodeHex, receivedKBit);
    }
    dispatchAuthenticatedRecord(session, receiveFsp, srcNodeHex, result, nowMs) {
        if (result.msgType === FSP_MSG_RECEIVER_REPORT && receiveFsp === session.fsp && result.payload) {
            this.cfg.routing.noteSourceReport?.(srcNodeHex, result.payload, nowMs, receiveFsp.elapsedMs(nowMs));
            return;
        }
        if (result.msgType === FSP_MSG_TRAVERSAL_OFFER && result.payload && receiveFsp.remotePubkey) {
            this.cfg.assertPeerAllowed?.(receiveFsp.remotePubkey);
            const answer = unsupportedTraversalAnswer(result.payload, Date.now(), encodeNpub(receiveFsp.remotePubkey.subarray(1)), encodeNpub(this.cfg.identity.xOnlyPubkey), this.randomBytes);
            if (answer) {
                return this.sendSessionMessage(session, FSP_MSG_TRAVERSAL_ANSWER, answer, { allowTransportResolve: false });
            }
            return;
        }
        const peerId = receiveFsp.peerId;
        if (!peerId)
            throw new Error("established FSP session has no authenticated peer ID");
        const srcHex = session.remotePubkeyHex ?? srcNodeHex;
        if (result.msgType === FSP_MSG_DATA && result.data) {
            if (result.data.dstPort === LINK_NEGOTIATION_SERVICE_PORT) {
                return this.handleLinkNegotiationData(session, srcHex, result.data);
            }
            session.lastApplicationActivityMs = nowMs;
            return this.deliverDatagram(srcHex, peerId, result.data);
        }
        if (result.msgType === FSP_MSG_ENDPOINT_DATA && result.endpointData) {
            session.lastApplicationActivityMs = nowMs;
            this.cfg.emitEndpointData({ peerId, src: srcHex, dst: this.localPubkeyHex, payload: result.endpointData });
        }
    }
    async handleLinkNegotiationData(session, srcHex, data) {
        session.extensions ??= new FspExtensions();
        if (await session.extensions.receive(data, (payload) => this.sendExtension(session, payload)))
            return;
        await this.cfg.handleLinkNegotiation(srcHex, decodeLinkNegotiationMessage(data.payload));
    }
    promotePendingSession(session, receiveFsp, receivedKBit, srcNodeHex, nowMs) {
        session.extensions ??= new FspExtensions();
        if (session.fsp.remoteSupportsDirectFspTransport)
            session.extensions.rememberDirectSupport();
        session.previousFsp?.fsp.close();
        session.previousFsp = { fsp: session.fsp, kBit: session.currentKBit, expiresAtMs: nowMs + FSP_REKEY_DRAIN_MS, awaitingKeyPhase: true };
        session.fsp = receiveFsp;
        session.receiverReports?.resetEpoch();
        this.cfg.routing.resetSourceFeedback?.(srcNodeHex);
        session.currentKBit = receivedKBit;
        this.clearPendingResponder(session);
        this.syncSessionRemoteKey(session, receiveFsp.remotePubkey);
        this.cfg.logger.debug("promoted authenticated FSP rekey epoch", srcNodeHex, receivedKBit);
    }
    deliverDatagram(srcHex, peerId, datagram) {
        this.cfg.emitDatagram({
            peerId, src: srcHex, dst: this.localPubkeyHex,
            srcPort: datagram.srcPort, dstPort: datagram.dstPort, payload: datagram.payload,
        });
        const handler = this.services.get(datagram.dstPort);
        if (!handler)
            return;
        const reply = (data, replyPort) => this.sendDatagram({
            dst: srcHex, srcPort: datagram.dstPort, dstPort: replyPort ?? datagram.srcPort, payload: data,
        });
        const res = handler({
            peerId, src: srcHex, srcPort: datagram.srcPort, dstPort: datagram.dstPort, payload: datagram.payload, reply,
        });
        return res instanceof Promise ? res : undefined;
    }
    createResponderSetup(fspFrame, srcNodeAddr) {
        const fsp = new FspSession({
            identity: this.cfg.identity, role: "responder", localEpoch: this.localEpoch, strictClient: this.cfg.strictClient,
        });
        return { fsp, reply: fsp.handleSessionSetup(fspFrame, this.randomBytes, this.cfg.routing.coords, srcNodeAddr) };
    }
    async handleSessionSetup(peer, srcNodeAddr, srcNodeHex, session, fspFrame) {
        let reply;
        const replayTarget = session?.pendingResponderFsp?.matchesSessionSetup(fspFrame)
            ? session.pendingResponderFsp
            : session?.fsp.matchesSessionSetup(fspFrame) ? session.fsp : undefined;
        if (replayTarget) {
            reply = replayTarget.handleSessionSetup(fspFrame, this.randomBytes, this.cfg.routing.coords, srcNodeAddr);
        }
        else if (session?.fsp.state === "established") {
            const next = this.createResponderSetup(fspFrame, srcNodeAddr);
            reply = next.reply;
            this.clearPendingResponder(session, true);
            session.pendingResponderFsp = next.fsp;
            this.armPendingResponderTimer(session, next.fsp);
        }
        else if (session?.fsp.state === "handshaking" && session.fsp.role === "initiator") {
            const order = compareNodeAddr(this.cfg.identity.nodeAddr, srcNodeAddr);
            if (order < 0) {
                this.cfg.logger.debug("simultaneous FSP handshake: local initiator wins", srcNodeHex);
                return;
            }
            if (order === 0)
                throw new Error("simultaneous FSP handshake with local identity");
            this.cfg.logger.debug("simultaneous FSP handshake: remote initiator wins", srcNodeHex);
            session.fsp.close();
            ({ reply, fsp: session.fsp } = this.createResponderSetup(fspFrame, srcNodeAddr));
        }
        else {
            if (this.pendingInboundCount() >= MAX_PENDING_INBOUND_SESSIONS) {
                throw new Error("too many pending FSP responder sessions");
            }
            const next = this.createResponderSetup(fspFrame, srcNodeAddr);
            reply = next.reply;
            session = { remoteNodeAddr: new Uint8Array(srcNodeAddr), remoteNodeHex: srcNodeHex, fsp: next.fsp, currentKBit: false };
            this.sessions.set(srcNodeHex, session);
            this.armInboundTimer(session, srcNodeHex);
            this.syncReportTimer();
            this.cfg.emitSession({ remotePubkey: srcNodeHex, state: "establishing" });
        }
        await this.cfg.routing.sendFspReplyToward(srcNodeAddr, reply, peer);
    }
    async handleSessionMsg3(peer, srcNodeAddr, srcNodeHex, session, fspFrame) {
        const handshakeFsp = session.pendingResponderFsp ?? session.fsp;
        const promotesPendingEpoch = session.pendingResponderFsp === handshakeFsp;
        const fresh = !promotesPendingEpoch && handshakeFsp.state !== "established";
        handshakeFsp.handleSessionMsg3(fspFrame);
        // An exact replay of Msg3 on an already-established session is an idempotent no-op.
        if (!promotesPendingEpoch && !fresh)
            return;
        const remoteRestarted = promotesPendingEpoch
            && session.fsp.remoteEpoch !== undefined
            && handshakeFsp.remoteEpoch !== undefined
            && !bytesEqual(session.fsp.remoteEpoch, handshakeFsp.remoteEpoch);
        if (handshakeFsp.remotePubkey) {
            this.verifyMsg3RemoteKey(session, handshakeFsp, srcNodeAddr, srcNodeHex);
            this.syncSessionRemoteKey(session, handshakeFsp.remotePubkey);
        }
        if (handshakeFsp.authenticatedRemoteCoords) {
            this.cfg.routing.cacheAuthenticatedCoordinates?.(srcNodeAddr, handshakeFsp.authenticatedRemoteCoords);
        }
        if (promotesPendingEpoch) {
            if (remoteRestarted)
                this.replaceRestartedSession(session, handshakeFsp, srcNodeHex);
            else
                this.promotePendingSession(session, handshakeFsp, !session.currentKBit, srcNodeHex, performance.now());
        }
        else {
            clearTimeout(session.inboundTimer);
            session.inboundTimer = undefined;
        }
        if (fresh || remoteRestarted)
            session.lastApplicationActivityMs = performance.now();
        this.cfg.routing.learnReverseRoute(srcNodeHex, peer);
        this.cfg.emitSession({
            remotePubkey: session.remotePubkeyHex ?? srcNodeHex, peerId: handshakeFsp.peerId, state: "established",
            ...(remoteRestarted ? { restarted: true } : {}),
        });
        this.resolveSessionSetup(session);
        if (fresh || remoteRestarted)
            void this.requestExtensions(session);
        await this.drainEarlyEstablishedRecords(session, srcNodeHex);
    }
    verifyMsg3RemoteKey(session, handshakeFsp, srcNodeAddr, srcNodeHex) {
        const remotePubkey = handshakeFsp.remotePubkey;
        try {
            this.cfg.assertPeerAllowed?.(remotePubkey);
            if (!bytesEqual(deriveNodeAddr(remotePubkey), srcNodeAddr)) {
                throw new Error("FSP msg3 authenticated key does not match claimed source NodeAddr");
            }
            if (session.remotePubkey && !sameCompressedIdentity(session.remotePubkey, remotePubkey)) {
                throw new Error("FSP rekey changed the authenticated remote identity");
            }
        }
        catch (error) {
            handshakeFsp.close();
            if (session.pendingResponderFsp === handshakeFsp)
                this.clearPendingResponder(session);
            else if (session.setupPromise)
                this.rejectSessionSetup(session, srcNodeHex, toError(error));
            else
                this.teardownSession(srcNodeHex, session, false);
            throw error;
        }
    }
    queueEarlyEstablishedRecord(session, peer, frame, srcNodeHex) {
        parseFspEstablished(frame, false);
        const records = session.earlyEstablishedRecords ?? [];
        const retainedBytes = session.earlyEstablishedBytes ?? 0;
        if (records.length >= MAX_EARLY_ESTABLISHED_RECORDS || retainedBytes + frame.length > MAX_EARLY_ESTABLISHED_BYTES) {
            throw new Error(`early FSP Established queue full for ${srcNodeHex}`);
        }
        records.push({ peer, frame: new Uint8Array(frame) });
        session.earlyEstablishedRecords = records;
        session.earlyEstablishedBytes = retainedBytes + frame.length;
        this.cfg.logger.debug("queued FSP Established until final handshake", srcNodeHex);
    }
    async drainEarlyEstablishedRecords(session, srcNodeHex) {
        const records = session.earlyEstablishedRecords;
        session.earlyEstablishedRecords = undefined;
        session.earlyEstablishedBytes = 0;
        if (!records || records.length === 0)
            return;
        this.cfg.logger.debug("draining early FSP Established records", srcNodeHex, records.length);
        for (const { peer, frame } of records) {
            try {
                await this.handleEstablished(peer, srcNodeHex, session, frame);
            }
            catch (error) {
                this.cfg.logger.warn("queued FSP Established record failed", error);
            }
        }
    }
    replaceRestartedSession(session, replacement, srcNodeHex) {
        clearTimeout(session.inboundTimer);
        session.inboundTimer = undefined;
        this.clearPendingResponder(session);
        session.previousFsp?.fsp.close();
        session.fsp.close();
        session.fsp = replacement;
        this.cfg.routing.resetSourceFeedback?.(srcNodeHex);
        session.currentKBit = false;
        session.previousFsp = session.receiverReports = session.routeWarmup = session.warmups = undefined;
        session.extensions = new FspExtensions();
        this.syncSessionRemoteKey(session, replacement.remotePubkey);
        this.cfg.logger.debug("replaced restarted FSP session", srcNodeHex);
    }
    expireIdleSession(session, nowMs) {
        if (session.lastApplicationActivityMs === undefined || nowMs - session.lastApplicationActivityMs < FSP_SESSION_IDLE_MS)
            return false;
        this.teardownSession(session.remoteNodeHex ?? nodeAddrToHex(session.remoteNodeAddr), session, true);
        return true;
    }
    getEstablishedSession(remotePubkeyHex) {
        const cached = this.sessionsByPubkey.get(remotePubkeyHex);
        if (!cached || cached.fsp.state !== "established")
            return undefined;
        // A suspended browser may resume application I/O before its next timer tick.
        if (this.expireIdleSession(cached, performance.now()))
            return undefined;
        if (cached.remotePubkey)
            this.cfg.assertPeerAllowed?.(cached.remotePubkey);
        return cached;
    }
    async ensureSession(remotePubkeyHex, allowTransportResolve = true) {
        const cached = this.getEstablishedSession(remotePubkeyHex);
        if (cached)
            return cached;
        const remotePubkey = fromHex(remotePubkeyHex);
        this.cfg.assertPeerAllowed?.(remotePubkey);
        const remoteNodeAddr = deriveNodeAddr(remotePubkey);
        const remoteNodeHex = nodeAddrToHex(remoteNodeAddr);
        const existing = this.findExistingSession(remoteNodeHex, remotePubkeyHex);
        if (existing)
            return existing;
        if (!this.cfg.routing.hasUsableRoute(remoteNodeHex)) {
            await this.cfg.routing.ensureFirstContactRoute(remoteNodeAddr, remoteNodeHex, remotePubkey);
        }
        const concurrent = this.findExistingSession(remoteNodeHex, remotePubkeyHex);
        if (concurrent)
            return concurrent;
        return this.initiateSession(remotePubkey, remotePubkeyHex, remoteNodeAddr, remoteNodeHex, allowTransportResolve);
    }
    findExistingSession(remoteNodeHex, remotePubkeyHex) {
        const session = this.sessions.get(remoteNodeHex);
        if (!session || this.expireIdleSession(session, performance.now()))
            return undefined;
        if (session.fsp.state === "established") {
            this.indexSession(session, remotePubkeyHex);
            return session;
        }
        if (session.fsp.state === "handshaking")
            return this.waitForSessionSetup(session, remoteNodeHex).then(() => session);
        return undefined;
    }
    async initiateSession(remotePubkey, remotePubkeyHex, remoteNodeAddr, remoteNodeHex, allowTransportResolve = true) {
        const fsp = new FspSession({
            identity: this.cfg.identity, role: "initiator", remotePubkey,
            localEpoch: this.localEpoch, strictClient: this.cfg.strictClient,
        });
        const session = { remoteNodeAddr, remoteNodeHex, remotePubkeyHex, remotePubkey, fsp, currentKBit: false };
        this.sessions.set(remoteNodeHex, session);
        this.syncReportTimer();
        this.indexSession(session, remotePubkeyHex);
        this.cfg.emitSession({ remotePubkey: remotePubkeyHex, state: "establishing" });
        const setupDone = this.waitForSessionSetup(session, remoteNodeHex);
        const msg1 = fsp.buildSessionSetup(this.randomBytes, this.cfg.routing.coords, this.cfg.routing.coordinatesFor(remoteNodeHex) ?? [remoteNodeAddr]);
        const routeOptions = { allowTransportResolve, targetPubkey: remotePubkey, destNodeHex: remoteNodeHex };
        let retryTimer;
        const stillInitiating = () => this.sessions.get(remoteNodeHex) === session
            && session.fsp === fsp && fsp.state === "handshaking";
        const scheduleRetry = (delayMs) => {
            if (!stillInitiating())
                return;
            retryTimer = setTimeout(() => {
                retryTimer = undefined;
                if (!stillInitiating())
                    return;
                void this.cfg.routing.sendFspToward(remoteNodeAddr, msg1, routeOptions)
                    .catch((error) => this.cfg.logger.debug("FSP setup resend failed", error))
                    .finally(() => scheduleRetry(delayMs * 2));
            }, delayMs);
        };
        try {
            await this.cfg.routing.sendFspToward(remoteNodeAddr, msg1, routeOptions);
            scheduleRetry(1_000);
            await setupDone;
        }
        catch (error) {
            if (this.sessions.get(remoteNodeHex) === session && session.fsp.state !== "established") {
                this.rejectSessionSetup(session, remoteNodeHex, toError(error));
            }
            await setupDone.catch(() => undefined);
            throw error;
        }
        finally {
            if (retryTimer)
                clearTimeout(retryTimer);
        }
        return session;
    }
    waitForSessionSetup(session, remoteNodeHex) {
        if (session.setupPromise)
            return session.setupPromise;
        session.setupPromise = new Promise((resolve, reject) => {
            session.setupResolve = resolve;
            session.setupReject = reject;
            session.setupTimer = setTimeout(() => {
                this.rejectSessionSetup(session, remoteNodeHex, new Error("FSP handshake timeout"));
            }, FSP_HANDSHAKE_TIMEOUT_MS);
        });
        void session.setupPromise.catch(() => { });
        return session.setupPromise;
    }
    clearSetup(session) {
        const callbacks = { resolve: session.setupResolve, reject: session.setupReject };
        clearTimeout(session.setupTimer);
        session.setupPromise = session.setupTimer = session.setupResolve = session.setupReject = undefined;
        return callbacks;
    }
    resolveSessionSetup(session) { this.clearSetup(session).resolve?.(); }
    rejectSessionSetup(session, remoteNodeHex, error) {
        const { reject } = this.clearSetup(session);
        if (this.sessions.get(remoteNodeHex) === session)
            this.teardownSession(remoteNodeHex, session, true);
        reject?.(error);
    }
    clearPendingResponder(session, closeFsp = false) {
        clearTimeout(session.pendingResponderTimer);
        if (closeFsp)
            session.pendingResponderFsp?.close();
        session.pendingResponderTimer = session.pendingResponderFsp = undefined;
    }
    teardownSession(nodeHex, session, emitClosed, fallbackPubkey) {
        this.closeSessionHandles(session);
        this.sessions.delete(nodeHex);
        this.cfg.routing.resetSourceFeedback?.(nodeHex);
        this.syncReportTimer();
        if (emitClosed) {
            this.cfg.emitSession({
                remotePubkey: session.remotePubkeyHex ?? fallbackPubkey ?? nodeHex,
                ...(session.fsp.peerId && { peerId: session.fsp.peerId }),
                state: "closed",
            });
        }
    }
    closeSessionHandles(session) {
        clearTimeout(session.inboundTimer);
        session.inboundTimer = undefined;
        this.clearPendingResponder(session, true);
        session.fsp.close();
        session.previousFsp?.fsp.close();
        for (const key of session.indexedPubkeys ?? []) {
            if (this.sessionsByPubkey.get(key) === session)
                this.sessionsByPubkey.delete(key);
        }
        session.indexedPubkeys = undefined;
    }
    pendingInboundCount() {
        let count = 0;
        for (const session of this.sessions.values()) {
            if (session.fsp.role === "responder" && session.fsp.state !== "established")
                count++;
        }
        return count;
    }
    armInboundTimer(session, nodeHex) {
        clearTimeout(session.inboundTimer);
        session.inboundTimer = setTimeout(() => {
            session.inboundTimer = undefined;
            if (this.sessions.get(nodeHex) !== session || session.fsp.state === "established")
                return;
            if (session.setupPromise)
                this.rejectSessionSetup(session, nodeHex, new Error("FSP handshake timeout"));
            else
                this.teardownSession(nodeHex, session, true);
        }, FSP_HANDSHAKE_TIMEOUT_MS);
    }
    armPendingResponderTimer(session, fsp) {
        clearTimeout(session.pendingResponderTimer);
        session.pendingResponderTimer = setTimeout(() => {
            session.pendingResponderTimer = undefined;
            if (session.pendingResponderFsp === fsp)
                this.clearPendingResponder(session, true);
        }, FSP_HANDSHAKE_TIMEOUT_MS);
    }
    syncSessionRemoteKey(session, remotePubkey) {
        if (!remotePubkey)
            return;
        session.remotePubkey = remotePubkey;
        session.remotePubkeyHex = toHex(remotePubkey);
        this.indexSession(session, session.remotePubkeyHex);
    }
    indexSession(session, pubkeyHex) {
        if (this.sessionsByPubkey.get(pubkeyHex) === session || (session.indexedPubkeys?.length ?? 0) >= 4)
            return;
        this.sessionsByPubkey.set(pubkeyHex, session);
        (session.indexedPubkeys ??= []).push(pubkeyHex);
    }
    directPeerForSession(session) {
        if (!session.fsp.remoteSupportsDirectFspTransport && !session.extensions?.supportsDirect)
            return undefined;
        const peer = this.cfg.getPeerByNodeAddr((session.remoteNodeHex ??= nodeAddrToHex(session.remoteNodeAddr)));
        return peer?.link.state === "established" ? peer : undefined;
    }
    async requestExtensions(session) {
        session.extensions ??= new FspExtensions();
        try {
            await session.extensions.request((payload) => this.sendExtension(session, payload));
        }
        catch (error) {
            this.cfg.logger.debug("FSP extension request send failed", error);
        }
    }
    sendExtension(session, payload) {
        return this.sendEncryptedFrame(session, (flags) => session.fsp.encryptDatagram({
            srcPort: LINK_NEGOTIATION_SERVICE_PORT, dstPort: LINK_NEGOTIATION_SERVICE_PORT, payload,
        }, flags), { forceWrapped: !session.fsp.remoteSupportsDirectFspTransport, routeNeutral: true, allowTransportResolve: false });
    }
    sendDirectFsp(peer, fspFrame) {
        const maxBytes = Math.min(peer.transport.mtu, FSP_DEFAULT_PATH_MTU);
        if (fspFrame.length <= maxBytes) {
            this.cfg.assertPeerAllowed?.(peer.pubkey);
            return peer.transport.send(peer.remoteAddr, fspFrame);
        }
        return this.sendFragmentedDirectFsp(peer, segmentDirectFspTransportRecord(fspFrame, maxBytes));
    }
    async sendFragmentedDirectFsp(peer, packets) {
        for (const packet of packets) {
            this.cfg.assertPeerAllowed?.(peer.pubkey);
            await peer.transport.send(peer.remoteAddr, packet);
        }
    }
}
function toError(error) {
    return error instanceof Error ? error : new Error(String(error));
}

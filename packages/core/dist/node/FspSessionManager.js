import { bytesEqual, fromHex, toHex } from "../codec/hex.js";
import { decodeLinkNegotiationMessage, encodeLinkNegotiationMessage, LINK_NEGOTIATION_SERVICE_PORT, } from "../linkNegotiation.js";
import { segmentDirectFspTransportRecord } from "../fsp/directTransport.js";
import { FspSession } from "../fsp/session.js";
import { decodeFspExtensionCapabilities, FspExtensions } from "../fsp/extensions.js";
import { FspReceiverReports } from "../fsp/receiverReports.js";
import { unsupportedTraversalAnswer } from "../fsp/unsupportedTraversal.js";
import { FSP_FLAG_CP, FSP_FLAG_DIRECT_TRANSPORT, FSP_FLAG_K, FSP_MSG_DATA, FSP_MSG_ENDPOINT_DATA, FSP_MSG_RECEIVER_REPORT, FSP_MSG_COORDS_WARMUP, FSP_MSG_TRAVERSAL_OFFER, FSP_MSG_TRAVERSAL_ANSWER, FSP_PHASE_ESTABLISHED, parseFspEstablished, peekFspPhase, } from "../fsp/wire.js";
import { encodeNpub } from "../identity/nip19.js";
import { compareNodeAddr, deriveNodeAddr, nodeAddrToHex } from "../nodeaddr/index.js";
import { peerNodeAddr, sameCompressedIdentity } from "./PeerState.js";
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
    constructor(cfg) {
        this.cfg = cfg;
        if (cfg.localEpoch.length !== 8)
            throw new Error("FSP local epoch must be 8 bytes");
        this.localEpoch = new Uint8Array(cfg.localEpoch);
        this.localPubkeyHex = toHex(cfg.identity.publicKey);
    }
    resetLocalEpoch() {
        this.localEpoch.set(this.cfg.localEpoch);
    }
    registerService(port, handler) {
        if (port === 256 || port === LINK_NEGOTIATION_SERVICE_PORT) {
            throw new Error(`FSP service port ${port} is reserved`);
        }
        this.services.set(port, handler);
        return () => {
            if (this.services.get(port) === handler)
                this.services.delete(port);
        };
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
            this.closeSessionHandles(session);
            this.sessions.delete(nodeHex);
            this.cfg.emitSession({
                remotePubkey: session.remotePubkeyHex ?? remotePubkeyHex,
                state: "closed",
                ...(session.fsp.peerId && { peerId: session.fsp.peerId }),
            });
        }
    }
    async sendDatagram(args) {
        const allowTransportResolve = args.dstPort !== LINK_NEGOTIATION_SERVICE_PORT;
        const session = await this.ensureSession(args.dst, allowTransportResolve);
        const data = { srcPort: args.srcPort ?? 0, dstPort: args.dstPort, payload: args.payload };
        await this.sendEncryptedFrame(session, (flags) => session.fsp.encryptDatagram(data, flags), { routeNeutral: !!decodeFspExtensionCapabilities(data), allowTransportResolve });
    }
    async sendEndpointData(args) {
        const session = await this.ensureSession(args.dst);
        await this.sendSessionMessage(session, FSP_MSG_ENDPOINT_DATA, args.payload);
    }
    sendSessionMessage(session, msgType, payload, options = {}) {
        return this.sendEncryptedFrame(session, (flags) => session.fsp.encryptMessage(msgType, payload, flags), options);
    }
    async sendEncryptedFrame(session, encode, options = {}) {
        this.cfg.assertNodeAllowed?.(session.remoteNodeAddr);
        const directPeer = options.forceWrapped ? undefined : this.directPeerForSession(session);
        if (directPeer) {
            if (!options.routeNeutral)
                session.routeWarmup = undefined;
            await this.sendDirectFsp(directPeer, encode(FSP_FLAG_DIRECT_TRANSPORT | (session.currentKBit ? FSP_FLAG_K : 0)));
            return;
        }
        await this.cfg.routing.sendFspToward(session.remoteNodeAddr, (nextHop) => {
            // Resolve the actual route before encrypting, including any key cutover while waiting.
            const flags = session.currentKBit ? FSP_FLAG_K : 0;
            const frames = [];
            if (!options.routeNeutral) {
                if (session.routeWarmup?.peer !== nextHop)
                    session.routeWarmup = { peer: nextHop, remaining: 5 };
                const destHex = (session.remoteNodeHex ??= nodeAddrToHex(session.remoteNodeAddr));
                const destCoords = this.cfg.routing.coordinatesFor(destHex);
                if (session.routeWarmup.remaining > 0 && destCoords
                    && !bytesEqual(peerNodeAddr(nextHop), session.remoteNodeAddr)) {
                    frames.push(session.fsp.encryptMessage(FSP_MSG_COORDS_WARMUP, EMPTY_BYTES, flags, {
                        srcCoords: this.cfg.routing.coords, destCoords,
                    }));
                    session.routeWarmup.remaining--;
                }
            }
            frames.push(encode(flags));
            return frames;
        }, { allowTransportResolve: options.allowTransportResolve, targetPubkey: session.remotePubkey });
    }
    async sendReceiverReports() {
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
    async sendLinkNegotiation(remotePubkeyHex, message) {
        await this.sendDatagram({
            dst: remotePubkeyHex,
            srcPort: LINK_NEGOTIATION_SERVICE_PORT,
            dstPort: LINK_NEGOTIATION_SERVICE_PORT,
            payload: encodeLinkNegotiationMessage(message),
        });
    }
    async handleFromPeer(peer, srcNodeAddr, fspFrame) {
        await this.handleFromPeerChecked(peer, srcNodeAddr, fspFrame);
    }
    /** Returns true only when the frame cryptographically authenticated its sender. */
    async handleFromPeerChecked(peer, srcNodeAddr, fspFrame) {
        this.cfg.assertNodeAllowed?.(srcNodeAddr);
        const phase = peekFspPhase(fspFrame);
        const srcNodeHex = nodeAddrToHex(srcNodeAddr);
        const session = this.sessions.get(srcNodeHex);
        if (phase === FSP_PHASE_ESTABLISHED) {
            if (!session) {
                // Validate the envelope, then authenticate a new handshake; never clear
                // healthy sessions merely because a carrier or an offer disappeared.
                parseFspEstablished(fspFrame, false);
                await this.recoverMissingSession(srcNodeAddr, srcNodeHex);
                return false;
            }
            return this.handleEstablished(peer, srcNodeHex, session, fspFrame);
        }
        if (phase === 1) {
            await this.handleSessionSetup(peer, srcNodeAddr, srcNodeHex, session, fspFrame);
            return false;
        }
        if (phase === 2) {
            if (!session)
                throw new Error(`FSP msg2 with no session ${srcNodeHex}`);
            await this.handleSessionAck(srcNodeAddr, srcNodeHex, session, fspFrame);
            return true;
        }
        if (phase === 3) {
            if (!session)
                throw new Error(`FSP msg3 with no session ${srcNodeHex}`);
            await this.handleSessionMsg3(peer, srcNodeAddr, srcNodeHex, session, fspFrame);
            return true;
        }
        throw new Error(`unknown FSP phase ${phase}`);
    }
    async handleSessionAck(srcNodeAddr, srcNodeHex, session, fspFrame) {
        const handshakeFsp = session.fsp;
        const wasEstablished = handshakeFsp.state === "established";
        const reply = handshakeFsp.handleSessionAck(fspFrame, (n) => this.cfg.random.bytes(n));
        if (handshakeFsp.authenticatedRemoteCoords) {
            this.cfg.routing.cacheAuthenticatedCoordinates?.(srcNodeAddr, handshakeFsp.authenticatedRemoteCoords);
        }
        const stillCurrent = () => this.sessions.get(srcNodeHex) === session
            && session.fsp === handshakeFsp && handshakeFsp.state === "established";
        try {
            await this.cfg.routing.sendFspToward(srcNodeAddr, reply, { targetPubkey: session.remotePubkey });
        }
        catch (error) {
            // Preserve the outcome of an intervening timeout, stop, or replacement.
            if (!stillCurrent())
                return;
            if (!wasEstablished) {
                this.rejectSessionSetup(session, srcNodeHex, error instanceof Error ? error : new Error(String(error)));
            }
            throw error;
        }
        if (!stillCurrent() || wasEstablished)
            return;
        const eventPubkey = session.remotePubkeyHex ?? srcNodeHex;
        this.cfg.emitSession({ remotePubkey: eventPubkey, peerId: handshakeFsp.peerId, state: "established" });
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
    async handleEstablished(peer, srcNodeHex, session, fspFrame) {
        if (session.fsp.state === "handshaking") {
            this.queueEarlyEstablishedRecord(session, peer, fspFrame, srcNodeHex);
            return false;
        }
        if (session.fsp.state !== "established") {
            throw new Error(`FSP Established before handshake from ${srcNodeHex}`);
        }
        this.prunePreviousFsp(session, performance.now());
        const established = parseFspEstablished(fspFrame, false);
        const receivedKBit = (established.flags & FSP_FLAG_K) !== 0;
        const selected = this.selectReceiveFsp(session, peer, srcNodeHex, receivedKBit, fspFrame);
        if (!selected)
            return false;
        const { receiveFsp, promotePending } = selected;
        let authenticated = false;
        let result;
        try {
            result = receiveFsp.decryptParsed(established, (received) => {
                authenticated = true;
                if (promotePending)
                    this.promotePendingSession(session, receiveFsp, receivedKBit, srcNodeHex);
                session.receiverReports ??= new FspReceiverReports();
                session.receiverReports.record(received, performance.now(), receiveFsp === session.fsp);
            });
        }
        catch (error) {
            // Preserve prior authenticated-malformed accounting; AEAD/replay failures
            // never reach the callback and must never reinforce a route.
            if (authenticated)
                this.cfg.routing.learnReverseRoute(srcNodeHex, peer);
            throw error;
        }
        if (result.msgType !== FSP_MSG_DATA || !result.data || !decodeFspExtensionCapabilities(result.data)) {
            this.cfg.routing.learnReverseRoute(srcNodeHex, peer);
        }
        if ((established.flags & FSP_FLAG_CP) !== 0) {
            const withCoords = parseFspEstablished(fspFrame, true);
            if (withCoords.srcCoords) {
                this.cfg.routing.cacheAuthenticatedCoordinates?.(session.remoteNodeAddr, withCoords.srcCoords);
            }
        }
        await this.dispatchAuthenticatedRecord(session, receiveFsp, srcNodeHex, result);
        return true;
    }
    selectReceiveFsp(session, peer, srcNodeHex, receivedKBit, fspFrame) {
        if (receivedKBit === session.currentKBit)
            return { receiveFsp: session.fsp, promotePending: false };
        if (session.pendingResponderFsp?.state === "established") {
            return { receiveFsp: session.pendingResponderFsp, promotePending: true };
        }
        if (session.pendingResponderFsp?.state === "handshaking") {
            this.queueEarlyEstablishedRecord(session, peer, fspFrame, srcNodeHex);
            return undefined;
        }
        if (session.previousFsp?.kBit === receivedKBit) {
            return { receiveFsp: session.previousFsp.fsp, promotePending: false };
        }
        throw new Error(`FSP Established epoch mismatch: receivedK=${Number(receivedKBit)}`
            + ` currentK=${Number(session.currentKBit)}`);
    }
    async dispatchAuthenticatedRecord(session, receiveFsp, srcNodeHex, result) {
        if (result.msgType === FSP_MSG_TRAVERSAL_OFFER && result.payload && receiveFsp.remotePubkey) {
            this.cfg.assertPeerAllowed?.(receiveFsp.remotePubkey);
            const answer = unsupportedTraversalAnswer(result.payload, Date.now(), encodeNpub(receiveFsp.remotePubkey.subarray(1)), encodeNpub(this.cfg.identity.xOnlyPubkey), (length) => this.cfg.random.bytes(length));
            if (answer) {
                await this.sendSessionMessage(session, FSP_MSG_TRAVERSAL_ANSWER, answer, { allowTransportResolve: false });
            }
            return;
        }
        const peerId = receiveFsp.peerId;
        if (!peerId)
            throw new Error("established FSP session has no authenticated peer ID");
        const srcHex = session.remotePubkeyHex ?? srcNodeHex;
        if (result.msgType === FSP_MSG_DATA && result.data) {
            session.extensions ??= new FspExtensions();
            if (await session.extensions.receive(result.data, (payload) => this.sendExtension(session, payload)))
                return;
            await this.deliverDatagram(srcHex, peerId, result.data);
            return;
        }
        if (result.msgType === FSP_MSG_ENDPOINT_DATA && result.endpointData) {
            this.cfg.emitEndpointData({ peerId, src: srcHex, dst: this.localPubkeyHex, payload: result.endpointData });
        }
    }
    promotePendingSession(session, receiveFsp, receivedKBit, srcNodeHex) {
        session.extensions ??= new FspExtensions();
        if (session.fsp.remoteSupportsDirectFspTransport)
            session.extensions.rememberDirectSupport();
        session.previousFsp?.fsp.close();
        session.previousFsp = {
            fsp: session.fsp,
            kBit: session.currentKBit,
            expiresAtMs: performance.now() + FSP_REKEY_DRAIN_MS,
        };
        session.fsp = receiveFsp;
        session.receiverReports?.resetEpoch();
        session.currentKBit = receivedKBit;
        this.clearPendingResponderTimer(session);
        session.pendingResponderFsp = undefined;
        this.syncSessionRemoteKey(session, receiveFsp.remotePubkey);
        this.cfg.logger.debug("promoted authenticated FSP rekey epoch", srcNodeHex, receivedKBit);
    }
    async deliverDatagram(srcHex, peerId, datagram) {
        if (datagram.dstPort === LINK_NEGOTIATION_SERVICE_PORT) {
            await this.cfg.handleLinkNegotiation(srcHex, decodeLinkNegotiationMessage(datagram.payload));
            return;
        }
        this.cfg.emitDatagram({
            peerId,
            src: srcHex,
            dst: this.localPubkeyHex,
            srcPort: datagram.srcPort,
            dstPort: datagram.dstPort,
            payload: datagram.payload,
        });
        const handler = this.services.get(datagram.dstPort);
        if (!handler)
            return;
        const reply = async (data, replyPort) => {
            await this.sendDatagram({
                dst: srcHex,
                srcPort: datagram.dstPort,
                dstPort: replyPort ?? datagram.srcPort,
                payload: data,
            });
        };
        await handler({
            peerId, src: srcHex, srcPort: datagram.srcPort, dstPort: datagram.dstPort, payload: datagram.payload, reply,
        });
    }
    createResponderSetup(fspFrame, srcNodeAddr) {
        const fsp = new FspSession({
            identity: this.cfg.identity,
            role: "responder",
            localEpoch: this.localEpoch,
            strictClient: this.cfg.strictClient,
        });
        const reply = fsp.handleSessionSetup(fspFrame, (n) => this.cfg.random.bytes(n), this.cfg.routing.coords, srcNodeAddr);
        return { fsp, reply };
    }
    async handleSessionSetup(peer, srcNodeAddr, srcNodeHex, session, fspFrame) {
        let reply;
        if (session?.pendingResponderFsp?.matchesSessionSetup(fspFrame)) {
            reply = session.pendingResponderFsp.handleSessionSetup(fspFrame, (n) => this.cfg.random.bytes(n), this.cfg.routing.coords, srcNodeAddr);
        }
        else if (session?.fsp.matchesSessionSetup(fspFrame)) {
            reply = session.fsp.handleSessionSetup(fspFrame, (n) => this.cfg.random.bytes(n), this.cfg.routing.coords, srcNodeAddr);
        }
        else if (session?.fsp.state === "established") {
            const next = this.createResponderSetup(fspFrame, srcNodeAddr);
            reply = next.reply;
            this.clearPendingResponderTimer(session);
            session.pendingResponderFsp?.close();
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
            const next = this.createResponderSetup(fspFrame, srcNodeAddr);
            reply = next.reply;
            session.fsp = next.fsp;
        }
        else {
            if (this.pendingInboundCount() >= MAX_PENDING_INBOUND_SESSIONS) {
                throw new Error("too many pending FSP responder sessions");
            }
            const next = this.createResponderSetup(fspFrame, srcNodeAddr);
            reply = next.reply;
            session = {
                remoteNodeAddr: new Uint8Array(srcNodeAddr),
                remoteNodeHex: srcNodeHex,
                fsp: next.fsp,
                currentKBit: false,
            };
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
        // An exact replay of Msg3 on an already-established session is an idempotent
        // no-op: it must not reinforce a reverse route or re-emit established events.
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
                this.promotePendingSession(session, handshakeFsp, !session.currentKBit, srcNodeHex);
        }
        else {
            this.clearInboundTimer(session);
        }
        this.cfg.routing.learnReverseRoute(srcNodeHex, peer);
        this.cfg.emitSession({
            remotePubkey: session.remotePubkeyHex ?? srcNodeHex,
            peerId: handshakeFsp.peerId,
            state: "established",
            ...(remoteRestarted ? { restarted: true } : {}),
        });
        this.resolveSessionSetup(session);
        // A slow optional write must not block authenticated records already queued.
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
            if (session.pendingResponderFsp === handshakeFsp) {
                this.clearPendingResponderTimer(session);
                session.pendingResponderFsp = undefined;
            }
            else if (session.setupPromise) {
                this.rejectSessionSetup(session, srcNodeHex, error instanceof Error ? error : new Error(String(error)));
            }
            else {
                this.closeSessionHandles(session);
                this.sessions.delete(srcNodeHex);
                this.syncReportTimer();
            }
            throw error;
        }
    }
    queueEarlyEstablishedRecord(session, peer, frame, srcNodeHex) {
        // Validate the public envelope before retaining anything.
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
        this.clearInboundTimer(session);
        this.clearPendingResponderTimer(session);
        session.previousFsp?.fsp.close();
        session.fsp.close();
        session.fsp = replacement;
        session.currentKBit = false;
        session.pendingResponderFsp = undefined;
        session.previousFsp = undefined;
        session.receiverReports = undefined;
        session.extensions = new FspExtensions();
        session.routeWarmup = undefined;
        this.syncSessionRemoteKey(session, replacement.remotePubkey);
        this.cfg.logger.debug("replaced restarted FSP session", srcNodeHex);
    }
    async ensureSession(remotePubkeyHex, allowTransportResolve = true) {
        const cached = this.sessionsByPubkey.get(remotePubkeyHex);
        if (cached && cached.fsp.state === "established") {
            if (cached.remotePubkey)
                this.cfg.assertPeerAllowed?.(cached.remotePubkey);
            return cached;
        }
        const remotePubkey = fromHex(remotePubkeyHex);
        this.cfg.assertPeerAllowed?.(remotePubkey);
        const remoteNodeAddr = deriveNodeAddr(remotePubkey);
        const remoteNodeHex = nodeAddrToHex(remoteNodeAddr);
        const existing = this.findExistingSession(remoteNodeHex, remotePubkeyHex);
        if (existing)
            return existing;
        // Cached coordinates can outlive their carrier. Establish a routed path
        // before signaling a transport that itself needs this FSP session.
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
        if (!session)
            return undefined;
        if (session.fsp.state === "established") {
            this.indexSession(session, remotePubkeyHex);
            return session;
        }
        if (session.fsp.state === "handshaking") {
            return this.waitForSessionSetup(session, remoteNodeHex).then(() => session);
        }
        return undefined;
    }
    async initiateSession(remotePubkey, remotePubkeyHex, remoteNodeAddr, remoteNodeHex, allowTransportResolve = true) {
        const fsp = new FspSession({
            identity: this.cfg.identity,
            role: "initiator",
            remotePubkey,
            localEpoch: this.localEpoch,
            strictClient: this.cfg.strictClient,
        });
        const session = { remoteNodeAddr, remoteNodeHex, remotePubkeyHex, remotePubkey, fsp, currentKBit: false };
        this.sessions.set(remoteNodeHex, session);
        this.syncReportTimer();
        this.indexSession(session, remotePubkeyHex);
        this.cfg.emitSession({ remotePubkey: remotePubkeyHex, state: "establishing" });
        const setupDone = this.waitForSessionSetup(session, remoteNodeHex);
        const msg1 = fsp.buildSessionSetup((n) => this.cfg.random.bytes(n), this.cfg.routing.coords, this.cfg.routing.coordinatesFor(remoteNodeHex) ?? [remoteNodeAddr]);
        const routeOptions = { allowTransportResolve, targetPubkey: remotePubkey };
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
                this.rejectSessionSetup(session, remoteNodeHex, error instanceof Error ? error : new Error(String(error)));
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
            }, 15_000);
        });
        // Observe immediately; actual waiters still receive the rejected promise.
        void session.setupPromise.catch(() => { });
        return session.setupPromise;
    }
    resolveSessionSetup(session) {
        const resolve = session.setupResolve;
        this.clearSetupWaiter(session);
        resolve?.();
    }
    rejectSessionSetup(session, remoteNodeHex, error) {
        const reject = session.setupReject;
        this.clearSetupWaiter(session);
        if (this.sessions.get(remoteNodeHex) === session) {
            this.closeSessionHandles(session);
            this.sessions.delete(remoteNodeHex);
            this.cfg.emitSession({
                remotePubkey: session.remotePubkeyHex ?? remoteNodeHex,
                ...(session.fsp.peerId && { peerId: session.fsp.peerId }),
                state: "closed",
            });
        }
        reject?.(error);
    }
    clearSetupWaiter(session) {
        if (session.setupTimer)
            clearTimeout(session.setupTimer);
        session.setupPromise = session.setupTimer = session.setupResolve = session.setupReject = undefined;
    }
    closeSessionHandles(session) {
        this.clearInboundTimer(session);
        this.clearPendingResponderTimer(session);
        session.fsp.close();
        session.pendingResponderFsp?.close();
        session.previousFsp?.fsp.close();
        this.unindexSession(session);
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
        this.clearInboundTimer(session);
        session.inboundTimer = setTimeout(() => {
            session.inboundTimer = undefined;
            if (this.sessions.get(nodeHex) !== session || session.fsp.state === "established")
                return;
            if (session.setupPromise) {
                this.rejectSessionSetup(session, nodeHex, new Error("FSP handshake timeout"));
                return;
            }
            this.closeSessionHandles(session);
            this.sessions.delete(nodeHex);
            this.syncReportTimer();
            this.cfg.emitSession({ remotePubkey: session.remotePubkeyHex ?? nodeHex, state: "closed" });
        }, FSP_HANDSHAKE_TIMEOUT_MS);
    }
    clearInboundTimer(session) {
        if (session.inboundTimer)
            clearTimeout(session.inboundTimer);
        session.inboundTimer = undefined;
    }
    armPendingResponderTimer(session, fsp) {
        this.clearPendingResponderTimer(session);
        session.pendingResponderTimer = setTimeout(() => {
            session.pendingResponderTimer = undefined;
            if (session.pendingResponderFsp !== fsp)
                return;
            fsp.close();
            session.pendingResponderFsp = undefined;
        }, FSP_HANDSHAKE_TIMEOUT_MS);
    }
    clearPendingResponderTimer(session) {
        if (session.pendingResponderTimer)
            clearTimeout(session.pendingResponderTimer);
        session.pendingResponderTimer = undefined;
    }
    syncSessionRemoteKey(session, remotePubkey) {
        if (!remotePubkey)
            return;
        session.remotePubkey = remotePubkey;
        session.remotePubkeyHex = toHex(remotePubkey);
        this.indexSession(session, session.remotePubkeyHex);
    }
    indexSession(session, pubkeyHex) {
        if (this.sessionsByPubkey.get(pubkeyHex) === session)
            return;
        if ((session.indexedPubkeys?.length ?? 0) >= 4)
            return;
        this.sessionsByPubkey.set(pubkeyHex, session);
        (session.indexedPubkeys ??= []).push(pubkeyHex);
    }
    unindexSession(session) {
        for (const key of session.indexedPubkeys ?? []) {
            if (this.sessionsByPubkey.get(key) === session)
                this.sessionsByPubkey.delete(key);
        }
        session.indexedPubkeys = undefined;
    }
    prunePreviousFsp(session, nowMs) {
        if (!session.previousFsp || session.previousFsp.expiresAtMs > nowMs)
            return;
        session.previousFsp.fsp.close();
        session.previousFsp = undefined;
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
            srcPort: LINK_NEGOTIATION_SERVICE_PORT,
            dstPort: LINK_NEGOTIATION_SERVICE_PORT,
            payload,
        }, flags), { forceWrapped: !session.fsp.remoteSupportsDirectFspTransport, routeNeutral: true, allowTransportResolve: false });
    }
    async sendDirectFsp(peer, fspFrame) {
        const pathMtu = Math.min(peer.transport.mtu, FSP_DEFAULT_PATH_MTU);
        const packets = segmentDirectFspTransportRecord(fspFrame, pathMtu);
        for (const packet of packets) {
            this.cfg.assertPeerAllowed?.(peer.pubkey);
            await peer.transport.send(peer.remoteAddr, packet);
        }
    }
}
//# sourceMappingURL=FspSessionManager.js.map
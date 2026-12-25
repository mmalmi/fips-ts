import { AdaptivePaths } from "./AdaptivePaths.js";
import { writeU16le } from "../codec/binary.js";
import { bytesEqual } from "../codec/hex.js";
import { nodeAddrToHex } from "../nodeaddr/index.js";
import { decodeDisconnect, encodeSessionDatagramPayload, LinkMessageType, parseSessionDatagramPayload, SESSION_DATAGRAM_HEADER_SIZE, } from "../protocol/link.js";
import { decodeSessionAck, decodeSessionSetup } from "../protocol/session.js";
import { decodeLinkExtension, encodeExtensionCapabilities, FMP_EXTENSION_CLIENT_ROLE, } from "../protocol/extensions.js";
import { FSP_FLAG_CP, parseFspEstablished } from "../fsp/wire.js";
import { FMP_AEAD_TAG_LEN, FMP_ESTABLISHED_HEADER_LEN } from "../fmp/wire.js";
import { decodeTreeAnnouncePayload, encodeTreeAnnounce, verifyTreeAnnounce } from "../protocol/tree.js";
import { noopLogger, putBounded, } from "../transport/types.js";
import { BloomRouting } from "./BloomRouting.js";
import { FipsLookup } from "./FipsLookup.js";
import { SourcePaths } from "./SourcePaths.js";
import { LearnedRouteTable } from "./LearnedRouteTable.js";
import { OriginLookupRegistry } from "./OriginLookupRegistry.js";
import { peerNodeAddr, peerNodeKey } from "./PeerState.js";
import { frameCapacity, isKnownUnhandledLinkMessage, nextClientRoleMessage, pruneOtherRootCoordinates, RESOLVED_VOID, resolveTransportIdentity, selectCarrier, } from "./routingHelpers.js";
import { TreeState } from "./TreeState.js";
const MAX_PENDING_ROUTE_RESOLUTIONS = 64;
const MAX_COORD_CACHE_ENTRIES = 4_096;
const MAX_PENDING_ORIGIN_LOOKUPS = 64;
const TREE_ANNOUNCE_DEBOUNCE_MS = 50;
const REPLY_LEARNED_ROUTE_TTL_SECONDS = 300;
const MAX_REPLY_LEARNED_ROUTES_PER_DESTINATION = 4;
const FSP_DEFAULT_PATH_MTU = 1_200;
// SessionDatagram already includes the message type; FMP adds its timestamp,
// established header and authentication tag around the forwarding envelope.
const ROUTED_FRAME_OVERHEAD = SESSION_DATAGRAM_HEADER_SIZE
    + FMP_ESTABLISHED_HEADER_LEN + FMP_AEAD_TAG_LEN + 4;
export class FipsRouting {
    cfg;
    treeState;
    pendingRouteResolutions = new Map();
    lookupReversePaths = new Map();
    originLookups = new OriginLookupRegistry(MAX_PENDING_ORIGIN_LOOKUPS);
    adaptive = new Map();
    sourcePaths = new Map();
    learnedRoutes = new LearnedRouteTable();
    coordCache = new Map();
    treeHopCache = new Map();
    bloomRouting;
    lookup;
    localNodeAddrHex;
    debugEnabled;
    cachedTreeAnnounce;
    pendingTreeBroadcast;
    treeBroadcastTimer;
    lastTreeBroadcastMs = -Infinity;
    treeBurstUsed = false;
    treeAnnounceSentSeq = new WeakMap();
    clientSequence = 0n;
    pendingForwardRaw;
    constructor(cfg) {
        this.cfg = cfg;
        this.localNodeAddrHex = nodeAddrToHex(cfg.identity.nodeAddr);
        this.debugEnabled = cfg.logger !== noopLogger;
        this.treeState = new TreeState(cfg.identity);
        this.bloomRouting = new BloomRouting({
            identity: cfg.identity, forwarding: cfg.forwarding, strictClient: cfg.strictClient,
            logger: cfg.logger, getPeers: cfg.getPeers, sendLinkMessage: cfg.sendLinkMessage,
            emitError: cfg.emitError, isTreePeer: (nodeAddr, nodeHex) => this.treeState.isTreePeer(nodeAddr, nodeHex),
        });
        this.lookup = new FipsLookup({
            identity: cfg.identity, forwarding: cfg.forwarding, routingMode: cfg.routingMode,
            defaultRoute: cfg.defaultRoute, transports: cfg.transports, logger: cfg.logger,
            randomBytes: cfg.randomBytes, originLookups: this.originLookups,
            lookupReversePaths: this.lookupReversePaths, assertNodeAllowed: cfg.assertNodeAllowed,
            getCoords: () => this.coords, treeRoot: () => this.treeState.root, getPeers: cfg.getPeers,
            getPeerByPubkey: cfg.getPeerByPubkey, getPeerByNodeAddr: cfg.getPeerByNodeAddr,
            isTreePeer: (nodeAddr, nodeHex) => this.treeState.isTreePeer(nodeAddr, nodeHex),
            nextHopFor: (destHex, excluded, minMtu) => this.nextHopFor(destHex, excluded, minMtu),
            cacheCoordinates: (nodeAddr, coords) => this.cacheCoordinates(nodeAddr, coords),
            learnReverseRoute: (destHex, hop, mtu, nowMs) => this.learnReverseRoute(destHex, hop, mtu, nowMs),
            resolveRoute: (destAddr, destHex) => this.resolveRoute(destAddr, destHex),
            sendLinkMessage: cfg.sendLinkMessage, emitError: cfg.emitError, isStarted: cfg.isStarted,
        });
    }
    get coords() {
        return this.cfg.strictClient ? [this.cfg.identity.nodeAddr] : this.treeState.coords;
    }
    coordinatesFor(nodeAddrHex) {
        const coords = this.coordCache.get(nodeAddrHex);
        return this.cfg.strictClient ? coords?.slice(0, 1) : coords;
    }
    cacheAuthenticatedCoordinates(nodeAddr, coords) {
        this.cacheCoordinates(nodeAddr, coords);
    }
    /** Whether a currently usable carrier can still route to this identity. */
    hasUsableRoute(nodeAddrHex) {
        return this.peekNextHop(nodeAddrHex) !== undefined;
    }
    setSourcePaths(destination, paths) {
        if (!paths.length) {
            this.sourcePaths.delete(destination);
            this.adaptive.delete(destination);
            return;
        }
        if (destination === this.localNodeAddrHex || (this.sourcePaths.size >= 64 && !this.sourcePaths.has(destination))) {
            throw new RangeError("invalid or excess source binding");
        }
        const binding = new SourcePaths(paths);
        for (const { nextHop } of paths) {
            const peer = this.usableCarrier(nextHop, destination, undefined, 0, 0);
            if (!peer || (peer.clientOnly && nextHop !== destination))
                throw new Error("unavailable first hop");
        }
        this.adaptive.delete(destination);
        this.sourcePaths.set(destination, binding);
    }
    noteSourceReport(destination, report, nowMs, sessionMs) {
        this.adaptive.get(destination)?.report(report, nowMs, sessionMs);
        this.sourcePaths.get(destination)?.receiverReport(report, nowMs);
    }
    resetSourceFeedback(destination) {
        this.adaptive.delete(destination);
        this.sourcePaths.get(destination)?.resetFeedback();
    }
    isSourceCarrier(destination, peer) {
        const hop = peerNodeKey(peer);
        const bound = this.sourcePaths.get(destination);
        return peer.link.state === "established" && (bound ? bound.includes(hop)
            : this.cfg.routingMode === "reply_learned" && this.learnedRoutes.hasHop(destination, hop, performance.now()));
    }
    hasSourcePaths(destination) {
        if (this.sourcePaths.has(destination))
            return true;
        if (!this.cfg.adaptiveMultipath || this.cfg.routingMode !== "reply_learned" || this.cfg.defaultRoute)
            return false;
        if (this.learnedRoutes.hasAlternatives(destination)
            && !this.usableCarrier(destination, destination, undefined, 0, 0))
            return true;
        this.adaptive.delete(destination);
        return false;
    }
    /** Checking availability must not consume a scheduler turn. */
    peekNextHop(nodeAddrHex) {
        return this.nextHopFor(nodeAddrHex, undefined, 0, undefined, false);
    }
    stop() {
        for (const pending of this.pendingRouteResolutions.values())
            pending.abort.abort();
        this.pendingRouteResolutions.clear();
        this.lookup.stop();
        this.learnedRoutes.clear();
        this.adaptive.clear();
        this.sourcePaths.clear();
        this.coordCache.clear();
        this.treeHopCache.clear();
        this.treeState.reset();
        this.cachedTreeAnnounce = this.pendingTreeBroadcast = undefined;
        if (this.treeBroadcastTimer)
            clearTimeout(this.treeBroadcastTimer);
        this.treeBroadcastTimer = undefined;
        this.lastTreeBroadcastMs = -Infinity;
        this.treeBurstUsed = false;
        this.treeAnnounceSentSeq = new WeakMap();
        this.bloomRouting.stop();
        for (const peer of this.cfg.getPeers()) {
            peer.clientSupported = peer.clientOnly = peer.routingRoleSequence = undefined;
            peer.extensionNamespace = peer.extensionCapabilities = undefined;
            peer.extensionRequestSent = peer.legacySupportProbes = undefined;
        }
    }
    removePeer(peerNodeAddr) {
        const prevRoot = this.treeState.root;
        const wasTreePeer = this.treeState.isTreePeer(peerNodeAddr);
        const parentChanged = this.treeState.removePeer(peerNodeAddr);
        if (parentChanged) {
            pruneOtherRootCoordinates(this.coordCache, this.treeHopCache, prevRoot, this.treeState.root);
            this.resetLookupBackoff();
            void this.broadcastTreeAnnounce();
        }
        if (parentChanged || wasTreePeer)
            void this.bloomRouting.sendAll();
    }
    handleLinkMessage(peer, msgType, payload) {
        try {
            switch (msgType) {
                case LinkMessageType.SessionDatagram: return this.handleSessionDatagram(peer, payload);
                case LinkMessageType.Extension: return this.handleExtensionMessage(peer, payload);
                case LinkMessageType.ClientSupport:
                case LinkMessageType.ClientOnly: return this.handleLegacyClientMessage(peer, msgType, payload);
                case 0x54: return RESOLVED_VOID;
                case LinkMessageType.TreeAnnounce: return this.handleTreeAnnounce(peer, payload);
                case LinkMessageType.FilterAnnounce: return this.bloomRouting.handle(peer, payload);
                case LinkMessageType.LookupRequest: return this.lookup.handleIncomingRequest(peer, payload);
                case LinkMessageType.LookupResponse: return this.lookup.handleResponse(peer, payload);
                case LinkMessageType.Disconnect: {
                    const disconnect = decodeDisconnect(payload);
                    this.cfg.onPeerDisconnect?.(peer, disconnect.reason);
                    return RESOLVED_VOID;
                }
                default:
                    if (!isKnownUnhandledLinkMessage(msgType))
                        this.cfg.logger.warn("unsupported FMP link message", msgType);
                    return RESOLVED_VOID;
            }
        }
        catch (error) {
            return Promise.reject(error);
        }
    }
    async handleLegacyClientMessage(peer, msgType, payload) {
        if (msgType === LinkMessageType.ClientSupport) {
            if (payload.length !== 0 || peer.extensionNamespace)
                return;
            peer.extensionNamespace = "legacy";
            peer.clientSupported = true;
            if (this.cfg.strictClient)
                await this.sendTreeAnnounce(peer);
            else
                await this.cfg.sendLinkMessage(peer, LinkMessageType.ClientSupport, new Uint8Array());
            return;
        }
        if (peer.extensionNamespace !== "legacy" || payload.length !== 8)
            return;
        const sequence = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getBigUint64(0, true);
        await this.handleClientRole(peer, sequence);
    }
    async handleExtensionMessage(peer, payload) {
        const message = decodeLinkExtension(payload);
        if (!message)
            return;
        if (message.kind === 3) {
            if (peer.extensionNamespace === "namespaced" && ((peer.extensionCapabilities ?? 0) & FMP_EXTENSION_CLIENT_ROLE)) {
                await this.handleClientRole(peer, message.sequence);
            }
            return;
        }
        const hadSupport = peer.extensionNamespace === "namespaced"
            && !!((peer.extensionCapabilities ?? 0) & FMP_EXTENSION_CLIENT_ROLE);
        peer.extensionNamespace = "namespaced";
        peer.extensionCapabilities = (peer.extensionCapabilities ?? 0) | (message.capabilities & FMP_EXTENSION_CLIENT_ROLE);
        peer.clientSupported = !!(peer.extensionCapabilities & FMP_EXTENSION_CLIENT_ROLE);
        if (message.kind === 1) {
            await this.cfg.sendLinkMessage(peer, LinkMessageType.Extension, encodeExtensionCapabilities(2, FMP_EXTENSION_CLIENT_ROLE));
        }
        if (this.cfg.strictClient && peer.clientSupported && !hadSupport)
            await this.sendTreeAnnounce(peer);
    }
    handleSessionDatagram(peer, payload) {
        const datagram = parseSessionDatagramPayload(payload);
        this.cfg.assertNodeAllowed?.(datagram.srcAddr);
        this.cfg.assertNodeAllowed?.(datagram.destAddr);
        const fsp = datagram.payload;
        const phase = fsp.length > 0 ? fsp[0] & 0x0f : -1;
        const hasCoordsFlag = phase === 0 && fsp.length >= 2 && (fsp[1] & FSP_FLAG_CP) !== 0;
        if (bytesEqual(datagram.destAddr, this.cfg.identity.nodeAddr)) {
            if (this.debugEnabled) {
                this.cfg.logger.debug("session datagram delivered locally", nodeAddrToHex(datagram.srcAddr), "phase", phase, "bytes", fsp.length);
            }
            if (phase === 0 && !hasCoordsFlag) {
                const delivered = this.cfg.handleLocalSession(peer, datagram.srcAddr, fsp);
                return delivered instanceof Promise ? delivered.then(() => undefined) : RESOLVED_VOID;
            }
            return this.deliverLocalWithCoords(peer, datagram, phase, hasCoordsFlag);
        }
        if (datagram.ttl <= 1) {
            this.cfg.logger.warn("dropping SessionDatagram; ttl exhausted");
            return RESOLVED_VOID;
        }
        // A transit source is only a claim. Charge the authenticated ingress neighbor.
        if (this.cfg.forwarding && this.cfg.sharing && this.cfg.sharing.reserve(peer.pubkeyHex, fsp.length).delayMs)
            return RESOLVED_VOID;
        if (phase === 1 || phase === 2 || hasCoordsFlag)
            this.cacheSessionCoordinates(datagram, false, false);
        if (!this.cfg.forwarding) {
            this.cfg.logger.warn("dropping SessionDatagram; forwarding=false");
            return RESOLVED_VOID;
        }
        if (this.debugEnabled) {
            this.cfg.logger.debug("session datagram forwarded", nodeAddrToHex(datagram.srcAddr), nodeAddrToHex(datagram.destAddr), "phase", phase, "bytes", fsp.length, "ttl", datagram.ttl);
        }
        datagram.ttl -= 1;
        // payload came freshly sliced from FmpLink.decryptParsed; update TTL in place for zero-copy forwarding.
        payload[0] = datagram.ttl & 0xff;
        this.pendingForwardRaw = { datagram, raw: payload };
        try {
            return this.sendSessionDatagram(datagram, peer);
        }
        finally {
            this.pendingForwardRaw = undefined;
        }
    }
    async deliverLocalWithCoords(peer, datagram, phase, hasCoordsFlag) {
        // SessionSetup (phase 1) is unauthenticated: only seed missing srcCoords
        // so a spoofed setup cannot overwrite known coordinates, and never cache
        // untrusted destCoords for our own identity.
        if (phase === 1)
            this.cacheSessionCoordinates(datagram, true, true);
        const authenticated = await this.cfg.handleLocalSession(peer, datagram.srcAddr, datagram.payload);
        if (authenticated !== false && (phase === 2 || hasCoordsFlag)) {
            this.cacheSessionCoordinates(datagram, true, false);
        }
    }
    async sendTreeAnnounce(peer, allowLegacyProbe = false) {
        if (peer.link.state !== "established")
            return;
        if (!peer.extensionRequestSent && peer.extensionNamespace !== "namespaced") {
            peer.extensionRequestSent = true;
            await this.cfg.sendLinkMessage(peer, LinkMessageType.Extension, encodeExtensionCapabilities(1, FMP_EXTENSION_CLIENT_ROLE));
            if (this.cfg.strictClient)
                return;
        }
        if (this.cfg.strictClient) {
            const msg = nextClientRoleMessage(peer, allowLegacyProbe, () => ++this.clientSequence);
            if (msg)
                await this.cfg.sendLinkMessage(peer, msg.msgType, msg.payload);
            return;
        }
        const announce = this.treeState.announce();
        const link = peer.link;
        if (this.treeAnnounceSentSeq.get(link) === announce.sequence)
            return;
        if (this.cachedTreeAnnounce?.announce !== announce) {
            this.cachedTreeAnnounce = { announce, payload: encodeTreeAnnounce(announce).subarray(1) };
        }
        const previousSeq = this.treeAnnounceSentSeq.get(link);
        this.treeAnnounceSentSeq.set(link, announce.sequence);
        try {
            await this.cfg.sendLinkMessage(peer, LinkMessageType.TreeAnnounce, this.cachedTreeAnnounce.payload);
        }
        catch (error) {
            if (this.treeAnnounceSentSeq.get(link) === announce.sequence) {
                if (previousSeq === undefined)
                    this.treeAnnounceSentSeq.delete(link);
                else
                    this.treeAnnounceSentSeq.set(link, previousSeq);
            }
            throw error;
        }
    }
    async handleClientRole(peer, sequence) {
        const last = peer.routingRoleSequence;
        if (last !== undefined && (sequence < last || (sequence === last && !peer.clientOnly)))
            return;
        peer.routingRoleSequence = sequence;
        peer.clientSupported = true;
        if (!peer.clientOnly) {
            peer.clientOnly = true;
            this.removePeer(peerNodeAddr(peer));
            await this.bloomRouting.sendAll();
        }
    }
    scheduleTreeAnnounce(peer) {
        if (!this.cfg.strictClient && !peer.filterAnnounced) {
            peer.filterAnnounced = true;
            this.bloomRouting.schedule(peer);
        }
        if (peer.treeAnnounced)
            return;
        peer.treeAnnounced = true;
        setTimeout(() => {
            void this.sendTreeAnnounce(peer).catch((error) => {
                peer.treeAnnounced = false;
                this.cfg.emitError(error, "send TreeAnnounce");
            });
        }, 0);
    }
    /** Topology changed (new authenticated peer or tree coordinates): unreachable targets may now resolve. */
    resetLookupBackoff() { this.lookup.resetBackoff(); }
    /** An authenticated session proves this node reachable; drop its lookup backoff. */
    noteSessionEstablished(nodeAddrHex) { this.lookup.noteSessionEstablished(nodeAddrHex); }
    /** Reuse the authenticated heartbeat cadence for bounded capability retries. */
    async refreshClientRole() {
        if (this.cfg.strictClient)
            await this.sendTreeAnnounceToAll(true);
    }
    replayPendingLookupsFor(peer) {
        return this.lookup.replayPendingFor(peer);
    }
    ensureFirstContactRoute(target, targetHex, targetPubkey) {
        return this.lookup.ensureFirstContactRoute(target, targetHex, targetPubkey);
    }
    sendFspToward(remoteNodeAddr, fspFrame, options) {
        const dest = options?.destNodeHex;
        const bytes = options?.applicationBytes;
        const paths = dest && bytes !== undefined && this.sourcePaths.get(dest);
        if (paths)
            return this.sendBound(paths, remoteNodeAddr, dest, fspFrame, bytes);
        const datagram = {
            ttl: 64, pathMtu: 0xffff, srcAddr: this.cfg.identity.nodeAddr, destAddr: remoteNodeAddr, payload: fspFrame,
        };
        if (dest && bytes !== undefined && this.cfg.adaptiveMultipath) {
            const peer = this.learnedApplicationHop(dest, bytes + ROUTED_FRAME_OVERHEAD);
            if (peer)
                return this.sendSessionDatagramSlow(datagram, dest, peer, undefined, performance.now(), options);
        }
        return this.sendSessionDatagram(datagram, undefined, options);
    }
    // Keep the established primary stable even as reverse traffic changes
    // route scores. Only locally originated application packets enter here.
    learnedApplicationHop(dest, wireBytes) {
        const now = performance.now();
        const state = this.adaptive.get(dest);
        let primary, alternate;
        for (const route of this.learnedRoutes.candidates(dest) ?? []) {
            if (route.expiresAtMs <= now || route.failures || !route.successes)
                continue;
            const peer = this.usableCarrier(route.nextHop, dest, undefined, 0, now);
            if (!peer || peer.clientOnly)
                continue;
            if (state?.primary === route.nextHop) {
                if (primary && !alternate)
                    alternate = primary;
                primary = peer;
            }
            else if (state?.alternate === route.nextHop) {
                alternate = peer;
            }
            else if (!primary) {
                primary = peer;
            }
            else {
                alternate ??= peer;
            }
        }
        return this.selectAdaptiveHop(dest, wireBytes, now, state, primary, alternate);
    }
    selectAdaptiveHop(dest, wireBytes, now, state, primary, alternate) {
        if (!primary || !alternate) {
            this.adaptive.delete(dest);
            return primary ?? alternate;
        }
        const a = peerNodeKey(primary), b = peerNodeKey(alternate);
        if (!state || state.primary !== a || state.alternate !== b) {
            if (this.adaptive.size >= 64 && !state)
                return primary;
            state = new AdaptivePaths(a, b);
            this.adaptive.set(dest, state);
        }
        if (wireBytes > this.pathMtuFor(dest, primary, now))
            return alternate;
        if (wireBytes > this.pathMtuFor(dest, alternate, now))
            return primary;
        return state.select(now, wireBytes) === a ? primary : alternate;
    }
    async sendBound(paths, destAddr, dest, payload, bytes) {
        const now = performance.now();
        const wireBytes = bytes + ROUTED_FRAME_OVERHEAD;
        const peer = paths.select(now, wireBytes, hop => {
            const candidate = this.usableCarrier(hop, dest, undefined, wireBytes, now);
            return candidate?.clientOnly && hop !== dest ? undefined : candidate;
        });
        if (!peer)
            throw new Error("no usable bound source path");
        const frames = typeof payload === "function" ? payload(peer) : [payload];
        for (const frame of frames) {
            if (this.pathMtuFor(dest, peer, now) < frame.length + ROUTED_FRAME_OVERHEAD) {
                throw new Error("frame exceeds bound path MTU");
            }
            await this.sendSessionDatagramVia(peer, {
                ttl: 64, pathMtu: 0xffff, srcAddr: this.cfg.identity.nodeAddr, destAddr, payload: frame,
            });
        }
    }
    sendFspReplyToward(remoteNodeAddr, fspFrame, previousHop) {
        const nextHop = (this.cfg.routingMode === "tree" ? this.nextHopFor(nodeAddrToHex(remoteNodeAddr)) : undefined)
            ?? previousHop;
        return this.sendSessionDatagramVia(nextHop, {
            ttl: 64, pathMtu: 0xffff,
            srcAddr: this.cfg.identity.nodeAddr, destAddr: remoteNodeAddr, payload: fspFrame,
        });
    }
    sendSessionDatagramVia(peer, datagram, rawPayload) {
        const pathMtu = Math.min(datagram.pathMtu, Math.min(0xffff, frameCapacity(peer)));
        if (this.debugEnabled) {
            this.cfg.logger.debug("session datagram routed", nodeAddrToHex(datagram.srcAddr), nodeAddrToHex(datagram.destAddr), "phase", datagram.payload[0] & 0x0f, "bytes", datagram.payload.length, peer.remoteAddr.transport, peer.remoteAddr.addr);
        }
        let encoded = rawPayload;
        if (encoded) {
            writeU16le(encoded, 1, pathMtu);
        }
        else {
            encoded = encodeSessionDatagramPayload(pathMtu === datagram.pathMtu ? datagram : { ...datagram, pathMtu });
        }
        return this.cfg.sendLinkMessage(peer, LinkMessageType.SessionDatagram, encoded);
    }
    handlePathBroken(destHex, peer, reporterIsAdjacent) {
        this.adaptive.delete(destHex);
        this.learnedRoutes.recordFailure(destHex, peerNodeKey(peer));
        if (reporterIsAdjacent) {
            this.coordCache.delete(destHex);
            this.treeHopCache.delete(destHex);
        }
    }
    handleMtuExceeded(destHex, peer, mtu) {
        const clamped = Math.max(256, Math.min(0xffff, mtu));
        this.learnedRoutes.clampPathMtu(destHex, peerNodeKey(peer), clamped, performance.now(), REPLY_LEARNED_ROUTE_TTL_SECONDS, MAX_REPLY_LEARNED_ROUTES_PER_DESTINATION);
    }
    refreshRouteFromError(destAddr, destHex, targetPubkey) {
        if (!this.cfg.isStarted() || !this.lookup.hasOriginPeers())
            return;
        void this.lookup.refreshTransitRoute(destAddr, destHex, undefined, 0, targetPubkey).catch(() => undefined);
    }
    learnReverseRoute(destinationNodeHex, nextHop, pathMtu, nowMs = performance.now()) {
        if (this.cfg.routingMode !== "reply_learned" && pathMtu === undefined)
            return;
        if (destinationNodeHex === this.localNodeAddrHex)
            return;
        this.learnedRoutes.learn(destinationNodeHex, peerNodeKey(nextHop), nowMs, REPLY_LEARNED_ROUTE_TTL_SECONDS, MAX_REPLY_LEARNED_ROUTES_PER_DESTINATION, pathMtu);
    }
    broadcastTreeAnnounce() {
        if (this.pendingTreeBroadcast)
            return this.pendingTreeBroadcast;
        if (this.treeBroadcastTimer)
            return RESOLVED_VOID;
        const elapsed = performance.now() - this.lastTreeBroadcastMs;
        const flush = async () => {
            const started = performance.now();
            this.treeBurstUsed = started - this.lastTreeBroadcastMs < TREE_ANNOUNCE_DEBOUNCE_MS * 2;
            this.lastTreeBroadcastMs = started;
            await this.sendTreeAnnounceToAll();
            this.lastTreeBroadcastMs = performance.now();
        };
        if (this.treeBurstUsed && elapsed < TREE_ANNOUNCE_DEBOUNCE_MS) {
            this.treeBroadcastTimer = setTimeout(() => { this.treeBroadcastTimer = undefined; void flush(); }, TREE_ANNOUNCE_DEBOUNCE_MS - elapsed);
            return RESOLVED_VOID;
        }
        return (this.pendingTreeBroadcast = RESOLVED_VOID.then(() => {
            this.pendingTreeBroadcast = undefined;
            return flush();
        }));
    }
    async sendTreeAnnounceToAll(allowLegacyProbe = false) {
        const peers = [...this.cfg.getPeers()].filter((peer) => peer.link.state === "established");
        await Promise.allSettled(peers.map((peer) => this.sendTreeAnnounce(peer, allowLegacyProbe)));
    }
    async handleTreeAnnounce(peer, payload) {
        const announce = decodeTreeAnnouncePayload(payload);
        const peerAddr = peerNodeAddr(peer);
        const peerHex = peerNodeKey(peer);
        if (!bytesEqual(announce.ancestry[0].nodeAddr, peerAddr)) {
            throw new Error("TreeAnnounce node address does not match authenticated peer");
        }
        if (!verifyTreeAnnounce(announce, peer.pubkey)) {
            throw new Error("TreeAnnounce signature verification failed");
        }
        if (peer.routingRoleSequence !== undefined && announce.sequence <= peer.routingRoleSequence)
            return;
        peer.routingRoleSequence = announce.sequence;
        const wasClient = peer.clientOnly;
        peer.clientOnly = false;
        const prevParent = this.treeState.parentNodeAddr;
        const prevRoot = this.treeState.root;
        const wasTreePeer = this.treeState.isTreePeer(peerAddr, peerHex);
        const changed = this.treeState.updatePeer(peerAddr, announce, peerHex);
        const isTreePeer = this.treeState.isTreePeer(peerAddr, peerHex);
        if (this.debugEnabled) {
            this.cfg.logger.debug("tree announce accepted", peerHex, "depth", announce.ancestry.length - 1, "root", nodeAddrToHex(announce.ancestry.at(-1).nodeAddr));
        }
        if (changed) {
            pruneOtherRootCoordinates(this.coordCache, this.treeHopCache, prevRoot, this.treeState.root);
            this.resetLookupBackoff();
            await this.broadcastTreeAnnounce();
        }
        if (!bytesEqual(prevParent, this.treeState.parentNodeAddr) || wasClient || wasTreePeer !== isTreePeer) {
            await this.bloomRouting.sendAll();
        }
    }
    cacheSessionCoordinates(datagram, localOnly, preserveExisting) {
        const phase = datagram.payload[0] & 0x0f;
        try {
            const parsed = phase === 1
                ? decodeSessionSetup(datagram.payload)
                : phase === 2
                    ? decodeSessionAck(datagram.payload)
                    : phase === 0
                        ? parseFspEstablished(datagram.payload, true)
                        : undefined;
            if (!parsed)
                return;
            if (parsed.srcCoords)
                this.cacheCoordinates(datagram.srcAddr, parsed.srcCoords, preserveExisting);
            if (!localOnly && parsed.destCoords)
                this.cacheCoordinates(datagram.destAddr, parsed.destCoords, preserveExisting);
        }
        catch (error) {
            this.cfg.logger.warn("invalid FSP session coordinates", error);
        }
    }
    cacheCoordinates(nodeAddr, coords, preserveExisting = false) {
        if (coords.length === 0 || !bytesEqual(coords[0], nodeAddr))
            return;
        const key = nodeAddrToHex(nodeAddr);
        if (preserveExisting && this.coordCache.has(key))
            return;
        putBounded(this.coordCache, key, coords.map((entry) => new Uint8Array(entry)), MAX_COORD_CACHE_ENTRIES);
    }
    sendSessionDatagram(datagram, previousHop, options) {
        const rawPayload = this.pendingForwardRaw?.datagram === datagram ? this.pendingForwardRaw.raw : undefined;
        this.pendingForwardRaw = undefined;
        try {
            const destNodeHex = options?.destNodeHex ?? nodeAddrToHex(datagram.destAddr);
            const nowMs = this.cfg.routingMode === "reply_learned" ? performance.now() : 0;
            const nextHop = this.nextHopFor(destNodeHex, previousHop, 0, nowMs);
            if (nextHop && typeof datagram.payload !== "function") {
                const minMtu = datagram.payload.length + ROUTED_FRAME_OVERHEAD;
                if (this.pathMtuFor(destNodeHex, nextHop, nowMs) >= minMtu) {
                    return this.sendSessionDatagramVia(nextHop, datagram, rawPayload);
                }
            }
            return this.sendSessionDatagramSlow(datagram, destNodeHex, nextHop, previousHop, nowMs, {
                ...options, rawPayload,
            });
        }
        catch (error) {
            return Promise.reject(error);
        }
    }
    async sendSessionDatagramSlow(datagram, destNodeHex, initialHop, previousHop, nowMs, options) {
        let nextHop = initialHop ?? await this.discoverNextHop(datagram.destAddr, destNodeHex, previousHop, options);
        if (typeof datagram.payload !== "function") {
            const hop = await this.ensureHopMtu(datagram.destAddr, destNodeHex, nextHop, datagram.payload.length, {
                previousHop, nowMs, targetPubkey: options?.targetPubkey,
            });
            await this.sendSessionDatagramVia(hop, datagram, options?.rawPayload);
            return;
        }
        for (const payload of datagram.payload(nextHop)) {
            nextHop = await this.ensureHopMtu(datagram.destAddr, destNodeHex, nextHop, payload.length, {
                previousHop, nowMs, targetPubkey: options?.targetPubkey,
            });
            await this.sendSessionDatagramVia(nextHop, {
                ttl: datagram.ttl, pathMtu: datagram.pathMtu,
                srcAddr: datagram.srcAddr, destAddr: datagram.destAddr, payload,
            });
        }
    }
    async discoverNextHop(destAddr, destNodeHex, previousHop, options) {
        let nextHop;
        if (!previousHop) {
            try {
                if (this.lookup.hasOriginPeers()) {
                    await this.lookup.refreshTransitRoute(destAddr, destNodeHex, undefined, 0, options?.targetPubkey);
                }
                else if (options?.targetPubkey && [...this.cfg.getPeers()].some(peer => peer.link.state === "established")) {
                    // A reconnected carrier may receive its first tree advert after our send.
                    await this.lookup.ensureFirstContactRoute(destAddr, destNodeHex, options.targetPubkey);
                }
                nextHop = this.nextHopFor(destNodeHex);
            }
            catch {
                // Fall through to transport resolution when permitted.
            }
            if (!nextHop && options?.allowTransportResolve !== false) {
                await this.resolveRoute(destAddr, destNodeHex);
                nextHop = this.nextHopFor(destNodeHex);
            }
        }
        else {
            await this.lookup.refreshTransitRoute(destAddr, destNodeHex, previousHop);
            nextHop = this.nextHopFor(destNodeHex, previousHop);
        }
        if (!nextHop)
            throw new Error(`no route to ${destNodeHex}`);
        return nextHop;
    }
    async ensureHopMtu(destAddr, destNodeHex, hop, payloadLen, ctx) {
        const minMtu = payloadLen + ROUTED_FRAME_OVERHEAD;
        const t = ctx.nowMs || performance.now();
        if (this.pathMtuFor(destNodeHex, hop, t) >= minMtu)
            return hop;
        let fallback = this.nextHopFor(destNodeHex, ctx.previousHop, minMtu, t);
        if (!fallback) {
            const resolved = await this.lookup.refreshTransitRoute(destAddr, destNodeHex, ctx.previousHop, minMtu, ctx.targetPubkey);
            fallback = selectCarrier(this.cfg.getPeerByNodeAddr(resolved ?? ""), this.cfg.getPeers(), ctx.previousHop, minMtu);
        }
        if (!fallback)
            throw new Error(`no route to ${destNodeHex} with MTU ${minMtu}`);
        return fallback;
    }
    pathMtuFor(destination, peer, nowMs) {
        const nextHop = peerNodeKey(peer);
        const capacity = frameCapacity(peer);
        if (destination === nextHop)
            return capacity;
        const verified = this.learnedRoutes.hasAny
            ? this.learnedRoutes.pathMtu(destination, nextHop, nowMs || performance.now()) ?? FSP_DEFAULT_PATH_MTU
            : FSP_DEFAULT_PATH_MTU;
        return Math.min(capacity, verified);
    }
    usableCarrier(nodeHex, destNodeHex, excludedPeer, minMtu, nowMs) {
        const peer = selectCarrier(this.cfg.getPeerByNodeAddr(nodeHex), this.cfg.getPeers(), excludedPeer, minMtu);
        return peer && (minMtu === 0 || this.pathMtuFor(destNodeHex, peer, nowMs) >= minMtu) ? peer : undefined;
    }
    nextHopFor(destNodeHex, excludedPeer, minMtu = 0, nowMs = minMtu > 0 || this.cfg.routingMode === "reply_learned" ? performance.now() : 0, advance = true) {
        const direct = this.usableCarrier(destNodeHex, destNodeHex, excludedPeer, minMtu, nowMs);
        if (direct)
            return direct;
        const destCoords = this.coordCache.get(destNodeHex);
        if (this.cfg.routingMode !== "reply_learned" && destCoords && !excludedPeer && minMtu === 0) {
            const cached = this.treeHopCache.get(destNodeHex);
            if (cached && cached.version === this.treeState.version && cached.coords === destCoords) {
                const peer = this.usableCarrier(cached.nextHop, destNodeHex, undefined, 0, nowMs);
                if (peer)
                    return peer;
            }
        }
        return this.selectIndirectNextHop(destNodeHex, destCoords, excludedPeer, minMtu, nowMs, advance);
    }
    selectIndirectNextHop(destNodeHex, destCoords, excludedPeer, minMtu, nowMs, advance) {
        let cachedHop;
        let cachedPeer;
        let rejected = false;
        const canSend = (nodeHex) => {
            const peer = this.usableCarrier(nodeHex, destNodeHex, excludedPeer, minMtu, nowMs);
            if (!peer || peer.clientOnly) {
                rejected = true;
                return false;
            }
            cachedHop = nodeHex;
            cachedPeer = peer;
            return true;
        };
        if (this.cfg.routingMode === "reply_learned") {
            const learnedNodeHex = excludedPeer
                ? this.learnedRoutes.selectNextHop(destNodeHex, nowMs, canSend, advance)
                : this.learnedRoutes.selectPrimaryHop(destNodeHex, nowMs, canSend, advance);
            if (learnedNodeHex) {
                return learnedNodeHex === cachedHop ? cachedPeer : this.usableCarrier(learnedNodeHex, destNodeHex, excludedPeer, minMtu, nowMs);
            }
            rejected = false;
        }
        if (destCoords) {
            const treeNodeHex = this.treeState.nextHop(destCoords, canSend);
            if (treeNodeHex) {
                if (!excludedPeer && minMtu === 0 && !rejected) {
                    putBounded(this.treeHopCache, destNodeHex, {
                        version: this.treeState.version, coords: destCoords, nextHop: treeNodeHex,
                    }, MAX_COORD_CACHE_ENTRIES);
                }
                return treeNodeHex === cachedHop ? cachedPeer : this.usableCarrier(treeNodeHex, destNodeHex, excludedPeer, minMtu, nowMs);
            }
        }
        const defaultPeer = this.cfg.defaultRoute ? this.cfg.getPeerByPubkey(this.cfg.defaultRoute) : undefined;
        return defaultPeer ? this.usableCarrier(peerNodeKey(defaultPeer), destNodeHex, excludedPeer, minMtu, nowMs) : undefined;
    }
    async resolveRoute(destNodeAddr, destNodeHex) {
        const existing = this.pendingRouteResolutions.get(destNodeHex);
        if (existing) {
            await existing.promise;
            return;
        }
        if (this.pendingRouteResolutions.size >= MAX_PENDING_ROUTE_RESOLUTIONS) {
            throw new Error(`route resolution capacity exceeded for ${destNodeHex}`);
        }
        const abort = new AbortController();
        const promise = resolveTransportIdentity(this.cfg.transports, destNodeAddr, abort, this.cfg.isStarted)
            .then((resolved) => this.cfg.connectKnownPeer(resolved.transport, resolved.remoteAddr, resolved.remotePubkey));
        this.pendingRouteResolutions.set(destNodeHex, { promise, abort });
        try {
            await promise;
        }
        finally {
            if (this.pendingRouteResolutions.get(destNodeHex)?.promise === promise) {
                this.pendingRouteResolutions.delete(destNodeHex);
            }
        }
    }
    /** Resolve only the identity: FSP signaling can be needed before its carrier exists. */
    async resolveIdentity(nodeAddr, abort) {
        const adjacent = this.cfg.getPeerByNodeAddr(nodeAddrToHex(nodeAddr));
        if (adjacent?.link.state === "established" && adjacent.pubkey)
            return adjacent.pubkey;
        return (await resolveTransportIdentity(this.cfg.transports, nodeAddr, abort, this.cfg.isStarted)).remotePubkey;
    }
}

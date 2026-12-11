import { sha256 } from "@noble/hashes/sha256";

import { bytesEqual } from "../codec/hex.js";
import { signSchnorr, verifySchnorr, type FipsIdentity } from "../identity/index.js";
import { nodeAddrToHex, type NodeAddr } from "../nodeaddr/index.js";
import { LinkMessageType } from "../protocol/link.js";
import {
  decodeLookupRequest,
  decodeLookupResponse,
  encodeLookupRequestPayload,
  encodeLookupResponsePayload,
  lookupResponseProofBytes,
  type LookupRequest,
  type LookupResponse,
} from "../protocol/discovery.js";
import { putBounded, type Logger, type Transport } from "../transport/types.js";

import { LookupBackoff, LookupForwardDeferrals, LookupForwardLimiter } from "./LookupLimits.js";
import type { OriginLookupRegistry, PendingOriginLookup } from "./OriginLookupRegistry.js";
import { peerNodeAddr, peerNodeKey, type AdjacentPeer } from "./PeerState.js";
import { filterLookupPeersByBloom, frameCapacity, lookupReverseKey } from "./routingHelpers.js";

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

const LOOKUP_REVERSE_PATH_TTL_MS = 30_000;
const MAX_LOOKUP_REVERSE_PATHS = 256;
const LOOKUP_ORIGIN_TIMEOUT_MS = 5_000;
const LOOKUP_ORIGIN_TTL = 64;
const MAX_REPLY_LEARNED_LOOKUP_PEERS = 16;

export class FipsLookup {
  private readonly lookupBackoff = new LookupBackoff();
  private readonly lookupForwardLimiter = new LookupForwardLimiter();
  private readonly deferredLookupForwards = new LookupForwardDeferrals();

  constructor(private readonly cfg: FipsLookupConfig) {}

  stop(): void {
    this.cfg.originLookups.stop();
    this.deferredLookupForwards.clear();
    this.lookupBackoff.resetAll();
    this.cfg.lookupReversePaths.clear();
  }

  resetBackoff(): void { this.lookupBackoff.resetAll(); }

  noteSessionEstablished(nodeAddrHex: string): void { this.lookupBackoff.recordSuccess(nodeAddrHex); }

  hasOriginPeers(excludedPeer?: AdjacentPeer, minMtu = 0): boolean {
    return this.originLookupPeers(excludedPeer, minMtu).length > 0;
  }

  async handleIncomingRequest(peer: AdjacentPeer, payload: Uint8Array): Promise<void> {
    const request = decodeLookupRequest(payload);
    this.cfg.assertNodeAllowed?.(request.origin);
    this.cfg.assertNodeAllowed?.(request.target);
    // The origin field is unsigned; identify our looped requests by ID and target.
    if (this.cfg.originLookups.findRequest(request.requestId)?.targetHex === nodeAddrToHex(request.target)) return;
    await this.handleRequest(peer, request);
  }

  async handleResponse(peer: AdjacentPeer, payload: Uint8Array): Promise<void> {
    const response = decodeLookupResponse(payload);
    if (!this.handleOriginResponse(peer, response) && this.cfg.forwarding) {
      await this.forwardResponse(peer, response);
    }
  }

  async replayPendingFor(peer: AdjacentPeer): Promise<void> {
    if (peer.link.state !== "established") return;
    const peerKey = peerNodeKey(peer);
    if (this.cfg.getPeerByNodeAddr(peerKey) !== peer) return;
    this.pruneReversePaths(performance.now());
    const pending = [...this.cfg.lookupReversePaths.values()].filter((reverse) =>
      nodeAddrToHex(reverse.request.target) === peerKey
      && peerNodeKey(reverse.peer) !== peerKey
      && !reverse.forwardedNextHops.has(peerKey)
      && frameCapacity(peer) >= reverse.request.minMtu,
    );
    await Promise.all(pending.map(async (reverse) => {
      reverse.forwardedNextHops.add(peerKey);
      try {
        await this.cfg.sendLinkMessage(peer, LinkMessageType.LookupRequest, encodeLookupRequestPayload(reverse.request));
        this.cfg.logger.debug("pending lookup replayed to established target", peerKey);
      } catch (error) {
        reverse.forwardedNextHops.delete(peerKey);
        this.cfg.emitError(error as Error, "replay pending LookupRequest");
      }
    }));
  }

  async ensureFirstContactRoute(target: NodeAddr, targetHex: string, targetPubkey: Uint8Array): Promise<void> {
    if (!this.cfg.isStarted()) throw new Error("FIPS node stopped");
    const existing = this.cfg.originLookups.get(targetHex);
    if (existing) { await existing.promise; return; }
    this.assertLookupAllowed(targetHex);
    const hadLookupPeers = this.originLookupPeers().length > 0;
    await this.runOriginLookup({ target, targetHex, targetPubkey, minMtu: 0, retryWhenReachable: !hadLookupPeers });
  }

  async refreshTransitRoute(
    target: NodeAddr, targetHex: string, previousHop?: AdjacentPeer, minMtu = 0, targetPubkey?: Uint8Array,
  ): Promise<string | undefined> {
    const existing = this.cfg.originLookups.get(targetHex);
    if (existing) {
      await existing.promise;
      if (existing.minMtu >= minMtu) return existing.nextHop;
      return this.refreshTransitRoute(target, targetHex, previousHop, minMtu, targetPubkey);
    }
    if (this.originLookupPeers(previousHop, minMtu).length === 0) throw new Error(`no route to ${targetHex}`);
    this.assertLookupAllowed(targetHex, previousHop, minMtu);
    return this.runOriginLookup({ target, targetHex, targetPubkey, minMtu, excludedPeer: previousHop });
  }

  private assertLookupAllowed(targetHex: string, excludedPeer?: AdjacentPeer, minMtu = 0): void {
    if (!this.lookupBackoff.isSuppressed(targetHex, performance.now())) return;
    // A failure that never reached any peer earns one retry once a peer exists.
    if (this.originLookupPeers(excludedPeer, minMtu).length > 0
      && this.lookupBackoff.retryDelayedWithRoute(targetHex)) return;
    this.cfg.logger.debug("lookup suppressed by backoff", targetHex, this.lookupBackoff.failureCount(targetHex));
    throw new Error(`no route to ${targetHex} (lookup backoff)`);
  }

  private async runOriginLookup(args: {
    target: NodeAddr; targetHex: string; targetPubkey?: Uint8Array;
    minMtu: number; excludedPeer?: AdjacentPeer; retryWhenReachable?: boolean;
  }): Promise<string | undefined> {
    const pending = this.cfg.originLookups.create({
      targetHex: args.targetHex, targetPubkey: args.targetPubkey, minMtu: args.minMtu,
      randomBytes: () => this.cfg.randomBytes(8), timeoutMs: LOOKUP_ORIGIN_TIMEOUT_MS,
    });
    const request = {
      target: args.target, origin: this.cfg.identity.nodeAddr,
      ttl: LOOKUP_ORIGIN_TTL, minMtu: args.minMtu, originCoords: this.cfg.getCoords(),
    };
    const retrying = this.retryOriginLookup(pending, request, args.excludedPeer);
    try {
      await pending.promise;
      return pending.nextHop;
    } catch (error) {
      if (pending.timedOut) this.lookupBackoff.recordFailure(args.targetHex, performance.now(), args.retryWhenReachable);
      throw error;
    } finally {
      await retrying;
    }
  }

  private async handleRequest(
    sourcePeer: AdjacentPeer, request: LookupRequest, allowDeferral = true,
  ): Promise<void> {
    const targetHex = nodeAddrToHex(request.target);
    if (frameCapacity(sourcePeer) < request.minMtu) return;
    if (bytesEqual(request.target, this.cfg.identity.nodeAddr)) {
      await this.answerLocalLookup(sourcePeer, request, targetHex);
      return;
    }
    if (!this.cfg.forwarding || request.ttl === 0) {
      this.cfg.logger.debug("lookup request not forwarded", targetHex, "disabled-or-expired");
      return;
    }
    const reverseKey = lookupReverseKey(request.requestId, request.target);
    const nowMs = performance.now();
    this.pruneReversePaths(nowMs);
    const existingReverse = this.cfg.lookupReversePaths.get(reverseKey);
    if (existingReverse && peerNodeKey(existingReverse.peer) !== peerNodeKey(sourcePeer)) return;
    if (existingReverse) existingReverse.peer = sourcePeer;

    const { nextHops, canResolveDirectly } = this.selectForwardTargets(
      sourcePeer, request, targetHex, existingReverse,
    );
    if (nextHops.length === 0 && !canResolveDirectly) {
      this.cfg.logger.debug("lookup request not forwarded", targetHex, "no-next-hop");
      return;
    }
    if (!this.lookupForwardLimiter.admit(peerNodeKey(sourcePeer), targetHex, nowMs)) {
      if (allowDeferral && !existingReverse) this.deferForward(sourcePeer, request, targetHex, nowMs);
      this.cfg.logger.debug("lookup request not forwarded", targetHex, "rate-limited");
      return;
    }
    const reverse = existingReverse ?? this.recordReversePath(reverseKey, sourcePeer, request, nowMs);
    if (canResolveDirectly) void this.resolveAndForward(targetHex, reverseKey, reverse, sourcePeer);
    if (nextHops.length > 0) await this.sendToNextHops(reverse, reverseKey, nextHops, targetHex);
  }

  private selectForwardTargets(
    sourcePeer: AdjacentPeer, request: LookupRequest, targetHex: string, existingReverse?: LookupReversePath,
  ): { nextHops: AdjacentPeer[]; canResolveDirectly: boolean } {
    const directOrLearned = this.cfg.nextHopFor(targetHex, sourcePeer, request.minMtu);
    const fallbackPeers = directOrLearned ? [] : this.fallbackPeers(sourcePeer, request, targetHex);
    const candidates = directOrLearned ? [directOrLearned] : fallbackPeers;
    const nextHops = existingReverse
      ? candidates.filter((nextHop) => !existingReverse.forwardedNextHops.has(peerNodeKey(nextHop)))
      : candidates;
    const canResolveDirectly = !directOrLearned && fallbackPeers.length === 0
      && this.cfg.transports.some((transport) => transport.resolve !== undefined);
    return { nextHops, canResolveDirectly };
  }

  private async answerLocalLookup(sourcePeer: AdjacentPeer, request: LookupRequest, targetHex: string): Promise<void> {
    const targetCoords = this.cfg.getCoords();
    const proof = signSchnorr(
      this.cfg.identity,
      sha256(lookupResponseProofBytes(request.requestId, request.target, targetCoords)),
    );
    await this.cfg.sendLinkMessage(sourcePeer, LinkMessageType.LookupResponse, encodeLookupResponsePayload({
      requestId: request.requestId, target: request.target, pathMtu: frameCapacity(sourcePeer), targetCoords, proof,
    }));
    this.cfg.logger.debug("lookup request answered locally", targetHex);
  }

  private recordReversePath(
    reverseKey: string, sourcePeer: AdjacentPeer, request: LookupRequest, nowMs: number,
  ): LookupReversePath {
    const reverse: LookupReversePath = {
      peer: sourcePeer,
      expiresAtMs: nowMs + LOOKUP_REVERSE_PATH_TTL_MS,
      forwardedNextHops: new Set<string>(),
      request: { ...request, ttl: request.ttl - 1 },
    };
    putBounded(this.cfg.lookupReversePaths, reverseKey, reverse, MAX_LOOKUP_REVERSE_PATHS);
    return reverse;
  }

  private async sendToNextHops(
    reverse: LookupReversePath, reverseKey: string, nextHops: AdjacentPeer[], targetHex: string,
  ): Promise<void> {
    for (const nextHop of nextHops) reverse.forwardedNextHops.add(peerNodeKey(nextHop));
    const encoded = encodeLookupRequestPayload(reverse.request);
    const results = await Promise.allSettled(
      nextHops.map((nextHop) => this.cfg.sendLinkMessage(nextHop, LinkMessageType.LookupRequest, encoded)),
    );
    results.forEach((result, index) => {
      if (result.status === "rejected" && nextHops[index]) {
        reverse.forwardedNextHops.delete(peerNodeKey(nextHops[index]!));
      }
    });
    if (results.every((result) => result.status === "rejected")) {
      if (reverse.forwardedNextHops.size === 0) this.cfg.lookupReversePaths.delete(reverseKey);
      throw new Error(`failed to forward lookup request for ${targetHex}`);
    }
    this.cfg.logger.debug("lookup request forwarded", targetHex, nextHops.length);
  }

  private fallbackPeers(sourcePeer: AdjacentPeer, request: LookupRequest, targetHex: string): AdjacentPeer[] {
    const originHex = nodeAddrToHex(request.origin);
    const isTree = (peer: AdjacentPeer) => this.cfg.isTreePeer(peerNodeAddr(peer), peerNodeKey(peer));
    const candidates = [...this.cfg.getPeers()].filter((peer) =>
      peer !== sourcePeer && peer.link.state === "established"
      && (isTree(peer) || this.cfg.routingMode === "reply_learned")
      && peerNodeKey(peer) !== originHex && frameCapacity(peer) >= request.minMtu,
    );
    if (request.minMtu > 0) {
      return candidates.filter((peer) => !peer.clientOnly || peerNodeKey(peer) === targetHex)
        .slice(0, MAX_REPLY_LEARNED_LOOKUP_PEERS);
    }
    const treeScope = this.cfg.routingMode === "reply_learned"
      ? { isTreePeer: isTree, strictTreeOnly: isTree(sourcePeer) }
      : undefined;
    return filterLookupPeersByBloom(candidates, request.target, targetHex, undefined, false, treeScope)
      .slice(0, MAX_REPLY_LEARNED_LOOKUP_PEERS);
  }

  private deferForward(
    sourcePeer: AdjacentPeer, request: LookupRequest, targetHex: string, nowMs: number,
  ): void {
    const ingressKey = peerNodeKey(sourcePeer);
    const dueMs = this.lookupForwardLimiter.nextSlotMs(ingressKey, targetHex, nowMs);
    if (dueMs === undefined) return;
    this.deferredLookupForwards.defer(targetHex, ingressKey, dueMs - nowMs, () => {
      if (!this.cfg.isStarted() || sourcePeer.link.state !== "established") return;
      void this.handleRequest(sourcePeer, request, false).catch((error) => {
        this.cfg.emitError(error as Error, "forward deferred LookupRequest");
      });
    });
  }

  private async resolveAndForward(
    targetHex: string, reverseKey: string, reverse: LookupReversePath, sourcePeer: AdjacentPeer,
  ): Promise<void> {
    try {
      await this.cfg.resolveRoute(reverse.request.target, targetHex);
    } catch {
      this.cfg.logger.debug("lookup target transport resolution failed", targetHex);
      return;
    }
    if (this.cfg.lookupReversePaths.get(reverseKey) !== reverse) return;
    const nextHop = this.cfg.nextHopFor(targetHex, sourcePeer, reverse.request.minMtu);
    if (!nextHop) return;
    const nextHopKey = peerNodeKey(nextHop);
    if (reverse.forwardedNextHops.has(nextHopKey)) return;
    reverse.forwardedNextHops.add(nextHopKey);
    try {
      await this.cfg.sendLinkMessage(nextHop, LinkMessageType.LookupRequest, encodeLookupRequestPayload(reverse.request));
      this.cfg.logger.debug("lookup request forwarded after transport resolution", targetHex);
    } catch (error) {
      reverse.forwardedNextHops.delete(nextHopKey);
      this.cfg.emitError(error as Error, "forward resolved LookupRequest");
    }
  }

  private async forwardResponse(sourcePeer: AdjacentPeer, response: LookupResponse): Promise<void> {
    this.cfg.assertNodeAllowed?.(response.target);
    const reverseKey = lookupReverseKey(response.requestId, response.target);
    const nowMs = performance.now();
    this.pruneReversePaths(nowMs);
    const reverse = this.cfg.lookupReversePaths.get(reverseKey);
    if (!reverse || reverse.peer === sourcePeer || !reverse.forwardedNextHops.has(peerNodeKey(sourcePeer))) {
      this.cfg.logger.debug("lookup response not forwarded", nodeAddrToHex(response.target));
      return;
    }
    if (!bytesEqual(response.targetCoords[0]!, response.target)) {
      this.cfg.logger.warn("forwarded lookup response coordinates do not start at target", nodeAddrToHex(response.target));
      return;
    }
    const nextMtu = Math.min(response.pathMtu, frameCapacity(sourcePeer), frameCapacity(reverse.peer));
    if (nextMtu < reverse.request.minMtu) return;
    const localRoot = this.cfg.routingMode === "tree" ? this.cfg.treeRoot?.() : undefined;
    if (!localRoot || bytesEqual(response.targetCoords.at(-1)!, localRoot)) {
      this.cfg.cacheCoordinates(response.target, response.targetCoords);
    }
    this.cfg.learnReverseRoute(nodeAddrToHex(response.target), sourcePeer, Math.min(response.pathMtu, frameCapacity(sourcePeer)), nowMs);
    this.cfg.lookupReversePaths.delete(reverseKey);
    response.pathMtu = nextMtu;
    await this.cfg.sendLinkMessage(reverse.peer, LinkMessageType.LookupResponse, encodeLookupResponsePayload(response));
    this.cfg.logger.debug("lookup response forwarded", nodeAddrToHex(response.target),
      reverse.peer.remoteAddr.transport, reverse.peer.remoteAddr.addr);
  }

  private handleOriginResponse(sourcePeer: AdjacentPeer, response: LookupResponse): boolean {
    const pending = this.cfg.originLookups.findRequest(response.requestId);
    if (!pending) return false;
    if (nodeAddrToHex(response.target) !== pending.targetHex) return true;
    const sourcePathMtu = Math.min(response.pathMtu, frameCapacity(sourcePeer));
    if (sourcePathMtu < pending.minMtu) return true;
    if (pending.targetPubkey) {
      const proofDigest = sha256(lookupResponseProofBytes(response.requestId, response.target, response.targetCoords));
      if (!verifySchnorr(response.proof, proofDigest, pending.targetPubkey.subarray(1))) {
        this.cfg.logger.warn("lookup response proof verification failed", pending.targetHex);
        return true;
      }
    }
    if (!bytesEqual(response.targetCoords[0]!, response.target)) {
      this.cfg.logger.warn("lookup response coordinates do not start at target", pending.targetHex);
      return true;
    }
    const localRoot = this.cfg.routingMode === "tree" ? this.cfg.treeRoot?.() : undefined;
    if (localRoot && peerNodeKey(sourcePeer) !== pending.targetHex
      && !bytesEqual(response.targetCoords.at(-1)!, localRoot)) {
      this.cfg.logger.debug("ignoring foreign-root lookup response", pending.targetHex);
      return true;
    }
    this.cfg.cacheCoordinates(response.target, response.targetCoords);
    this.cfg.learnReverseRoute(pending.targetHex, sourcePeer, sourcePathMtu);
    this.lookupBackoff.recordSuccess(pending.targetHex);
    this.cfg.originLookups.complete(pending, peerNodeKey(sourcePeer));
    this.cfg.logger.debug("lookup response accepted", pending.targetHex);
    return true;
  }

  private originLookupPeers(excludedPeer?: AdjacentPeer, minMtu = 0): AdjacentPeer[] {
    const defaultPeer = this.cfg.defaultRoute ? this.cfg.getPeerByPubkey(this.cfg.defaultRoute) : undefined;
    return [...this.cfg.getPeers()].filter((peer) => {
      if (peer === excludedPeer || peer.link.state !== "established" || frameCapacity(peer) < minMtu) return false;
      if (this.cfg.routingMode === "reply_learned") return true;
      return peer === defaultPeer || this.cfg.isTreePeer(peerNodeAddr(peer), peerNodeKey(peer));
    });
  }

  private async retryOriginLookup(
    pending: PendingOriginLookup,
    request: Omit<LookupRequest, "requestId">,
    excludedPeer?: AdjacentPeer,
  ): Promise<void> {
    let attempt = 0;
    await this.cfg.originLookups.retry(pending, async () => {
      const encoded = encodeLookupRequestPayload({ ...request, requestId: pending.requestId });
      const candidates = this.originLookupPeers(excludedPeer, pending.minMtu);
      const defaultPeer = this.cfg.defaultRoute ? this.cfg.getPeerByPubkey(this.cfg.defaultRoute) : undefined;
      const treeScope = this.cfg.routingMode === "reply_learned"
        ? { isTreePeer: (peer: AdjacentPeer) => this.cfg.isTreePeer(peerNodeAddr(peer), peerNodeKey(peer)), strictTreeOnly: false }
        : undefined;
      const filtered = attempt < 2 && pending.minMtu === 0
        ? filterLookupPeersByBloom(candidates, request.target, pending.targetHex, defaultPeer, true, treeScope)
        : candidates.filter((peer) => !peer.clientOnly || peerNodeKey(peer) === pending.targetHex);
      attempt += 1;
      await Promise.allSettled(
        filtered.slice(0, MAX_REPLY_LEARNED_LOOKUP_PEERS).map(
          (peer) => this.cfg.sendLinkMessage(peer, LinkMessageType.LookupRequest, encoded),
        ),
      );
    });
  }

  private pruneReversePaths(nowMs: number): void {
    for (const [key, reverse] of this.cfg.lookupReversePaths) {
      if (reverse.expiresAtMs <= nowMs) this.cfg.lookupReversePaths.delete(key);
    }
  }
}

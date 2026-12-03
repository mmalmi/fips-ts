import { BloomAggregate, BloomFilter, type BloomExclusion } from "../bloom/index.js";
import type { FmpLink } from "../fmp/link.js";
import type { FipsIdentity } from "../identity/index.js";
import type { NodeAddr } from "../nodeaddr/index.js";
import {
  buildFilterAnnounce,
  decodeFilterAnnouncePayload,
  encodeFilterAnnouncePayload,
} from "../protocol/filter.js";
import { LinkMessageType } from "../protocol/link.js";
import { noopLogger, type Logger } from "../transport/types.js";

import { peerNodeAddr, peerNodeKey, type AdjacentPeer } from "./PeerState.js";

interface BloomRoutingConfig {
  identity: FipsIdentity;
  forwarding: boolean;
  strictClient?: boolean;
  logger: Logger;
  getPeers: () => Iterable<AdjacentPeer>;
  isTreePeer: (nodeAddr: NodeAddr, nodeHex?: string) => boolean;
  sendLinkMessage: (
    peer: AdjacentPeer,
    msgType: number,
    payload: Uint8Array,
  ) => Promise<void>;
  emitError: (error: Error, where: string) => void;
}

// Match native FIPS's default antipoison cap. Legitimate aggregated seed filters
// can exceed the former 5% limit well before reaching the fixed filter's ceiling.
const MAX_INBOUND_FILTER_FPR = 0.20;
// Coalesce rapid cascading Bloom updates into a 50 ms trailing flush while
// allowing an initial two-update burst on fresh/idle links (0 ms small-mesh latency).
const BLOOM_DEBOUNCE_MS = 50;

interface PeerDebounce {
  lastSendMs: number;
  burstUsed: boolean;
}

export class BloomRouting {
  private sequence = 0n;
  private readonly debugEnabled: boolean;
  private readonly selfFilter: BloomFilter;
  private pendingBroadcast?: { promise: Promise<void>; excluded?: AdjacentPeer; all: boolean };
  private peerDebounce = new WeakMap<FmpLink, PeerDebounce>();
  private readonly deferredPeers = new Set<AdjacentPeer>();
  private flushTimer?: ReturnType<typeof setTimeout>;
  private flushDueMs = Infinity;

  constructor(private readonly cfg: BloomRoutingConfig) {
    this.debugEnabled = cfg.logger !== noopLogger;
    this.selfFilter = BloomFilter.empty();
    this.selfFilter.insertBytes(cfg.identity.nodeAddr);
  }

  stop(): void {
    this.pendingBroadcast = undefined;
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    this.flushDueMs = Infinity;
    this.deferredPeers.clear();
    this.peerDebounce = new WeakMap();
  }

  schedule(peer: AdjacentPeer): void {
    setTimeout(() => {
      if (this.deferredPeers.has(peer) || !this.shouldAnnounceTo(peer)) return;
      void this.send(peer).catch((error) => {
        peer.filterAnnounced = false;
        this.cfg.emitError(error as Error, "send FilterAnnounce");
      });
    }, 0);
  }

  sendAll(excludedPeer?: AdjacentPeer): Promise<void> {
    if (this.cfg.strictClient) return Promise.resolve();
    if (this.pendingBroadcast) {
      if (!excludedPeer || this.pendingBroadcast.excluded !== excludedPeer) {
        this.pendingBroadcast.all = true;
        this.pendingBroadcast.excluded = undefined;
      }
      return this.pendingBroadcast.promise;
    }
    const state = {
      excluded: excludedPeer,
      all: !excludedPeer,
      promise: undefined as unknown as Promise<void>,
    };
    state.promise = Promise.resolve().then(async () => {
      if (this.pendingBroadcast === state) this.pendingBroadcast = undefined;
      const skip = state.all ? undefined : state.excluded;
      const peers = [...this.cfg.getPeers()].filter(
        (peer) => peer !== skip && peer.link.state === "established" && this.shouldAnnounceTo(peer),
      );
      await this.dispatchPeers(peers);
    });
    this.pendingBroadcast = state;
    return state.promise;
  }

  async handle(peer: AdjacentPeer, payload: Uint8Array): Promise<void> {
    const announce = decodeFilterAnnouncePayload(payload);
    if (announce.filter.hashCount !== this.selfFilter.hashCount) {
      this.cfg.logger.warn(
        "filter announce rejected with unexpected hash count",
        peerNodeKey(peer),
        announce.filter.hashCount,
      );
      return;
    }
    if (announce.sequence <= (peer.inboundFilterSequence ?? 0n)) return;
    const ones = announce.filter.countOnes();
    const fpr = (ones / announce.filter.numBits) ** announce.filter.hashCount;
    if (fpr > MAX_INBOUND_FILTER_FPR) {
      this.cfg.logger.warn("filter announce rejected above FPR cap", peerNodeKey(peer));
      return;
    }

    const unchanged = peer.inboundFilter?.equals(announce.filter) ?? false;
    peer.inboundFilter = announce.filter;
    peer.inboundFilterSequence = announce.sequence;
    if (this.debugEnabled) {
      this.cfg.logger.debug("filter announce accepted", peerNodeKey(peer), "entries-bits", ones);
    }
    if (!unchanged && this.cfg.isTreePeer(peerNodeAddr(peer), peerNodeKey(peer))) await this.sendAll(peer);
  }

  private shouldAnnounceTo(peer: AdjacentPeer): boolean {
    return peer.clientOnly === true
      || peer.routingRoleSequence === undefined
      || this.cfg.isTreePeer(peerNodeAddr(peer), peerNodeKey(peer));
  }

  private async dispatchPeers(peers: AdjacentPeer[], flushing = false): Promise<void> {
    if (peers.length === 0) return;
    const nowMs = performance.now();
    const ready: AdjacentPeer[] = [];
    for (const peer of peers) {
      if (!flushing && this.deferredPeers.has(peer)) continue;
      const dueMs = this.nextAllowedMs(peer, nowMs);
      if (dueMs <= nowMs) {
        this.deferredPeers.delete(peer);
        ready.push(peer);
      } else {
        this.deferredPeers.add(peer);
        this.scheduleFlush(dueMs, nowMs);
      }
    }
    if (ready.length === 0) return;
    if (!this.cfg.forwarding) {
      await Promise.allSettled(ready.map((peer) => this.send(peer, this.selfFilter)));
      return;
    }
    const { aggregate, exclusions } = this.buildAggregate();
    let fullFilter: BloomFilter | undefined;
    await Promise.allSettled(ready.map((peer) => {
      const excluded = exclusions.get(peer);
      if (aggregate.matchesExcluding(excluded, peer.outboundFilter)) return Promise.resolve();
      const filter = excluded ? aggregate.forPeerExcluding(excluded) : (fullFilter ??= aggregate.toFilter());
      return this.send(peer, filter, true);
    }));
  }

  private nextAllowedMs(peer: AdjacentPeer, nowMs: number): number {
    const state = this.peerDebounce.get(peer.link);
    if (!state || !state.burstUsed) return nowMs;
    const dueMs = state.lastSendMs + BLOOM_DEBOUNCE_MS;
    return dueMs <= nowMs ? nowMs : dueMs;
  }

  private recordSend(peer: AdjacentPeer, nowMs: number): void {
    const state = this.peerDebounce.get(peer.link);
    if (!state || nowMs - state.lastSendMs >= BLOOM_DEBOUNCE_MS * 2) {
      this.peerDebounce.set(peer.link, { lastSendMs: nowMs, burstUsed: false });
    } else {
      state.lastSendMs = nowMs;
      state.burstUsed = true;
    }
  }

  private scheduleFlush(dueMs: number, nowMs: number): void {
    if (this.flushTimer && dueMs >= this.flushDueMs) return;
    if (this.flushTimer) clearTimeout(this.flushTimer);
    this.flushDueMs = dueMs;
    this.flushTimer = setTimeout(() => {
      this.flushTimer = undefined;
      this.flushDueMs = Infinity;
      void this.flushDeferred();
    }, Math.max(1, dueMs - nowMs));
  }

  private async flushDeferred(): Promise<void> {
    if (this.cfg.strictClient || this.deferredPeers.size === 0) return;
    const pending = [...this.deferredPeers];
    this.deferredPeers.clear();
    const active = pending.filter((peer) => peer.link.state === "established" && this.shouldAnnounceTo(peer));
    await this.dispatchPeers(active, true);
  }

  private async send(peer: AdjacentPeer, precomputed?: BloomFilter, verifiedChanged = false): Promise<void> {
    if (this.cfg.strictClient || peer.link.state !== "established") return;
    let filter = precomputed;
    if (!filter) {
      if (!this.cfg.forwarding) {
        filter = this.selfFilter;
      } else {
        const { aggregate, exclusions } = this.buildAggregate();
        const excluded = exclusions.get(peer);
        if (aggregate.matchesExcluding(excluded, peer.outboundFilter)) return;
        filter = excluded ? aggregate.forPeerExcluding(excluded) : aggregate.toFilter();
        verifiedChanged = true;
      }
    }
    if (!verifiedChanged && peer.outboundFilter?.equals(filter)) return;

    const previous = peer.outboundFilter;
    peer.outboundFilter = filter;
    this.sequence += 1n;
    const payload = encodeFilterAnnouncePayload(buildFilterAnnounce(filter, this.sequence));
    try {
      await this.cfg.sendLinkMessage(peer, LinkMessageType.FilterAnnounce, payload);
    } catch (error) {
      if (peer.outboundFilter === filter) peer.outboundFilter = previous;
      throw error;
    }
    this.recordSend(peer, performance.now());
    if (this.debugEnabled) {
      this.cfg.logger.debug("filter announce sent", peerNodeKey(peer), "entries-bits", filter.countOnes());
    }
  }

  private buildAggregate(): { aggregate: BloomAggregate; exclusions: Map<AdjacentPeer, BloomExclusion> } {
    const aggregate = new BloomAggregate(this.selfFilter);
    const exclusions = new Map<AdjacentPeer, BloomExclusion>();
    for (const peer of this.cfg.getPeers()) {
      if (peer.link.state !== "established") continue;
      if (peer.clientOnly) {
        exclusions.set(peer, aggregate.addBytes(peerNodeAddr(peer)));
      } else if (peer.inboundFilter && this.cfg.isTreePeer(peerNodeAddr(peer), peerNodeKey(peer))) {
        aggregate.addFilter(peer.inboundFilter);
        exclusions.set(peer, peer.inboundFilter);
      }
    }
    return { aggregate, exclusions };
  }
}

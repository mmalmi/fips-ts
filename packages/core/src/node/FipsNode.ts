import { randomBytes } from "@noble/hashes/utils";

import { readU32le } from "../codec/binary.js";
import { bytesEqual, fromHex, toHex } from "../codec/hex.js";
import { FmpLink } from "../fmp/link.js";
import type { FipsIdentity } from "../identity/index.js";
import { deriveNodeAddr, nodeAddrToHex } from "../nodeaddr/index.js";
import { DisconnectReason, LinkMessageType, parseSessionDatagramPayload } from "../protocol/link.js";
import { decodeLookupRequest } from "../protocol/discovery.js";
import {
  noopLogger,
  type Logger,
  type Transport,
  type TransportAddress,
  type TransportConnectionStateEvent,
  transportAddressKey,
} from "../transport/types.js";

import type {
  DatagramEvent,
  EndpointDataEvent,
  ErrorEvent,
  FipsEventName,
  FipsEventMap,
  FipsNodeConfig,
  FipsServiceHandler,
  PeerEvent,
  RandomSource,
  SessionEvent,
} from "./types.js";
import type { SourcePath } from "./SourcePaths.js";
import { FipsRouting } from "./FipsRouting.js";
import {
  FmpTransportPacketProcessor,
} from "./FmpTransportPacketProcessor.js";
import { FspSessionManager } from "./FspSessionManager.js";
import {
  peerEvent,
  peerNodeAddr,
  peerNodeKey,
  FMP_HANDSHAKE_TIMEOUT_MS,
  pruneDrainingResponderLinks,
  sameCompressedIdentity,
  type AdjacentPeer,
} from "./PeerState.js";
import { discoveryPublicKey } from "./routingHelpers.js";
import { PeerAdmission } from "./PeerAdmission.js";

const defaultRandom: RandomSource = { bytes: (n) => randomBytes(n) };
const FMP_HANDSHAKE_RESEND_MS = 1_000;
const FMP_HEARTBEAT_INTERVAL_MS = 5_000;
const FMP_LINK_DEAD_TIMEOUT_MS = 30_000;

export class FipsNode {
  readonly identity: FipsIdentity;
  readonly forwarding: boolean;
  private readonly routingMode: "tree" | "reply_learned";
  private readonly transports: Transport[];
  private readonly random: RandomSource;
  private readonly startupEpoch: Uint8Array;
  private nextFmpSessionIdx: number;
  private readonly logger: Logger;
  private readonly defaultRoute?: string;
  private readonly heartbeatIntervalMs: number;

  private peers = new Map<string, AdjacentPeer>();  // by transportAddressKey
  private peersByPubkey = new Map<string, AdjacentPeer>(); // by pubkey hex
  private peersByNodeAddr = new Map<string, AdjacentPeer>(); // by NodeAddr hex
  private pendingPeerConnects = new Map<string, Promise<void>>(); // by transportAddressKey
  private listeners = new Map<FipsEventName, Set<(event: unknown) => void>>();
  private discoveryTasks = new Set<Promise<void>>();
  private discoveryConnectTasks = new Set<Promise<void>>();
  private discoveryGeneration = 0;
  private heartbeatTimer?: ReturnType<typeof setInterval>;
  private readonly routing: FipsRouting;
  private readonly sessionManager: FspSessionManager;
  private readonly packetProcessor: FmpTransportPacketProcessor;
  private started = false;
  private desiredRunning = false;
  private hasStarted = false;
  private needsTransportCleanup = false;
  private admission: PeerAdmission;
  private admissionUpdating = false;
  private admissionUpdate: Promise<void> = Promise.resolve();
  private startTask?: Promise<void>;
  private stopTask?: Promise<Error[]>;
  private readonly pendingSends = new Set<Promise<void>>();

  constructor(cfg: FipsNodeConfig) {
    this.identity = cfg.identity;
    this.admission = new PeerAdmission(cfg.blockedPeerPubkeys);
    this.transports = expandCompanionTransports(cfg.transports);
    this.forwarding = cfg.forwarding ?? false;
    if (cfg.strictClient && this.forwarding) throw new Error("strictClient cannot forward traffic");
    this.routingMode = cfg.strictClient ? "reply_learned" : cfg.routingMode ?? "tree";
    this.defaultRoute = cfg.defaultRoute?.toLowerCase();
    if (this.defaultRoute && !/^(02|03)[0-9a-f]{64}$/.test(this.defaultRoute)) {
      throw new Error("defaultRoute must be a 33-byte compressed pubkey hex");
    }
    this.random = cfg.random ?? defaultRandom;
    this.startupEpoch = this.random.bytes(8);
    if (this.startupEpoch.length !== 8) {
      throw new Error("FIPS random source returned a bad startup epoch");
    }
    this.nextFmpSessionIdx = readU32le(this.startupEpoch, 0) || 1;
    this.logger = cfg.logger ?? noopLogger;
    this.heartbeatIntervalMs = cfg.heartbeatIntervalMs ?? FMP_HEARTBEAT_INTERVAL_MS;
    if (!Number.isSafeInteger(this.heartbeatIntervalMs) || this.heartbeatIntervalMs <= 0) {
      throw new Error("heartbeatIntervalMs must be a positive safe integer");
    }
    this.routing = new FipsRouting({
      identity: this.identity,
      forwarding: this.forwarding,
      sharing: cfg.sharing,
      strictClient: cfg.strictClient,
      assertNodeAllowed: (nodeAddr) => this.admission.assertNode(nodeAddr),
      routingMode: this.routingMode,
      adaptiveMultipath: cfg.adaptiveMultipath,
      defaultRoute: this.defaultRoute,
      transports: this.transports,
      logger: this.logger,
      randomBytes: (length) => this.random.bytes(length),
      getPeers: () => this.peers.values(),
      getPeerByPubkey: (pubkeyHex) => this.peersByPubkey.get(pubkeyHex),
      getPeerByNodeAddr: (nodeAddrHex) => this.peersByNodeAddr.get(nodeAddrHex),
      sendLinkMessage: (peer, msgType, payload) =>
        this.sendLinkMessage(peer, msgType, payload),
      connectKnownPeer: (transport, remoteAddr, remotePubkey) =>
        this.connectKnownPeer(transport, remoteAddr, remotePubkey),
      handleLocalSession: (peer, srcNodeAddr, payload) =>
        this.sessionManager.handleFromPeerChecked(peer, srcNodeAddr, payload),
      emitError: (error, where) => this.emit("error", { err: error, where }),
      onPeerDisconnect: (peer, reason) => {
        this.logger.info("FMP peer disconnected", peer.pubkeyHex, reason);
        this.packetProcessor.recordDisconnectedEpoch(peer.pubkeyHex, peer.link.remoteEpoch);
        if (reason === DisconnectReason.Shutdown || reason === DisconnectReason.Restart) {
          this.sessionManager.closePeerSessions(peer.pubkeyHex);
        }
        this.closeSilentPeer(peer);
      },
      isStarted: () => this.started,
    });
    this.sessionManager = new FspSessionManager({
      identity: this.identity,
      random: this.random,
      localEpoch: this.startupEpoch,
      logger: this.logger,
      routing: this.routing,
      strictClient: cfg.strictClient,
      getPeerByNodeAddr: (nodeAddrHex) => this.peersByNodeAddr.get(nodeAddrHex),
      assertPeerAllowed: (pubkey) => this.admission.assertPeer(pubkey),
      assertNodeAllowed: (nodeAddr) => this.admission.assertNode(nodeAddr),
      emitDatagram: (event) => this.emit("datagram", event),
      emitEndpointData: (event) => this.emit("endpointData", event),
      handleLinkNegotiation: async (remotePubkeyHex, message) => {
        const transport = this.transports.find(
          (candidate) => candidate.type === message.linkType && candidate.handleLinkNegotiation,
        );
        if (!transport?.handleLinkNegotiation) {
          this.logger.debug("ignored link negotiation for disabled adapter", message.linkType);
          return;
        }
        await transport.handleLinkNegotiation(remotePubkeyHex, message);
      },
      emitSession: (event) => {
        if (event.state === "established") {
          const sessionNodeHex = sessionEventNodeHex(event.remotePubkey);
          if (sessionNodeHex) this.routing.noteSessionEstablished(sessionNodeHex);
          for (const transport of this.transports) {
            try {
              if (event.restarted) transport.handleSessionEstablished?.(event.remotePubkey, true);
              else transport.handleSessionEstablished?.(event.remotePubkey);
            } catch (err) {
              this.emit("error", { err: err as Error, where: "transport.handleSessionEstablished" });
            }
          }
        }
        this.emit("session", event);
      },
    });
    this.packetProcessor = new FmpTransportPacketProcessor({
      identity: this.identity,
      startupEpoch: this.startupEpoch,
      nextSessionIdx: () => this.allocateFmpSessionIdx(),
      randomBytes: (length) => this.random.bytes(length),
      logger: this.logger,
      peers: this.peers,
      peersByPubkey: this.peersByPubkey,
      peersByNodeAddr: this.peersByNodeAddr,
      routing: this.routing,
      sessionManager: this.sessionManager,
      assertPeerAllowed: (pubkey) => this.admission.assertPeer(pubkey),
      emitError: (error, where) => this.emit("error", { err: error, where }),
      emitPeer: (event) => this.emit("peer", event),
      removePeerPath: (peer) => {
        const key = transportAddressKey(peer.remoteAddr);
        if (this.peers.get(key) === peer) this.removePeerPath(key, peer, true);
      },
      handlePeerRestart: (remotePubkeyHex, preserveTransport) => {
        for (const transport of this.transports) {
          if (transport === preserveTransport || !transport.handlePeerRestart) continue;
          void transport.handlePeerRestart(remotePubkeyHex).catch((error) => {
            this.emit("error", { err: error, where: "transport.handlePeerRestart" });
          });
        }
      },
    });
    for (const s of cfg.services ?? []) {
      this.sessionManager.registerService(s.port, s.handler);
    }
  }

  async start(): Promise<void> {
    this.desiredRunning = true;
    await this.stopTask;
    if (this.admissionUpdating) await this.admissionUpdate;
    if (this.desiredRunning) await this.startNode();
  }

  private startNode(): Promise<void> {
    if (this.startTask) return this.startTask;
    const task = this.startTransports();
    this.startTask = task;
    void task.finally(() => { if (this.startTask === task) this.startTask = undefined; }).catch(() => {});
    return task;
  }

  private async startTransports(): Promise<void> {
    if (this.started) return;
    if (this.hasStarted) {
      // Retained services restart with fresh link/session keys. Authenticate a
      // new epoch so surviving remote sessions cannot mistake this for rekey.
      const epoch = new DataView(this.startupEpoch.buffer, this.startupEpoch.byteOffset, 8);
      epoch.setBigUint64(0, epoch.getBigUint64(0, true) + 1n, true);
      this.sessionManager.resetLocalEpoch();
    }
    this.needsTransportCleanup = true;
    const generation = ++this.discoveryGeneration;
    const current = () => generation === this.discoveryGeneration;
    const startedTransports: Transport[] = [];
    try {
      for (const t of this.transports) {
        startedTransports.push(t);
        await t.start({
          localIdentity: this.identity,
          onPacket: (packet) => { if (current()) this.packetProcessor.process(t, packet); },
          onConnectionState: (e) => { if (current()) this.onTransportConn(t, e); },
          allowPeer: (pubkey) => current() && this.admission.allows(pubkey),
          isLinked: () => current() && this.hasEstablishedPeer(),
          connectTransport: async (addr) => {
            if (!current()) throw new Error("FIPS transport was stopped");
            await this.connect(addr);
          },
          sendLinkNegotiation: async (remotePubkeyHex, message) => {
            if (!current()) throw new Error("FIPS transport was stopped");
            await this.trackSend(this.sessionManager.sendLinkNegotiation(remotePubkeyHex, message));
          },
          logger: this.logger,
        });
        if (!current() || !this.desiredRunning) throw new Error("FIPS node start cancelled");
      }
    } catch (err) {
      this.discoveryGeneration++;
      let closed = true;
      for (const t of startedTransports.reverse()) {
        try {
          await t.stop();
        } catch {
          closed = false;
          // Preserve the original start failure.
        }
      }
      this.needsTransportCleanup = !closed;
      throw err;
    }
    this.started = true;
    this.hasStarted = true;
    this.sessionManager.start();
    this.heartbeatTimer = setInterval(() => {
      void this.sendHeartbeats();
    }, this.heartbeatIntervalMs);
    for (const transport of this.transports) {
      if (!transport.discover) continue;
      const task = this.consumeDiscovery(transport, generation);
      this.discoveryTasks.add(task);
      void task.finally(() => this.discoveryTasks.delete(task));
    }
  }

  async stop(): Promise<void> {
    this.desiredRunning = false;
    await this.stopNode();
    await this.admissionUpdate.catch(() => {});
  }

  private stopNode(): Promise<Error[]> {
    if (this.stopTask) return this.stopTask;
    const task = this.stopTransports();
    this.stopTask = task;
    void task.finally(() => { if (this.stopTask === task) this.stopTask = undefined; }).catch(() => {});
    return task;
  }

  private async stopTransports(): Promise<Error[]> {
    const failures: Error[] = [];
    if (!this.needsTransportCleanup && !this.started && !this.startTask) return failures;
    this.started = false;
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = undefined;
    this.discoveryGeneration++;
    this.packetProcessor.clear();
    this.routing.stop();
    this.sessionManager.stop();
    // Authenticate a graceful departure before rotating the startup epoch.
    // Otherwise a UDP router correctly treats the fresh Msg1 as a possible
    // replay against a still-live carrier until its restart grace expires.
    const departures = [...this.peers.values()]
      .filter(peer => peer.link.state === "established" && this.admission.allows(peer.pubkey))
      .map(peer => this.sendLinkMessage(peer, LinkMessageType.Disconnect,
        new Uint8Array([this.desiredRunning ? DisconnectReason.Restart : DisconnectReason.Shutdown])));
    if (departures.length) {
      let timeout: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([Promise.allSettled(departures),
          new Promise<void>(resolve => { timeout = setTimeout(resolve, 100); })]);
      } finally { clearTimeout(timeout); }
    }
    for (const peer of this.peers.values()) {
      peer.outgoingHandshake?.reject(new Error("FIPS node stopped"));
      peer.link.close();
      peer.pendingResponderLink?.close();
      for (const draining of peer.drainingResponderLinks?.values() ?? []) {
        draining.link.close();
      }
    }
    for (const t of this.transports) {
      try {
        await t.stop();
      } catch (err) {
        failures.push(err instanceof Error ? err : new Error(String(err)));
        this.emit("error", { err: err as Error, where: "transport.stop" });
      }
    }
    await Promise.allSettled([...this.discoveryTasks]);
    this.discoveryTasks.clear();
    await Promise.allSettled([...this.discoveryConnectTasks]);
    this.discoveryConnectTasks.clear();
    await Promise.allSettled([...this.pendingPeerConnects.values(), ...this.pendingSends, ...(this.startTask ? [this.startTask] : [])]);
    this.peers.clear();
    this.peersByPubkey.clear();
    this.peersByNodeAddr.clear();
    this.pendingPeerConnects.clear();
    this.needsTransportCleanup = failures.length > 0;
    return failures;
  }

  /**
   * Revoke immediately, then drain/reset the reader's connections before acknowledging.
   * Service registrations/listeners survive; identical sets do not reset anything.
   * stop() during the reset prevents restart. A failed closure rejects the barrier.
   */
  setBlockedPeerPubkeys(keys: readonly string[]): Promise<void> {
    const next = new PeerAdmission(keys);
    if (this.admission.equals(next)) return this.admissionUpdate;
    this.admission = next;
    this.admissionUpdating = true;
    this.discoveryGeneration++;
    const update = this.admissionUpdate.catch(() => {}).then(async () => {
      const failures = await this.stopNode();
      if (failures.length) throw new AggregateError(failures, `FIPS revocation failed: ${failures.map(e => e.message).join("; ")}`);
      if (this.desiredRunning) await this.startNode();
    }).finally(() => {
      if (this.admissionUpdate === update) this.admissionUpdating = false;
    });
    this.admissionUpdate = update;
    return update;
  }

  private async trackSend(task: Promise<void>): Promise<void> {
    this.pendingSends.add(task);
    try {
      await task;
    } finally {
      this.pendingSends.delete(task);
    }
  }

  private async consumeDiscovery(
    transport: Transport,
    generation: number,
  ): Promise<void> {
    try {
      for await (const discovered of transport.discover!()) {
        if (!this.started || generation !== this.discoveryGeneration) return;
        const task = this.connectDiscoveredPeer(transport, discovered, generation);
        this.discoveryConnectTasks.add(task);
        void task.finally(() => this.discoveryConnectTasks.delete(task));
      }
    } catch (err) {
      if (this.started && generation === this.discoveryGeneration) {
        this.emit("error", { err: err as Error, where: "transport.discover" });
      }
    }
  }

  private async connectDiscoveredPeer(
    transport: Transport,
    discovered: { publicKey?: Uint8Array; remoteAddr: TransportAddress },
    generation: number,
  ): Promise<void> {
    try {
      const remotePubkey = discoveryPublicKey(discovered);
      if (bytesEqual(remotePubkey.subarray(1), this.identity.xOnlyPubkey)) return;
      await this.connectKnownPeer(transport, discovered.remoteAddr, remotePubkey);
    } catch (err) {
      if (!this.started || generation !== this.discoveryGeneration) return;
      this.emit("error", { err: err as Error, where: "transport.discover" });
      this.logger.warn("transport discovery connect failed", transport.type, err);
    }
  }

  registerService(port: number, handler: FipsServiceHandler): () => void {
    return this.sessionManager.registerService(port, handler);
  }

  /**
   * Connect to an adjacent peer over a chosen transport. The address's `addr`
   * must be the remote node's 33-byte compressed pubkey in hex.
   */
  async connect(addr: TransportAddress): Promise<void> {
    if (this.admissionUpdating) throw new Error("FIPS peer policy is updating");
    const transport = this.transports.find((t) => t.type === addr.transport);
    if (!transport) throw new Error(`no transport registered for ${addr.transport}`);
    if (addr.addr.length !== 66) {
      throw new Error("transport addr must be 33-byte compressed pubkey hex");
    }
    const remotePubkey = fromHex(addr.addr);
    await this.connectKnownPeer(transport, addr, remotePubkey);
  }

  private async connectKnownPeer(
    transport: Transport,
    addr: TransportAddress,
    remotePubkey: Uint8Array,
  ): Promise<void> {
    this.admission.assertPeer(remotePubkey);
    if (remotePubkey.length !== 33 || (remotePubkey[0] !== 0x02 && remotePubkey[0] !== 0x03)) {
      throw new Error("remote pubkey must be 33-byte compressed secp256k1 key");
    }
    const key = transportAddressKey(addr);
    const pendingConnect = this.pendingPeerConnects.get(key);
    if (pendingConnect) {
      await pendingConnect;
      return;
    }
    if (this.peers.get(key)?.link.state === "established") return;
    const connectPromise = this.connectAdjacentPeer(transport, addr, remotePubkey, key);
    this.pendingPeerConnects.set(key, connectPromise);
    try {
      await connectPromise;
    } finally {
      if (this.pendingPeerConnects.get(key) === connectPromise) {
        this.pendingPeerConnects.delete(key);
      }
    }
  }

  private async connectAdjacentPeer(
    transport: Transport,
    addr: TransportAddress,
    remotePubkey: Uint8Array,
    key: string,
  ): Promise<void> {
    const generation = this.discoveryGeneration;
    this.logger.debug("fips connect transport start", addr.transport, addr.addr);
    await transport.connect(addr);
    this.admission.assertPeer(remotePubkey);
    if (generation !== this.discoveryGeneration) throw new Error("FIPS connection was revoked");
    this.logger.debug("fips connect transport ready", addr.transport, addr.addr);
    const concurrentlyEstablished = this.peers.get(key);
    if (concurrentlyEstablished?.link.state === "established") return;
    if (concurrentlyEstablished) {
      this.packetProcessor.discardPendingResponder(concurrentlyEstablished);
      concurrentlyEstablished.link.close();
    }
    const link = new FmpLink({
      identity: this.identity,
      remotePubkey,
      role: "initiator",
      sessionIdx: this.allocateFmpSessionIdx(),
      localEpoch: this.startupEpoch,
    });
    const peer: AdjacentPeer = {
      pubkey: remotePubkey,
      pubkeyHex: toHex(remotePubkey),
      remoteAddr: addr,
      transport,
      link,
    };
    this.peers.set(key, peer);

    const handshakeDone = new Promise<void>((resolve, reject) => {
      peer.outgoingHandshake = { resolve, reject };
    });
    let resendTimer: ReturnType<typeof setInterval> | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let connected = false;
    try {
      const msg1 = link.buildMsg1((n) => this.random.bytes(n));
      const sendMsg1 = async (resend: boolean): Promise<void> => {
        this.admission.assertPeer(remotePubkey);
        if (generation !== this.discoveryGeneration) throw new Error("FIPS connection was revoked");
        await transport.send(addr, msg1.packet);
        this.logger.debug(
          resend ? "fips msg1 resent" : "fips msg1 sent",
          addr.transport,
          addr.addr,
          msg1.packet.length,
        );
      };
      await sendMsg1(false);
      resendTimer = setInterval(() => {
        if (!peer.outgoingHandshake) return;
        void sendMsg1(true).catch((err) => {
          this.emit("error", { err: err as Error, where: "resend Msg1" });
        });
      }, FMP_HANDSHAKE_RESEND_MS);
      timer = setTimeout(() => {
        this.logger.warn("fips handshake timeout", addr.transport, addr.addr);
        peer.outgoingHandshake?.reject(new Error("FMP handshake timeout"));
      }, FMP_HANDSHAKE_TIMEOUT_MS);
      await handshakeDone;
      connected = true;
    } finally {
      clearTimeout(timer);
      clearInterval(resendTimer);
      peer.outgoingHandshake = undefined;
      if (!connected && this.peers.get(key) === peer) {
        peer.link.close();
        this.packetProcessor.discardPendingResponder(peer);
        this.removePeerPath(key, peer, false);
      }
    }
  }

  private allocateFmpSessionIdx(): number {
    const value = this.nextFmpSessionIdx;
    this.nextFmpSessionIdx = (value + 1) >>> 0 || 1;
    return value;
  }

  /** Bind local application traffic to two to four permitted first hops.
   * Setup and transit routing are unchanged. Delivery may reorder. An empty
   * array restores native routing. Bindings are cleared on stop. */
  setSourcePaths(destination: string, paths: readonly SourcePath[]): void {
    const target = sessionEventNodeHex(destination);
    if (!target || paths.length > 4) throw new RangeError("invalid destination or path count");
    this.routing.setSourcePaths(target, paths.map(path => {
      const nextHop = sessionEventNodeHex(path.nextHop);
      if (!nextHop) throw new RangeError("invalid first hop");
      return { ...path, nextHop };
    }));
  }

  /** Send a service datagram to a target identity (adjacent or routable). */
  sendDatagram(args: {
    dst: string; // remote pubkey hex
    srcPort?: number;
    dstPort: number;
    payload: Uint8Array;
  }): Promise<void> {
    if (this.admissionUpdating) return Promise.reject(new Error("FIPS peer policy is updating"));
    return this.trackSend(this.sessionManager.sendDatagram(args));
  }

  /** Send app-owned endpoint bytes to a target identity without service ports. */
  sendEndpointData(args: {
    dst: string; // remote pubkey hex
    payload: Uint8Array;
  }): Promise<void> {
    if (this.admissionUpdating) return Promise.reject(new Error("FIPS peer policy is updating"));
    return this.trackSend(this.sessionManager.sendEndpointData(args));
  }

  on<K extends FipsEventName>(event: K, cb: (data: FipsEventMap[K]) => void): () => void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    const listener = cb as (data: unknown) => void;
    set.add(listener);
    return () => set!.delete(listener);
  }

  private emit(event: "peer", data: PeerEvent): void;
  private emit(event: "datagram", data: DatagramEvent): void;
  private emit(event: "endpointData", data: EndpointDataEvent): void;
  private emit(event: "session", data: SessionEvent): void;
  private emit(event: "error", data: ErrorEvent): void;
  private emit(event: FipsEventName, data: unknown): void {
    const set = this.listeners.get(event);
    if (!set) return;
    for (const cb of set) {
      try {
        cb(data);
      } catch (err) {
        this.logger.warn("listener threw", err);
      }
    }
  }

  private onTransportConn(
    _transport: Transport,
    e: TransportConnectionStateEvent,
  ): void {
    if (e.state === "disconnected" || e.state === "failed") {
      const key = transportAddressKey(e.remoteAddr);
      const peer = this.peers.get(key);
      if (peer) {
        const wasConnected = peer.link.state === "established" && !peer.outgoingHandshake;
        peer.outgoingHandshake?.reject(new Error("FMP transport disconnected"));
        peer.link.close();
        this.packetProcessor.discardPendingResponder(peer);
        for (const draining of peer.drainingResponderLinks?.values() ?? []) {
          draining.link.close();
        }
        this.removePeerPath(key, peer, true);
        if (wasConnected) {
          this.emit("peer", peerEvent(peer, "disconnected"));
        }
      }
    }
  }

  private hasEstablishedPeer(): boolean {
    for (const peer of this.peers.values()) {
      if (peer.link.state === "established") return true;
    }
    return false;
  }

  private rememberPeer(peer: AdjacentPeer): void {
    if (peer.pubkey.length === 0 || !peer.pubkeyHex) return;
    this.peersByPubkey.set(peer.pubkeyHex, peer);
    this.peersByNodeAddr.set(peerNodeKey(peer), peer);
  }

  private removePeerPath(
    key: string,
    peer: AdjacentPeer,
    closeSessionWithoutAlternate: boolean,
  ): void {
    this.peers.delete(key);
    const alternates = [...this.peers.values()].filter((candidate) =>
      candidate !== peer
      && sameCompressedIdentity(candidate.pubkey, peer.pubkey)
      && (
        candidate.link.state === "established"
        || candidate.outgoingHandshake !== undefined
        || candidate.pendingResponderLink !== undefined
      )
    );
    const alternate = alternates.find((candidate) =>
      candidate.link.state === "established" && !candidate.outgoingHandshake
    );
    // Retarget every encoding of the removed identity. A pending alternate
    // keeps the session alive, but must not be indexed as a usable carrier yet.
    for (const [alias, indexed] of this.peersByPubkey) {
      if (indexed !== peer) continue;
      if (alternate) this.peersByPubkey.set(alias, alternate);
      else this.peersByPubkey.delete(alias);
    }
    if (alternate) {
      this.rememberPeer(alternate);
      this.routing.scheduleTreeAnnounce(alternate);
      return;
    }
    let nodeAddrHex: string | undefined;
    if (peer.pubkey.length > 0) {
      const peerAddr = peerNodeAddr(peer);
      nodeAddrHex = peerNodeKey(peer);
      if (this.peersByNodeAddr.get(nodeAddrHex) === peer) {
        this.peersByNodeAddr.delete(nodeAddrHex);
      }
      this.routing.removePeer(peerAddr);
    }
    // An FSP session belongs to the remote identity, not this direct carrier.
    // Retain its keys when authenticated routing can still reach that identity;
    // a new local session would disagree with the surviving peer's key epoch.
    if (closeSessionWithoutAlternate && alternates.length === 0
      && (!nodeAddrHex || !this.routing.hasUsableRoute(nodeAddrHex))) {
      this.sessionManager.closePeerSessions(peer.pubkeyHex);
    }
  }


  private sendLinkMessage(
    peer: AdjacentPeer,
    msgType: number,
    payload: Uint8Array,
  ): Promise<void> {
    if (this.admission.hasBlockedPeers) {
      this.admission.assertPeer(peer.pubkey);
      if (msgType === LinkMessageType.SessionDatagram) {
        const datagram = parseSessionDatagramPayload(payload);
        this.admission.assertNode(datagram.srcAddr);
        this.admission.assertNode(datagram.destAddr);
      } else if (msgType === LinkMessageType.LookupRequest) {
        const request = decodeLookupRequest(payload);
        this.admission.assertNode(request.target);
        this.admission.assertNode(request.origin);
      }
    }
    return peer.transport.send(peer.remoteAddr, peer.link.encryptOutgoing(payload, msgType));
  }

  private closeSilentPeer(peer: AdjacentPeer): void {
    const key = transportAddressKey(peer.remoteAddr);
    if (this.peers.get(key) !== peer) return;
    try {
      void peer.transport.close?.(peer.remoteAddr).catch(error => this.logger.debug("close silent carrier", error));
    } finally {
      // A transport may already have emitted disconnected or installed a replacement.
      if (this.peers.get(key) === peer) this.onTransportConn(peer.transport, { remoteAddr: peer.remoteAddr, state: "disconnected" });
    }
  }

  private async sendHeartbeats(): Promise<void> {
    await this.routing.refreshClientRole();
    const nowMs = performance.now();
    for (const peer of this.peers.values()) {
      pruneDrainingResponderLinks(peer, nowMs);
    }
    const deadTimeoutMs = Math.max(FMP_LINK_DEAD_TIMEOUT_MS, 6 * this.heartbeatIntervalMs);
    const peers = [...this.peers.values()].filter(peer => peer.link.state === "established");
    await Promise.allSettled(peers.map(async (peer) => {
      if (peer.lastAuthenticatedAtMs !== undefined && nowMs - peer.lastAuthenticatedAtMs >= deadTimeoutMs) {
        this.closeSilentPeer(peer);
        return;
      }
      this.admission.assertPeer(peer.pubkey);
      const frame = peer.link.encryptOutgoing(
        new Uint8Array(0),
        LinkMessageType.Heartbeat,
      );
      try {
        await peer.transport.send(peer.remoteAddr, frame);
      } catch (err) {
        this.emit("error", { err: err as Error, where: "send Heartbeat" });
      }
    }));
  }
}

function sessionEventNodeHex(remote: string): string | undefined {
  if (/^(02|03)[0-9a-fA-F]{64}$/.test(remote)) return nodeAddrToHex(deriveNodeAddr(fromHex(remote)));
  return /^[0-9a-fA-F]{32}$/.test(remote) ? remote.toLowerCase() : undefined;
}

function expandCompanionTransports(configured: Transport[]): Transport[] {
  const explicitTypes = new Set(configured.map((transport) => transport.type));
  const expanded: Transport[] = [];
  const addedTypes = new Set<string>();
  for (const transport of configured) {
    for (const companion of transport.companionTransports?.() ?? []) {
      if (explicitTypes.has(companion.type) || addedTypes.has(companion.type)) continue;
      expanded.push(companion);
      addedTypes.add(companion.type);
    }
    expanded.push(transport);
    addedTypes.add(transport.type);
  }
  return expanded;
}

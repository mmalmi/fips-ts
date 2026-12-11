import { bytesEqual, toHex } from "../codec/hex.js";
import { FmpLink, type FmpHandshakeResult } from "../fmp/link.js";
import { DirectFspTransportReassembler, isDirectFspTransportFragment } from "../fsp/directTransport.js";
import { isDirectFspEstablished } from "../fsp/wire.js";
import type { FipsIdentity } from "../identity/index.js";
import { compareNodeAddr, deriveNodeAddr, nodeAddrToHex } from "../nodeaddr/index.js";
import {
  decodeFmpMsg2,
  FMP_INNER_KEEPALIVE,
  FMP_PHASE_ESTABLISHED,
  FMP_PHASE_MSG1,
  FMP_PHASE_MSG2,
  parseFmpEstablished,
  peekFmpPhase,
} from "../fmp/wire.js";
import {
  noopLogger,
  putBounded,
  transportAddressKey,
  type Logger,
  type ReceivedTransportPacket,
  type Transport,
  type TransportAddress,
} from "../transport/types.js";

import type { FipsRouting } from "./FipsRouting.js";
import type { FspSessionManager } from "./FspSessionManager.js";
import {
  peerEvent,
  peerNodeAddr,
  peerNodeKey,
  pruneDrainingResponderLinks,
  sameCompressedIdentity,
  type AdjacentPeer,
} from "./PeerState.js";
import { PendingFmpResponders } from "./PendingFmpResponders.js";
import { RESOLVED_VOID } from "./routingHelpers.js";
import { LinkMessageType } from "../protocol/link.js";
import type { PeerEvent } from "./types.js";

const FMP_REPLACED_LINK_DRAIN_MS = 10_000;
const FMP_REMOTE_EPOCH_HISTORY_LIMIT = 8;
const MAX_REMOTE_EPOCH_PEERS = 1_024;
const EMPTY_BYTES = new Uint8Array(0);

interface FmpTransportPacketProcessorConfig {
  identity: FipsIdentity;
  startupEpoch: Uint8Array;
  nextSessionIdx: () => number;
  randomBytes: (length: number) => Uint8Array;
  logger: Logger;
  peers: Map<string, AdjacentPeer>;
  peersByPubkey: Map<string, AdjacentPeer>;
  peersByNodeAddr: Map<string, AdjacentPeer>;
  routing: FipsRouting;
  sessionManager: FspSessionManager;
  assertPeerAllowed?: (pubkey: Uint8Array) => void;
  emitError: (error: Error, where: string) => void;
  emitPeer: (event: PeerEvent) => void;
  removePeerPath: (peer: AdjacentPeer) => void;
  handlePeerRestart: (remotePubkeyHex: string, preserveTransport: Transport) => void;
}

interface AuthenticatedMsg1Context {
  peer: AdjacentPeer;
  result: FmpHandshakeResult;
  handshakeLink: FmpLink;
  peerEpochBeforeMsg1?: Uint8Array;
  transport: Transport;
  remoteAddr: TransportAddress;
  key: string;
  replacedHandshake?: AdjacentPeer["outgoingHandshake"];
  wasEstablished: boolean;
}

export class FmpTransportPacketProcessor {
  private readonly reassembler = new DirectFspTransportReassembler();
  private readonly remoteEpochHistory = new Map<string, string[]>();
  private readonly disconnectedRemoteEpochs = new Map<string, Uint8Array>();
  private readonly pendingLinkReports = new WeakSet<FmpLink>();
  private readonly pendingResponders: PendingFmpResponders;
  private readonly debugEnabled: boolean;

  constructor(private readonly cfg: FmpTransportPacketProcessorConfig) {
    this.pendingResponders = new PendingFmpResponders(cfg.removePeerPath);
    this.debugEnabled = cfg.logger !== noopLogger;
  }

  clear(): void {
    this.pendingResponders.clear();
    this.reassembler.clear();
    this.remoteEpochHistory.clear();
    this.disconnectedRemoteEpochs.clear();
  }

  recordDisconnectedEpoch(remotePubkeyHex: string, epoch: Uint8Array | undefined): void {
    const key = identityKey(remotePubkeyHex);
    if (!key || !epoch) return;
    putBounded(this.disconnectedRemoteEpochs, key, epoch.slice(), MAX_REMOTE_EPOCH_PEERS);
  }

  discardPendingResponder(peer: AdjacentPeer): void {
    this.pendingResponders.discard(peer);
  }

  process(transport: Transport, received: ReceivedTransportPacket): void {
    try {
      const key = transportAddressKey(received.remoteAddr);
      const peer = this.cfg.peers.get(key)
        ?? this.findXOnlyTransportPeer(transport, received.remoteAddr);
      if (peer?.pubkey.length) this.cfg.assertPeerAllowed?.(peer.pubkey);
      let packet = received.data;
      if (isDirectFspTransportFragment(packet)) {
        if (!peer || peer.link.state !== "established" || peer.pubkey.length === 0) {
          throw new Error("direct FSP fragment before adjacent link handshake complete");
        }
        const reassembled = this.reassembler.ingest(key, packet, received.receivedAtMs);
        if (!reassembled) return;
        packet = reassembled;
      }
      if (isDirectFspEstablished(packet)) {
        this.handleDirectFsp(peer, packet);
        return;
      }
      const phase = peekFmpPhase(packet);
      if (this.debugEnabled) {
        this.cfg.logger.debug("fips packet received", received.remoteAddr.transport,
          received.remoteAddr.addr, packet.length, phase);
      }
      if (phase === FMP_PHASE_ESTABLISHED) {
        this.handleEstablished(received.remoteAddr, packet, peer);
      } else if (phase === FMP_PHASE_MSG1) {
        this.handleMsg1(transport, received.remoteAddr, key, peer, packet);
      } else if (phase === FMP_PHASE_MSG2) {
        this.handleMsg2(transport, received.remoteAddr, peer, packet);
      } else {
        throw new Error(`unknown FMP phase ${phase}`);
      }
    } catch (error) {
      this.cfg.emitError(error as Error, "onTransportPacket");
      this.cfg.logger.warn("transport packet error", error);
    }
  }

  private handleDirectFsp(peer: AdjacentPeer | undefined, packet: Uint8Array): void {
    if (!peer || peer.link.state !== "established" || peer.pubkey.length === 0) {
      throw new Error("direct FSP before adjacent link handshake complete");
    }
    const result = this.cfg.sessionManager.handleFromPeer(peer, peerNodeAddr(peer), packet, peerNodeKey(peer), true);
    if (result && result !== RESOLVED_VOID) {
      result.catch((error) => this.cfg.emitError(error as Error, "direct-fsp"));
    }
  }

  private handleMsg1(
    transport: Transport,
    remoteAddr: TransportAddress,
    key: string,
    initialPeer: AdjacentPeer | undefined,
    packet: Uint8Array,
  ): void {
    const prepared = this.prepareMsg1Peer(transport, remoteAddr, key, initialPeer);
    if (!prepared) return;
    let { peer } = prepared;
    const {
      createdPeer,
      peerEpochBeforeMsg1,
      replacedEstablishedInitiator,
      replacedHandshake,
      stageEstablishedInitiator,
    } = prepared;
    let wasEstablished = replacedEstablishedInitiator || peer.link.state === "established";
    let result: FmpHandshakeResult;
    let handshakeLink: FmpLink;
    try {
      if (stageEstablishedInitiator || (peer.pendingResponderLink && peer.link.state !== "established")) {
        result = this.stageResponderReplacement(peer, packet);
        handshakeLink = peer.pendingResponderLink!;
        this.cfg.logger.debug("staged responder link for established initiator", remoteAddr.transport, remoteAddr.addr);
      } else if (peer.link.state === "established") {
        try {
          result = peer.link.handleMsg1(packet, this.cfg.randomBytes);
          handshakeLink = peer.link;
        } catch (error) {
          if (!(error instanceof Error) || error.message !== "unexpected FMP Msg1 after establishment") throw error;
          result = this.stageResponderReplacement(peer, packet);
          handshakeLink = peer.pendingResponderLink!;
          this.cfg.logger.debug("staged responder link after fresh authenticated Msg1", remoteAddr.transport, remoteAddr.addr);
        }
      } else {
        result = peer.link.handleMsg1(packet, this.cfg.randomBytes);
        handshakeLink = peer.link;
      }
    } catch (error) {
      if (createdPeer && this.cfg.peers.get(key) === peer) {
        peer.link.close();
        this.cfg.peers.delete(key);
      }
      throw error;
    }
    const reconciled = this.reconcileAuthenticatedMsg1({
      peer, result, handshakeLink, peerEpochBeforeMsg1, transport, remoteAddr, key, replacedHandshake, wasEstablished,
    });
    if (!reconciled) return;
    peer = reconciled.peer;
    wasEstablished = reconciled.wasEstablished;
    let replySent: Promise<void> | undefined;
    if (result.reply) {
      replySent = transport.send(remoteAddr, result.reply);
      void replySent.catch((error) => this.cfg.emitError(error as Error, "send Msg2"));
      this.cfg.logger.debug("fips msg2 sent", remoteAddr.transport, remoteAddr.addr, result.reply.length);
    }
    if (replacedHandshake && !reconciled.identityRebound) {
      peer.outgoingHandshake = undefined;
      replacedHandshake.resolve();
    }
    if (!wasEstablished) {
      peer.lastAuthenticatedAtMs = performance.now();
      this.cfg.emitPeer(peerEvent(peer, "connected"));
      this.replayPendingLookupsAfterEstablishment(peer, replySent);
    }
  }

  private reconcileAuthenticatedMsg1(
    context: AuthenticatedMsg1Context,
  ): { peer: AdjacentPeer; wasEstablished: boolean; identityRebound: boolean } | undefined {
    let { peer, wasEstablished } = context;
    const { result, handshakeLink, replacedHandshake } = context;
    const remotePubkeyHex = toHex(result.remotePubkey);
    try {
      this.cfg.assertPeerAllowed?.(result.remotePubkey);
    } catch (error) {
      handshakeLink.close();
      this.pendingResponders.discard(peer);
      if (peer.link === handshakeLink || peer.link.state !== "established") {
        peer.outgoingHandshake?.reject(error as Error);
        this.cfg.removePeerPath(peer);
      }
      throw error;
    }
    let identityRebound = false;
    if (peer.pubkey.length > 0 && !sameCompressedIdentity(peer.pubkey, result.remotePubkey)) {
      peer = this.rebindPeerIdentity(context, remotePubkeyHex);
      wasEstablished = false;
      identityRebound = true;
    } else {
      const outcome = this.reconcileSameIdentityMsg1(context, remotePubkeyHex);
      if (!outcome) return undefined;
      peer = outcome.peer;
      if (outcome.restarted) wasEstablished = false;
    }
    peer.pubkey = result.remotePubkey;
    peer.pubkeyHex = remotePubkeyHex;
    if (!identityRebound && !replacedHandshake && this.stageUnconfirmedCarrier(peer, handshakeLink)) {
      wasEstablished = true;
    } else {
      this.rememberPeer(peer);
    }
    return { peer, wasEstablished, identityRebound };
  }

  private rebindPeerIdentity(context: AuthenticatedMsg1Context, remotePubkeyHex: string): AdjacentPeer {
    const { peer, handshakeLink, result, transport, remoteAddr, key } = context;
    if (!transport.identityMayChangeAtAddress) {
      handshakeLink.close();
      if (peer.pendingResponderLink === handshakeLink) this.pendingResponders.take(peer);
      throw new Error("fresh FMP Msg1 changed the authenticated peer identity");
    }
    if (peer.link.state === "established") {
      this.removeRestartedPeerPaths(peer.pubkeyHex, handshakeLink, transport);
    } else {
      peer.link.close();
      this.pendingResponders.take(peer);
    }
    const next: AdjacentPeer = { pubkey: result.remotePubkey, pubkeyHex: remotePubkeyHex, remoteAddr, transport, link: handshakeLink };
    this.cfg.peers.set(key, next);
    this.cfg.logger.info("FMP transport address authenticated a replacement identity", remoteAddr.transport, remoteAddr.addr);
    return next;
  }

  private reconcileSameIdentityMsg1(
    context: AuthenticatedMsg1Context,
    remotePubkeyHex: string,
  ): { peer: AdjacentPeer; restarted: boolean } | undefined {
    const { peer, handshakeLink, result, peerEpochBeforeMsg1, transport, remoteAddr, key, replacedHandshake } = context;
    const previousRemoteEpoch = peerEpochBeforeMsg1 ?? this.lastRemoteEpoch(remotePubkeyHex, handshakeLink);
    const candidateEpoch = handshakeLink.remoteEpoch;
    const changedEpoch = previousRemoteEpoch !== undefined
      && candidateEpoch !== undefined
      && !bytesEqual(previousRemoteEpoch, candidateEpoch);
    if (changedEpoch && candidateEpoch && this.isRetiredRemoteEpoch(remotePubkeyHex, candidateEpoch)) {
      handshakeLink.close();
      if (peer.pendingResponderLink === handshakeLink) this.pendingResponders.take(peer);
      this.cfg.logger.debug("ignored FMP Msg1 from a retired startup epoch", remoteAddr.transport, remoteAddr.addr);
      return undefined;
    }
    if (changedEpoch) {
      this.removeRestartedPeerPaths(remotePubkeyHex, handshakeLink, transport, replacedHandshake);
      const next: AdjacentPeer = { pubkey: result.remotePubkey, pubkeyHex: remotePubkeyHex, remoteAddr, transport, link: handshakeLink };
      this.cfg.peers.set(key, next);
      this.cfg.logger.info("FMP peer restart detected", remotePubkeyHex);
      return { peer: next, restarted: true };
    }
    if (replacedHandshake && peer.link !== handshakeLink) {
      peer.abandonedInitiatorSessionIdx = peer.link.localSessionIdx;
      peer.link.close();
      peer.link = handshakeLink;
      this.pendingResponders.take(peer);
    }
    return { peer, restarted: false };
  }

  private stageUnconfirmedCarrier(peer: AdjacentPeer, handshakeLink: FmpLink): boolean {
    if (peer.link !== handshakeLink) {
      return peer.link.state !== "established" && peer.pendingResponderLink === handshakeLink;
    }
    if (!this.establishedRemoteEpoch(peer.pubkeyHex, handshakeLink)) return false;
    // Keep a replayed Msg1 carrier inactive until it decrypts a frame.
    this.pendingResponders.set(peer, handshakeLink);
    peer.link = this.newResponderLink();
    return true;
  }

  private prepareMsg1Peer(
    transport: Transport,
    remoteAddr: TransportAddress,
    key: string,
    initialPeer: AdjacentPeer | undefined,
  ): {
    peer: AdjacentPeer;
    createdPeer: boolean;
    peerEpochBeforeMsg1?: Uint8Array;
    replacedEstablishedInitiator: boolean;
    replacedHandshake?: AdjacentPeer["outgoingHandshake"];
    stageEstablishedInitiator: boolean;
  } | undefined {
    let peer = initialPeer;
    let createdPeer = false;
    const peerEpochBeforeMsg1 = peer?.link.remoteEpoch?.slice();
    let replacedEstablishedInitiator = false;
    let replacedHandshake: AdjacentPeer["outgoingHandshake"];
    let stageEstablishedInitiator = false;
    if (peer?.link.role === "initiator" && peer.outgoingHandshake) {
      if (peer.pubkey.length === 0) throw new Error("outbound FMP peer is missing its expected identity");
      const order = compareNodeAddr(this.cfg.identity.nodeAddr, peerNodeAddr(peer));
      if (order < 0) {
        this.cfg.logger.debug("simultaneous FMP handshake: local initiator wins", remoteAddr.transport, remoteAddr.addr);
        return undefined;
      }
      if (order === 0) throw new Error("simultaneous FMP handshake with local identity");
      replacedEstablishedInitiator = peer.link.state === "established";
      replacedHandshake = peer.outgoingHandshake;
      stageEstablishedInitiator = true;
      this.cfg.logger.debug("simultaneous FMP handshake: staging remote initiator winner", remoteAddr.transport, remoteAddr.addr);
    } else if (peer?.link.role === "initiator") {
      stageEstablishedInitiator = true;
    }
    if (!peer) {
      peer = { pubkey: EMPTY_BYTES, pubkeyHex: "", remoteAddr, transport, link: this.newResponderLink() };
      this.cfg.peers.set(key, peer);
      createdPeer = true;
    }
    return {
      peer,
      createdPeer,
      peerEpochBeforeMsg1,
      replacedEstablishedInitiator,
      replacedHandshake,
      stageEstablishedInitiator,
    };
  }

  private handleMsg2(
    transport: Transport,
    remoteAddr: TransportAddress,
    addressedPeer: AdjacentPeer | undefined,
    packet: Uint8Array,
  ): void {
    const msg2 = decodeFmpMsg2(packet);
    const peer = this.matchMsg2Peer(transport, msg2.receiverIdx);
    if (!peer) {
      if (addressedPeer?.abandonedInitiatorSessionIdx === msg2.receiverIdx) {
        addressedPeer.abandonedInitiatorSessionIdx = undefined;
        this.cfg.logger.debug("ignored Msg2 for abandoned simultaneous FMP initiator", remoteAddr.transport, remoteAddr.addr);
      } else {
        this.cfg.logger.debug("ignored Msg2 with no pending FMP initiator", remoteAddr.transport, remoteAddr.addr, msg2.receiverIdx);
      }
      return;
    }
    const wasEstablished = peer.link.state === "established";
    const previousRemoteEpoch = this.lastRemoteEpoch(peer.pubkeyHex, peer.link);
    const restartedHandshake = peer.outgoingHandshake;
    peer.link.handleMsg2(packet);
    peer.pubkey = peer.link.remotePubkey!;
    peer.pubkeyHex = toHex(peer.link.remotePubkey!);
    this.cfg.assertPeerAllowed?.(peer.pubkey);
    const candidateEpoch = peer.link.remoteEpoch;
    const changedEpoch = previousRemoteEpoch !== undefined
      && candidateEpoch !== undefined
      && !bytesEqual(previousRemoteEpoch, candidateEpoch);
    if (changedEpoch && candidateEpoch) {
      if (this.isRetiredRemoteEpoch(peer.pubkeyHex, candidateEpoch)) {
        this.rejectRetiredMsg2Peer(peer, remoteAddr);
        return;
      }
      this.removeRestartedPeerPaths(peer.pubkeyHex, peer.link, transport, restartedHandshake);
      // A fresh process must negotiate again; same-epoch carrier rekeys retain it.
      peer.clientSupported = peer.clientOnly = undefined;
      peer.routingRoleSequence = undefined;
      peer.extensionNamespace = peer.extensionCapabilities = undefined;
      peer.extensionRequestSent = peer.legacySupportProbes = undefined;
      this.cfg.peers.set(transportAddressKey(peer.remoteAddr), peer);
      this.cfg.logger.info("FMP peer restart detected", peer.pubkeyHex);
    }
    if (!wasEstablished) {
      peer.lastAuthenticatedAtMs = performance.now();
      void this.confirmOutgoingHandshake(peer, remoteAddr);
    }
    this.cfg.logger.debug("fips msg2 handled", remoteAddr.transport, remoteAddr.addr);
  }

  private async confirmOutgoingHandshake(peer: AdjacentPeer, remoteAddr: TransportAddress): Promise<void> {
    const handshake = peer.outgoingHandshake;
    const link = peer.link;
    if (!handshake) return;
    let confirmationSent = false;
    let confirmationReceived = false;
    const complete = () => {
      if (!confirmationSent || peer.outgoingHandshake !== handshake || peer.link !== link
        || link.state !== "established") return;
      this.cfg.assertPeerAllowed?.(peer.pubkey);
      const current = this.cfg.peersByPubkey.get(peer.pubkeyHex);
      if (current !== peer && current?.link.state === "established" && !confirmationReceived) return;
      this.retireDisplacedMsg2Peer(remoteAddr, peer);
      this.rememberPeer(peer);
      this.cfg.emitPeer(peerEvent(peer, "connected"));
      handshake.resolve();
      peer.outgoingHandshake = undefined;
      this.cfg.routing.scheduleTreeAnnounce(peer);
      this.replayPendingLookupsAfterEstablishment(peer);
    };
    handshake.confirmCarrier = () => { confirmationReceived = true; complete(); };
    try {
      this.cfg.assertPeerAllowed?.(peer.pubkey);
      await peer.transport.send(peer.remoteAddr, link.encryptOutgoing(EMPTY_BYTES, FMP_INNER_KEEPALIVE));
      confirmationSent = true;
      complete();
    } catch (error) {
      if (peer.outgoingHandshake === handshake && peer.link === link) handshake.reject(error as Error);
    }
  }

  private replayPendingLookupsAfterEstablishment(peer: AdjacentPeer, establishmentReply?: Promise<void>): void {
    // A new authenticated peer is a topology change: retry suppressed lookups.
    this.cfg.routing.resetLookupBackoff();
    const replay = () => {
      void this.cfg.routing.replayPendingLookupsFor(peer).catch((error) => {
        this.cfg.emitError(error as Error, "replay pending lookups");
      });
    };
    if (establishmentReply) void establishmentReply.then(replay, () => undefined);
    else replay();
  }

  private matchMsg2Peer(transport: Transport, receiverIdx: number): AdjacentPeer | undefined {
    let matched: AdjacentPeer | undefined;
    for (const candidate of this.cfg.peers.values()) {
      if (
        candidate.transport === transport
        && candidate.outgoingHandshake
        && candidate.link.role === "initiator"
        && candidate.link.localSessionIdx === receiverIdx
      ) {
        if (matched && matched !== candidate) return undefined;
        matched = candidate;
      }
    }
    return matched;
  }

  private retireDisplacedMsg2Peer(remoteAddr: TransportAddress, peer: AdjacentPeer): void {
    const displaced = this.cfg.peers.get(transportAddressKey(remoteAddr));
    if (
      !displaced
      || displaced === peer
      || displaced.transport !== peer.transport
      || !sameCompressedIdentity(displaced.pubkey, peer.pubkey)
    ) {
      return;
    }
    for (const [candidateKey, candidate] of this.cfg.peers) {
      if (candidate === displaced) this.cfg.peers.delete(candidateKey);
    }
    this.drainAuthenticatedLink(peer, displaced.link);
    const pending = this.pendingResponders.take(displaced);
    if (pending) this.drainAuthenticatedLink(peer, pending);
    for (const draining of displaced.drainingResponderLinks?.values() ?? []) {
      this.drainAuthenticatedLink(peer, draining.link, draining.expiresAtMs);
    }
    displaced.outgoingHandshake?.reject(new Error("authenticated FMP path replaced address alias"));
    this.unindexPeer(displaced);
  }

  private drainAuthenticatedLink(
    peer: AdjacentPeer,
    link: FmpLink,
    expiresAtMs = performance.now() + FMP_REPLACED_LINK_DRAIN_MS,
  ): void {
    if (link === peer.link || link === peer.pendingResponderLink) return;
    if (link.state !== "established") { link.close(); return; }
    const draining = peer.drainingResponderLinks ?? new Map();
    const existing = draining.get(link.localSessionIdx);
    if (existing && existing.link !== link) { link.close(); return; }
    draining.set(link.localSessionIdx, { link, expiresAtMs });
    peer.drainingResponderLinks = draining;
  }

  private handleEstablished(remoteAddr: TransportAddress, packet: Uint8Array, hintPeer?: AdjacentPeer): void {
    const est = parseFmpEstablished(packet);
    const match = this.matchEstablishedLink(est.receiverIdx, hintPeer);
    if (!match) {
      this.cfg.logger.debug("ignored FMP Established with no matching receiver index",
        remoteAddr.transport, remoteAddr.addr, est.receiverIdx);
      return;
    }
    const { peer, link, promotePending } = match;
    this.cfg.assertPeerAllowed?.(peer.pubkey);
    const { msgType, payload } = link.decryptParsed(est);
    if (peer === hintPeer && (peer.link === link || promotePending)) peer.lastAuthenticatedAtMs = performance.now();
    if (msgType === LinkMessageType.SenderReport && !this.pendingLinkReports.has(link)) {
      const report = link.receiverReportFor(payload);
      if (report) {
        const frame = link.encryptOutgoing(report, LinkMessageType.ReceiverReport);
        this.pendingLinkReports.add(link);
        void peer.transport.send(peer.remoteAddr, frame).catch((error) => {
          this.cfg.emitError(error as Error, "send link ReceiverReport");
        }).finally(() => this.pendingLinkReports.delete(link));
      }
    }
    if (peer.link === link) peer.outgoingHandshake?.confirmCarrier?.();
    if (promotePending) {
      const previous = peer.link;
      peer.link = link;
      peer.lastAuthenticatedAtMs ??= performance.now();
      this.pendingResponders.take(peer);
      // Announce again so the new initiator can confirm this authenticated carrier.
      peer.treeAnnounced = peer.filterAnnounced = false;
      peer.outboundFilter = undefined;
      if (previous.state === "established") {
        this.drainAuthenticatedLink(peer, previous);
      } else {
        previous.close();
        this.rememberPeer(peer);
        this.cfg.emitPeer(peerEvent(peer, "connected"));
        this.replayPendingLookupsAfterEstablishment(peer);
      }
      this.cfg.logger.debug("promoted authenticated responder link", remoteAddr.transport, remoteAddr.addr, est.receiverIdx);
    }
    if (!peer.treeAnnounced || !peer.filterAnnounced) this.cfg.routing.scheduleTreeAnnounce(peer);
    const result = this.cfg.routing.handleLinkMessage(peer, msgType, payload);
    if (result && result !== RESOLVED_VOID) {
      result.catch((error) => {
        this.cfg.emitError(error as Error, "link-message");
      });
    }
  }

  private matchEstablishedLink(receiverIdx: number, hintPeer?: AdjacentPeer): {
    peer: AdjacentPeer;
    link: FmpLink;
    promotePending: boolean;
  } | undefined {
    if (
      hintPeer
      && hintPeer.link.state === "established"
      && hintPeer.link.localSessionIdx === receiverIdx
      && hintPeer.pendingResponderLink?.localSessionIdx !== receiverIdx
      && !hintPeer.drainingResponderLinks?.has(receiverIdx)
    ) {
      return { peer: hintPeer, link: hintPeer.link, promotePending: false };
    }
    let match: { peer: AdjacentPeer; link: FmpLink; promotePending: boolean } | undefined;
    let nowMs = 0;
    const record = (peer: AdjacentPeer, link: FmpLink, promotePending: boolean): void => {
      if (match && match.link !== link) throw new Error(`ambiguous FMP Established receiver_idx ${receiverIdx}`);
      match = { peer, link, promotePending };
    };
    for (const peer of this.cfg.peers.values()) {
      if (peer.drainingResponderLinks) {
        if (nowMs === 0) nowMs = performance.now();
        pruneDrainingResponderLinks(peer, nowMs);
        const draining = peer.drainingResponderLinks?.get(receiverIdx);
        if (draining) record(peer, draining.link, false);
      }
      if (peer.link.state === "established" && peer.link.localSessionIdx === receiverIdx) {
        record(peer, peer.link, false);
      }
      if (peer.pendingResponderLink?.state === "established"
        && peer.pendingResponderLink.localSessionIdx === receiverIdx) {
        record(peer, peer.pendingResponderLink, true);
      }
    }
    return match;
  }

  private newResponderLink(): FmpLink {
    return new FmpLink({
      identity: this.cfg.identity,
      role: "responder",
      sessionIdx: this.cfg.nextSessionIdx(),
      localEpoch: this.cfg.startupEpoch,
    });
  }

  private rememberPeer(peer: AdjacentPeer): void {
    if (peer.pubkey.length === 0 || !peer.pubkeyHex) return;
    this.cfg.peersByPubkey.set(peer.pubkeyHex, peer);
    this.cfg.peersByNodeAddr.set(peerNodeKey(peer), peer);
    if (peer.link.remoteEpoch) this.rememberRemoteEpoch(peer.pubkeyHex, peer.link.remoteEpoch);
  }

  private unindexPeer(peer: AdjacentPeer): void {
    if (this.cfg.peersByPubkey.get(peer.pubkeyHex) === peer) {
      this.cfg.peersByPubkey.delete(peer.pubkeyHex);
    }
    if (peer.pubkey.length > 0) {
      const nodeAddrHex = peerNodeKey(peer);
      if (this.cfg.peersByNodeAddr.get(nodeAddrHex) === peer) {
        this.cfg.peersByNodeAddr.delete(nodeAddrHex);
      }
    }
  }

  private rememberRemoteEpoch(remotePubkeyHex: string, epoch: Uint8Array): void {
    const identity = identityKey(remotePubkeyHex);
    if (!identity) return;
    const encoded = toHex(epoch);
    const history = this.remoteEpochHistory.get(identity) ?? [];
    if (!history.includes(encoded)) {
      history.push(encoded);
      if (history.length > FMP_REMOTE_EPOCH_HISTORY_LIMIT) history.shift();
    }
    this.remoteEpochHistory.delete(identity);
    this.remoteEpochHistory.set(identity, history);
    if (this.remoteEpochHistory.size > MAX_REMOTE_EPOCH_PEERS) {
      // Keep replay protection for active peers. Inactive history stays bounded;
      // active identities may exceed the cache target only while still indexed.
      const activeIdentities = new Set<string>();
      for (const pubkeyHex of this.cfg.peersByPubkey.keys()) {
        const key = identityKey(pubkeyHex);
        if (key) activeIdentities.add(key);
      }
      for (const candidate of this.remoteEpochHistory.keys()) {
        if (activeIdentities.has(candidate)) continue;
        this.remoteEpochHistory.delete(candidate);
        if (this.remoteEpochHistory.size <= MAX_REMOTE_EPOCH_PEERS) break;
      }
    }
  }

  private isRetiredRemoteEpoch(remotePubkeyHex: string, epoch: Uint8Array): boolean {
    const identity = identityKey(remotePubkeyHex);
    return identity ? (this.remoteEpochHistory.get(identity)?.includes(toHex(epoch)) ?? false) : false;
  }

  private rejectRetiredMsg2Peer(peer: AdjacentPeer, remoteAddr: TransportAddress): void {
    peer.link.close();
    for (const [key, candidate] of this.cfg.peers) {
      if (candidate === peer) this.cfg.peers.delete(key);
    }
    const targetIdentity = identityKey(peer.pubkeyHex);
    const alternate = [...this.cfg.peers.values()].find((candidate) =>
      candidate !== peer
      && identityKey(candidate.pubkeyHex) === targetIdentity
      && candidate.link.state === "established"
    );
    if (alternate) {
      this.rememberPeer(alternate);
      this.cfg.routing.scheduleTreeAnnounce(alternate);
    } else {
      this.unindexPeer(peer);
    }
    peer.outgoingHandshake?.reject(new Error("remote FIPS peer replied from a retired startup epoch"));
    peer.outgoingHandshake = undefined;
    this.cfg.logger.debug("ignored FMP Msg2 from a retired startup epoch", remoteAddr.transport, remoteAddr.addr);
  }

  private findXOnlyTransportPeer(transport: Transport, remoteAddr: TransportAddress): AdjacentPeer | undefined {
    if (!/^[0-9a-fA-F]{64}$/.test(remoteAddr.addr)) return undefined;
    const xOnly = remoteAddr.addr.toLowerCase();
    for (const peer of this.cfg.peers.values()) {
      if (peer.transport === transport && peer.pubkey.length === 33
        && peer.pubkeyHex.slice(2).toLowerCase() === xOnly) {
        return peer;
      }
    }
    return undefined;
  }

  private lastRemoteEpoch(remotePubkeyHex: string, excludingLink: FmpLink): Uint8Array | undefined {
    const live = this.establishedRemoteEpoch(remotePubkeyHex, excludingLink);
    if (live) return live;
    const key = identityKey(remotePubkeyHex);
    return key ? this.disconnectedRemoteEpochs.get(key)?.slice() : undefined;
  }

  private establishedRemoteEpoch(remotePubkeyHex: string, excludingLink: FmpLink): Uint8Array | undefined {
    const targetIdentity = identityKey(remotePubkeyHex);
    if (!targetIdentity) return undefined;
    for (const candidate of this.cfg.peers.values()) {
      if (
        identityKey(candidate.pubkeyHex) === targetIdentity
        && candidate.link !== excludingLink
        && candidate.link.state === "established"
        && candidate.link.remoteEpoch
      ) {
        return candidate.link.remoteEpoch.slice();
      }
    }
    return undefined;
  }

  private removeRestartedPeerPaths(
    remotePubkeyHex: string,
    preserveLink: FmpLink,
    preserveTransport: Transport,
    preserveHandshake?: AdjacentPeer["outgoingHandshake"],
  ): void {
    const targetIdentity = identityKey(remotePubkeyHex);
    if (!targetIdentity) return;
    this.disconnectedRemoteEpochs.delete(targetIdentity);
    let remotePubkey: Uint8Array | undefined;
    const removedPeers = new Set<AdjacentPeer>();
    for (const [pathKey, candidate] of [...this.cfg.peers]) {
      if (identityKey(candidate.pubkeyHex) !== targetIdentity) continue;
      remotePubkey = candidate.pubkey;
      this.cfg.peers.delete(pathKey);
      removedPeers.add(candidate);
    }
    for (const candidate of removedPeers) {
      this.closeRestartedPeer(candidate, preserveLink, preserveHandshake);
    }
    for (const pubkeyHex of [...this.cfg.peersByPubkey.keys()]) {
      if (identityKey(pubkeyHex) === targetIdentity) this.cfg.peersByPubkey.delete(pubkeyHex);
    }
    if (remotePubkey) {
      const remoteNodeAddr = deriveNodeAddr(remotePubkey);
      this.cfg.peersByNodeAddr.delete(nodeAddrToHex(remoteNodeAddr));
      this.cfg.routing.removePeer(remoteNodeAddr);
    }
    this.cfg.sessionManager.closePeerSessions(remotePubkeyHex);
    this.cfg.handlePeerRestart(remotePubkeyHex, preserveTransport);
  }

  private closeRestartedPeer(
    candidate: AdjacentPeer,
    preserveLink: FmpLink,
    preserveHandshake?: AdjacentPeer["outgoingHandshake"],
  ): void {
    const wasConnected = candidate.link !== preserveLink
      && candidate.link.state === "established"
      && !candidate.outgoingHandshake;
    if (candidate.link !== preserveLink) candidate.link.close();
    const pending = this.pendingResponders.take(candidate);
    if (pending !== preserveLink) pending?.close();
    for (const draining of candidate.drainingResponderLinks?.values() ?? []) {
      if (draining.link !== preserveLink) draining.link.close();
    }
    if (candidate.outgoingHandshake && candidate.outgoingHandshake !== preserveHandshake) {
      candidate.outgoingHandshake.reject(new Error("remote FIPS peer restarted"));
      candidate.outgoingHandshake = undefined;
    }
    if (wasConnected) this.cfg.emitPeer(peerEvent(candidate, "disconnected"));
  }

  private stageResponderReplacement(peer: AdjacentPeer, packet: Uint8Array): FmpHandshakeResult {
    let replacement = peer.pendingResponderLink;
    if (replacement) {
      try {
        return replacement.handleMsg1(packet, this.cfg.randomBytes);
      } catch (error) {
        if (!(error instanceof Error) || error.message !== "unexpected FMP Msg1 after establishment") throw error;
        this.discardPendingResponder(peer);
      }
    }
    replacement = this.newResponderLink();
    const result = replacement.handleMsg1(packet, this.cfg.randomBytes);
    this.pendingResponders.set(peer, replacement);
    return result;
  }
}

function identityKey(pubkeyHex: string): string {
  return pubkeyHex.length >= 64 ? pubkeyHex.slice(-64).toLowerCase() : "";
}

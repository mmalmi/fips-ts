import { sha256 } from "@noble/hashes/sha256";
import { bytesEqual, fromHex } from "../codec/hex.js";
import { compressedPubkeyFromXOnly, } from "../identity/index.js";
import { compareNodeAddr, deriveNodeAddr, nodeAddrToHex, } from "../nodeaddr/index.js";
import { LinkMessageType } from "../protocol/link.js";
import { encodeExtensionClientOnly, FMP_EXTENSION_CLIENT_ROLE } from "../protocol/extensions.js";
import { peerNodeKey } from "./PeerState.js";
export { peerNodeKey };
/** Shared resolved Promise used to skip redundant Promise/catch allocations on sync hot paths. */
export const RESOLVED_VOID = Promise.resolve();
export function frameCapacity(peer) {
    return Math.min(0xffff, peer.transport.maxFrameBytes ?? peer.transport.mtu);
}
/** Keep a newer narrow link from hiding a usable carrier to the same identity. */
export function selectCarrier(preferred, peers, excludedPeer, minMtu) {
    if (!preferred)
        return undefined;
    const excludedHex = excludedPeer?.pubkeyHex;
    if (preferred.link.state === "established"
        && preferred.pubkeyHex !== excludedHex
        && frameCapacity(preferred) >= minMtu) {
        return preferred;
    }
    const nodeHex = peerNodeKey(preferred);
    for (const peer of peers) {
        if (peer.link.state === "established"
            && peer.pubkeyHex !== excludedHex
            && frameCapacity(peer) >= minMtu
            && peerNodeKey(peer) === nodeHex) {
            return peer;
        }
    }
    return undefined;
}
export function discoveryPublicKey(discovered) {
    const hinted = discovered.publicKey;
    if (hinted?.length === 32)
        return compressedPubkeyFromXOnly(hinted);
    if (hinted?.length === 33) {
        if (hinted[0] !== 0x02 && hinted[0] !== 0x03) {
            throw new Error("discovered compressed pubkey has invalid prefix");
        }
        return new Uint8Array(hinted);
    }
    if (!hinted && discovered.remoteAddr.addr.length === 66) {
        return fromHex(discovered.remoteAddr.addr);
    }
    throw new Error("discovered peer did not include a FIPS public key");
}
export function lookupReverseKey(requestId, target) {
    return `${requestId.toString(16)}:${nodeAddrToHex(target)}`;
}
/**
 * Filter candidate lookup peers using their advertised inbound Bloom filters.
 * Computes SHA-256(target) at most once, skips client-only peers unless they
 * are the target, and falls back to all candidates only when requested.
 */
export function filterLookupPeersByBloom(peers, target, targetHex, defaultPeer, allowFallback, treeScope) {
    const candidates = peers.filter((peer) => !peer.clientOnly || peerNodeKey(peer) === targetHex);
    if (candidates.length === 0)
        return [];
    let digest;
    const matchesBloom = (peer) => {
        if (peerNodeKey(peer) === targetHex || peer === defaultPeer || !peer.inboundFilter)
            return true;
        digest ??= sha256(target);
        return peer.inboundFilter.containsDigest(digest);
    };
    if (treeScope) {
        const treeMatches = candidates.filter((peer) => (peerNodeKey(peer) === targetHex || peer === defaultPeer || treeScope.isTreePeer(peer)) && matchesBloom(peer));
        if (treeMatches.length > 0 || treeScope.strictTreeOnly)
            return treeMatches;
    }
    const matched = candidates.filter(matchesBloom);
    return matched.length > 0 || !allowFallback ? matched : candidates;
}
const MAX_LEGACY_SUPPORT_PROBES = 3;
export function nextClientRoleMessage(peer, allowLegacyProbe, nextSequence) {
    if (peer.extensionNamespace === "namespaced") {
        if ((peer.extensionCapabilities ?? 0) & FMP_EXTENSION_CLIENT_ROLE) {
            return { msgType: LinkMessageType.Extension, payload: encodeExtensionClientOnly(nextSequence()) };
        }
        return undefined;
    }
    if (peer.extensionNamespace === "legacy") {
        const payload = new Uint8Array(8);
        new DataView(payload.buffer).setBigUint64(0, nextSequence(), true);
        return { msgType: LinkMessageType.ClientOnly, payload };
    }
    if (allowLegacyProbe && (peer.legacySupportProbes ?? 0) < MAX_LEGACY_SUPPORT_PROBES) {
        peer.legacySupportProbes = (peer.legacySupportProbes ?? 0) + 1;
        return { msgType: LinkMessageType.ClientSupport, payload: new Uint8Array() };
    }
    return undefined;
}
export function isKnownUnhandledLinkMessage(msgType) {
    return (msgType === LinkMessageType.Heartbeat
        || msgType === LinkMessageType.SenderReport
        || msgType === LinkMessageType.ReceiverReport
        || msgType === LinkMessageType.TreeAnnounce
        || msgType === LinkMessageType.FilterAnnounce);
}
/** Resolve signed transport discovery without opening its physical carrier. */
export async function resolveTransportIdentity(transports, destNodeAddr, abort, isStarted) {
    const destNodeHex = nodeAddrToHex(destNodeAddr);
    if (abort.signal.aborted || !isStarted())
        throw new Error("FIPS node stopped");
    const resolvers = transports.filter((transport) => transport.resolve !== undefined);
    if (resolvers.length === 0)
        throw new Error(`no route to ${destNodeHex}`);
    const resolutionTasks = resolvers.map(async (transport) => {
        const discovered = await transport.resolve(destNodeAddr, abort.signal);
        if (!discovered)
            throw new Error("transport did not resolve destination");
        if (discovered.remoteAddr.transport !== transport.type) {
            throw new Error("resolved address transport mismatch");
        }
        const remotePubkey = discoveryPublicKey(discovered);
        if (!bytesEqual(deriveNodeAddr(remotePubkey), destNodeAddr)) {
            throw new Error("resolved identity does not match destination NodeAddr");
        }
        return { transport, remoteAddr: discovered.remoteAddr, remotePubkey };
    });
    const noRoute = () => new Error(`no route to ${destNodeHex}`);
    const candidate = Promise.any(resolutionTasks).catch(() => {
        throw noRoute();
    });
    let timeout;
    let onAbort;
    const boundary = new Promise((_resolve, reject) => {
        onAbort = () => reject(isStarted() ? noRoute() : new Error("FIPS node stopped"));
        abort.signal.addEventListener("abort", onAbort, { once: true });
        timeout = setTimeout(() => abort.abort(), 5_000);
    });
    let resolved;
    try {
        resolved = await Promise.race([candidate, boundary]);
    }
    finally {
        if (timeout)
            clearTimeout(timeout);
        if (onAbort)
            abort.signal.removeEventListener("abort", onAbort);
        if (!abort.signal.aborted)
            abort.abort();
    }
    return resolved;
}
/** Drop cached coordinates rooted outside `currentRoot` after a larger-root switch. */
export function pruneOtherRootCoordinates(coordCache, treeHopCache, prevRoot, currentRoot) {
    if (compareNodeAddr(currentRoot, prevRoot) <= 0)
        return;
    for (const [key, coords] of coordCache) {
        if (coords.length === 0 || !bytesEqual(coords.at(-1), currentRoot)) {
            coordCache.delete(key);
            treeHopCache.delete(key);
        }
    }
}

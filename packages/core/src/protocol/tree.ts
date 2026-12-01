import { sha256 } from "@noble/hashes/sha256";

import { BinaryReader, BinaryWriter, writeU64le } from "../codec/binary.js";
import { bytesEqual, toHex } from "../codec/hex.js";
import { signSchnorr, verifySchnorr, type FipsIdentity } from "../identity/index.js";
import { compareNodeAddr, type NodeAddr } from "../nodeaddr/index.js";

import { LinkMessageType } from "./link.js";

export const TREE_ANNOUNCE_VERSION = 1;
export const TREE_COORD_ENTRY_SIZE = 32;
export const TREE_ANNOUNCE_MIN_PAYLOAD_SIZE = 99;
export const MAX_TREE_ANCESTRY_LEN = 64;

export interface TreeCoordEntry {
  nodeAddr: NodeAddr;
  sequence: bigint;
  timestamp: bigint;
}

export interface TreeAnnounce {
  sequence: bigint;
  timestamp: bigint;
  parent: NodeAddr;
  ancestry: TreeCoordEntry[];
  signature: Uint8Array;
}

export function treeDeclarationBytes(
  nodeAddr: NodeAddr,
  parent: NodeAddr,
  sequence: bigint,
  timestamp: bigint,
): Uint8Array {
  const out = new Uint8Array(48);
  out.set(nodeAddr, 0);
  out.set(parent, 16);
  writeU64le(out, 32, sequence);
  writeU64le(out, 40, timestamp);
  return out;
}

export function buildTreeAnnounce(
  identity: FipsIdentity,
  parent: NodeAddr,
  sequence: bigint,
  timestamp: bigint,
  ancestry: TreeCoordEntry[],
): TreeAnnounce {
  const signature = signSchnorr(
    identity,
    sha256(treeDeclarationBytes(identity.nodeAddr, parent, sequence, timestamp)),
  );
  return { sequence, timestamp, parent, ancestry, signature };
}

export function encodeTreeAnnounce(announce: TreeAnnounce): Uint8Array {
  validateTreeAnnounceSemantics(announce);
  if (announce.signature.length !== 64) throw new Error("TreeAnnounce signature must be 64 bytes");
  const writer = new BinaryWriter();
  writer.u8(LinkMessageType.TreeAnnounce);
  writer.u8(TREE_ANNOUNCE_VERSION);
  writer.u64le(announce.sequence);
  writer.u64le(announce.timestamp);
  writer.bytes(announce.parent);
  writer.u16le(announce.ancestry.length);
  for (const entry of announce.ancestry) {
    writer.bytes(entry.nodeAddr);
    writer.u64le(entry.sequence);
    writer.u64le(entry.timestamp);
  }
  writer.bytes(announce.signature);
  return writer.toBytes();
}

export function decodeTreeAnnounce(buf: Uint8Array): TreeAnnounce {
  if (buf.length < 1 + TREE_ANNOUNCE_MIN_PAYLOAD_SIZE) {
    throw new Error("TreeAnnounce too short");
  }
  if (buf[0] !== LinkMessageType.TreeAnnounce) throw new Error("not a TreeAnnounce");
  return decodeTreeAnnouncePayload(buf.subarray(1));
}

export function decodeTreeAnnouncePayload(payload: Uint8Array): TreeAnnounce {
  if (payload.length < TREE_ANNOUNCE_MIN_PAYLOAD_SIZE) {
    throw new Error("TreeAnnounce too short");
  }
  const reader = new BinaryReader(payload);
  if (reader.u8() !== TREE_ANNOUNCE_VERSION) throw new Error("unsupported TreeAnnounce version");
  const sequence = reader.u64le();
  const timestamp = reader.u64le();
  const parent = reader.bytes(16);
  const count = reader.u16le();
  if (count === 0 || count > MAX_TREE_ANCESTRY_LEN || reader.remaining !== count * TREE_COORD_ENTRY_SIZE + 64) {
    throw new Error("invalid TreeAnnounce ancestry length");
  }
  const ancestry: TreeCoordEntry[] = [];
  for (let i = 0; i < count; i++) {
    ancestry.push({
      nodeAddr: reader.bytes(16),
      sequence: reader.u64le(),
      timestamp: reader.u64le(),
    });
  }
  const announce = { sequence, timestamp, parent, ancestry, signature: reader.bytes(64) };
  validateTreeAnnounceSemantics(announce);
  return announce;
}

export function verifyTreeAnnounce(announce: TreeAnnounce, peerPubkey: Uint8Array): boolean {
  const nodeAddr = announce.ancestry[0]!.nodeAddr;
  return verifySchnorr(
    announce.signature,
    sha256(treeDeclarationBytes(nodeAddr, announce.parent, announce.sequence, announce.timestamp)),
    peerPubkey.subarray(1),
  );
}

export function validateTreeAnnounceSemantics(announce: TreeAnnounce): void {
  const first = announce.ancestry[0];
  if (!first) throw new Error("TreeAnnounce ancestry cannot be empty");
  if (announce.ancestry.length > MAX_TREE_ANCESTRY_LEN) {
    throw new Error("TreeAnnounce ancestry exceeds maximum depth");
  }
  if (first.sequence !== announce.sequence || first.timestamp !== announce.timestamp) {
    throw new Error("TreeAnnounce self entry does not match declaration metadata");
  }
  const isRoot = bytesEqual(first.nodeAddr, announce.parent);
  if (isRoot && announce.ancestry.length !== 1) throw new Error("invalid root ancestry");
  if (!isRoot && !bytesEqual(announce.ancestry[1]?.nodeAddr ?? new Uint8Array(), announce.parent)) {
    throw new Error("TreeAnnounce parent does not match ancestry");
  }
  const root = announce.ancestry.at(-1)!.nodeAddr;
  const seen = new Set<string>();
  for (const entry of announce.ancestry) {
    const key = toHex(entry.nodeAddr);
    if (seen.has(key)) throw new Error("TreeAnnounce ancestry contains duplicate node");
    seen.add(key);
    if (compareNodeAddr(entry.nodeAddr, root) < 0) {
      throw new Error("TreeAnnounce root is not the minimum ancestry address");
    }
  }
}

import { BinaryReader, BinaryWriter } from "../codec/binary.js";
import { decodeCommonPrefix, writeCommonPrefix } from "../fmp/wire.js";
import { FSP_PHASE_MSG1, FSP_PHASE_MSG2, FSP_PHASE_MSG3, FSP_VERSION } from "../fsp/wire.js";
import type { NodeAddr } from "../nodeaddr/index.js";

/** Both endpoints may carry established FSP records directly on a transport. */
export const SESSION_FLAG_DIRECT_FSP_TRANSPORT = 0x04;

export interface SessionSetup {
  srcCoords: NodeAddr[];
  destCoords: NodeAddr[];
  flags: number;
  handshakePayload: Uint8Array;
}

export type SessionAck = SessionSetup;

export interface SessionMsg3 {
  flags: number;
  handshakePayload: Uint8Array;
}

export const encodeSessionSetup = (msg: SessionSetup): Uint8Array =>
  encodeSessionCoordsFrame(FSP_PHASE_MSG1, msg);

export const decodeSessionSetup = (frame: Uint8Array): SessionSetup =>
  decodeSessionCoordsFrame(frame, FSP_PHASE_MSG1);

export const encodeSessionAck = (msg: SessionAck): Uint8Array =>
  encodeSessionCoordsFrame(FSP_PHASE_MSG2, msg);

export const decodeSessionAck = (frame: Uint8Array): SessionAck =>
  decodeSessionCoordsFrame(frame, FSP_PHASE_MSG2);

export function encodeSessionMsg3(msg: SessionMsg3): Uint8Array {
  const body = new BinaryWriter(3 + msg.handshakePayload.length);
  body.u8(msg.flags & 0xff);
  body.u16le(msg.handshakePayload.length);
  body.bytes(msg.handshakePayload);
  return encodeSessionHandshakeFrame(FSP_PHASE_MSG3, body.toBytes());
}

export function decodeSessionMsg3(frame: Uint8Array): SessionMsg3 {
  const r = new BinaryReader(decodeSessionHandshakeFrame(frame, FSP_PHASE_MSG3));
  const flags = r.u8();
  return { flags, handshakePayload: r.bytes(r.u16le()) };
}

function encodeSessionCoordsFrame(phase: number, msg: SessionSetup): Uint8Array {
  const body = new BinaryWriter(
    7 + (msg.srcCoords.length + msg.destCoords.length) * 16 + msg.handshakePayload.length,
  );
  body.u8(msg.flags & 0xff);
  encodeCoords(msg.srcCoords, body);
  encodeCoords(msg.destCoords, body);
  body.u16le(msg.handshakePayload.length);
  body.bytes(msg.handshakePayload);
  return encodeSessionHandshakeFrame(phase, body.toBytes());
}

function decodeSessionCoordsFrame(frame: Uint8Array, expectedPhase: number): SessionSetup {
  const r = new BinaryReader(decodeSessionHandshakeFrame(frame, expectedPhase));
  const flags = r.u8();
  const srcCoords = decodeCoords(r);
  const destCoords = decodeCoords(r);
  return { srcCoords, destCoords, flags, handshakePayload: r.bytes(r.u16le()) };
}

function encodeSessionHandshakeFrame(phase: number, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + body.length);
  writeCommonPrefix(out, { version: FSP_VERSION, phase, flags: 0, payloadLen: body.length });
  out.set(body, 4);
  return out;
}

function decodeSessionHandshakeFrame(frame: Uint8Array, expectedPhase: number): Uint8Array {
  const r = new BinaryReader(frame);
  const { version, phase, flags, payloadLen } = decodeCommonPrefix(r);
  if (version !== FSP_VERSION) throw new Error("bad FSP version");
  if (phase !== expectedPhase) throw new Error(`expected FSP phase ${expectedPhase}, got ${phase}`);
  if (flags !== 0) throw new Error("FSP handshake flags must be zero");
  const body = r.bytes(payloadLen);
  if (r.remaining !== 0) throw new Error("trailing bytes after FSP handshake frame");
  return body;
}

function encodeCoords(coords: NodeAddr[], w: BinaryWriter): void {
  w.u16le(coords.length);
  for (const addr of coords) {
    if (addr.length !== 16) throw new Error("coord NodeAddr must be 16 bytes");
    w.bytes(addr);
  }
}

const MAX_SESSION_COORD_DEPTH = 64;

function decodeCoords(r: BinaryReader): NodeAddr[] {
  const count = r.u16le();
  if (count === 0 || count > MAX_SESSION_COORD_DEPTH) {
    throw new Error(`session coordinate count out of range: ${count}`);
  }
  const coords: NodeAddr[] = [];
  for (let i = 0; i < count; i++) coords.push(r.bytes(16));
  return coords;
}

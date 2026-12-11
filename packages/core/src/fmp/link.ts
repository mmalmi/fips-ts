/**
 * FMP link state machine — adjacent-peer encrypted channel.
 *
 * Wire frames match Rust FIPS byte layout (FMP Msg1/Msg2/Established with
 * 4-byte common prefix and fixed Noise IK payload sizes 106/57). The inner
 * handshake is the real Noise_IK_secp256k1_ChaChaPoly_SHA256 pattern with an
 * 8-byte startup epoch payload used for restart detection.
 *
 * The link's job:
 *   - Noise IK handshake (msg1/msg2)
 *   - frame keep-alive and data packets with the split CipherStates
 *   - enforce replay window on the receive side
 */

import { aeadOpenExtract, aeadSealInto, MAX_TRANSPORT_PLAINTEXT } from "../crypto/aead.js";
import { ReplayWindow } from "../crypto/replay.js";
import { readU32le, writeU32le } from "../codec/binary.js";
import { bytesEqual } from "../codec/hex.js";
import type { FipsIdentity } from "../identity/index.js";
import { CipherState, NoiseHandshake } from "../noise/index.js";
import { FmpReceiverReports } from "./receiverReports.js";

import {
  decodeFmpMsg1,
  decodeFmpMsg2,
  encodeFmpMsg1,
  encodeFmpMsg2,
  FMP_AEAD_TAG_LEN,
  FMP_ESTABLISHED_HEADER_LEN,
  FMP_FLAG_KEY_EPOCH,
  FMP_INNER_DATA,
  FMP_INNER_KEEPALIVE,
  FMP_PHASE_ESTABLISHED,
  FMP_PHASE_MSG1,
  FMP_PHASE_MSG2,
  NOISE_IK_MSG1_LEN,
  NOISE_IK_MSG2_LEN,
  parseFmpEstablished,
  writeFmpEstablishedHeader,
  type FmpEstablished,
} from "./wire.js";

export type FmpRole = "initiator" | "responder";

export interface FmpLinkInit {
  identity: FipsIdentity;
  remotePubkey?: Uint8Array; // 33 compressed; initiator needs this
  role: FmpRole;
  sessionIdx: number; // local SessionIndex
  /** Process-local startup epoch shared by every FMP/FSP handshake. */
  localEpoch: Uint8Array;
  /** Optional deterministic ephemeral for vectors/tests. */
  ephemeralOverride?: Uint8Array;
}

export interface FmpHandshakeOutbound {
  packet: Uint8Array;
}

export interface FmpHandshakeResult {
  reply?: Uint8Array;
  established: boolean;
  remotePubkey: Uint8Array;
}

/** 8-byte epoch payload carried inside each FMP handshake step. */
const EPOCH_PAYLOAD_LEN = 8;

export class FmpLink {
  readonly role: FmpRole;
  readonly localSessionIdx: number;
  readonly identity: FipsIdentity;
  readonly localEpoch: Uint8Array;

  remotePubkey?: Uint8Array;
  remoteSessionIdx?: number;
  currentKBit = false;
  remoteEpoch?: Uint8Array;

  private hs?: NoiseHandshake;
  private tx?: CipherState;
  private rx?: CipherState;
  private establishedMsg1?: Uint8Array;
  private establishedMsg2?: Uint8Array;
  private txCounter = 0n;
  private sessionStartMs = 0;
  private rxReplay = new ReplayWindow();
  private receiverReports = new FmpReceiverReports();

  state: "init" | "handshaking" | "established" | "closed" = "init";

  constructor(init: FmpLinkInit) {
    this.identity = init.identity;
    this.role = init.role;
    this.localSessionIdx = init.sessionIdx;
    if (init.localEpoch.length !== EPOCH_PAYLOAD_LEN) {
      throw new Error("FMP local epoch must be 8 bytes");
    }
    this.localEpoch = new Uint8Array(init.localEpoch);
    if (init.remotePubkey) this.remotePubkey = init.remotePubkey;
    this.hs = new NoiseHandshake({
      pattern: "IK",
      role: init.role,
      identity: init.identity,
      remoteStatic: init.remotePubkey,
      ephemeralOverride: init.ephemeralOverride,
    });
  }

  buildMsg1(_rand: (n: number) => Uint8Array): FmpHandshakeOutbound {
    if (this.role !== "initiator") throw new Error("only initiator builds Msg1");
    if (!this.remotePubkey) throw new Error("initiator needs remote pubkey");
    if (!this.hs) throw new Error("noise handshake state missing");
    this.state = "handshaking";
    const noiseMsg1 = this.hs.writeMessage(this.localEpoch);
    if (noiseMsg1.length !== NOISE_IK_MSG1_LEN) {
      throw new Error(`noise IK msg1 size ${noiseMsg1.length} != ${NOISE_IK_MSG1_LEN}`);
    }
    const packet = encodeFmpMsg1({
      senderIdx: this.localSessionIdx,
      noiseMsg1,
    });
    return { packet };
  }

  handleMsg1(
    packet: Uint8Array,
    _rand: (n: number) => Uint8Array,
  ): FmpHandshakeResult {
    if (this.role !== "responder") throw new Error("only responder handles Msg1");
    if (this.state === "established") {
      if (
        this.establishedMsg1
        && this.establishedMsg2
        && bytesEqual(packet, this.establishedMsg1)
        && this.remotePubkey
      ) {
        return {
          reply: new Uint8Array(this.establishedMsg2),
          established: true,
          remotePubkey: this.remotePubkey,
        };
      }
      throw new Error("unexpected FMP Msg1 after establishment");
    }
    if (!this.hs) throw new Error("noise handshake state missing");
    const msg1 = decodeFmpMsg1(packet);
    const payload = this.hs.readMessage(msg1.noiseMsg1);
    if (payload.length !== EPOCH_PAYLOAD_LEN) {
      throw new Error("noise IK msg1 inner payload must be 8 bytes");
    }
    this.remoteEpoch = new Uint8Array(payload);
    this.remoteSessionIdx = msg1.senderIdx;
    const rs = this.hs.getRemoteStatic();
    if (!rs) throw new Error("noise IK responder did not capture remote static");
    this.remotePubkey = rs;
    const noiseMsg2 = this.hs.writeMessage(this.localEpoch);
    if (noiseMsg2.length !== NOISE_IK_MSG2_LEN) {
      throw new Error(`noise IK msg2 size ${noiseMsg2.length} != ${NOISE_IK_MSG2_LEN}`);
    }
    const reply = encodeFmpMsg2({
      senderIdx: this.localSessionIdx,
      receiverIdx: msg1.senderIdx,
      noiseMsg2,
    });
    this.establishedMsg1 = new Uint8Array(packet);
    this.establishedMsg2 = new Uint8Array(reply);
    this.finalize();
    return { reply, established: true, remotePubkey: rs };
  }

  handleMsg2(packet: Uint8Array): FmpHandshakeResult {
    if (this.role !== "initiator") throw new Error("only initiator handles Msg2");
    if (this.state === "established") {
      if (this.establishedMsg2 && bytesEqual(packet, this.establishedMsg2)) {
        return { established: true, remotePubkey: this.remotePubkey! };
      }
      throw new Error("unexpected FMP Msg2 after establishment");
    }
    if (!this.hs) throw new Error("noise handshake state missing");
    const msg2 = decodeFmpMsg2(packet);
    if (msg2.receiverIdx !== this.localSessionIdx) {
      throw new Error("FMP Msg2 receiver_idx mismatch");
    }
    const payload = this.hs.readMessage(msg2.noiseMsg2);
    if (payload.length !== EPOCH_PAYLOAD_LEN) {
      throw new Error("noise IK msg2 inner payload must be 8 bytes");
    }
    this.remoteEpoch = new Uint8Array(payload);
    this.remoteSessionIdx = msg2.senderIdx;
    this.establishedMsg2 = new Uint8Array(packet);
    this.finalize();
    return { established: true, remotePubkey: this.remotePubkey! };
  }

  private finalize(): void {
    if (!this.hs) throw new Error("noise handshake state missing");
    const { tx, rx } = this.hs.splitTxRx();
    this.tx = tx;
    this.rx = rx;
    this.sessionStartMs = performance.now();
    this.state = "established";
    this.hs = undefined;
  }

  encryptOutgoing(payload: Uint8Array, msgType = FMP_INNER_DATA): Uint8Array {
    if (this.state !== "established" || !this.tx || this.remoteSessionIdx === undefined) {
      throw new Error("FMP link not established");
    }
    if (this.txCounter >= 0xffff_ffff_ffff_ffffn) throw new Error("FMP nonce exhausted");
    const innerLen = 5 + payload.length;
    if (innerLen > MAX_TRANSPORT_PLAINTEXT) throw new RangeError("Noise plaintext too large");
    const counter = this.txCounter++;
    const out = new Uint8Array(FMP_ESTABLISHED_HEADER_LEN + innerLen + FMP_AEAD_TAG_LEN);
    writeFmpEstablishedHeader(
      out,
      { flags: this.currentKBit ? FMP_FLAG_KEY_EPOCH : 0, receiverIdx: this.remoteSessionIdx, counter },
      innerLen,
    );
    writeU32le(out, FMP_ESTABLISHED_HEADER_LEN, Math.floor(performance.now() - this.sessionStartMs) >>> 0);
    out[FMP_ESTABLISHED_HEADER_LEN + 4] = msgType & 0xff;
    out.set(payload, FMP_ESTABLISHED_HEADER_LEN + 5);
    // Use the explicit u64 frame counter as the AEAD nonce, encrypting in-place.
    aeadSealInto(
      this.tx.getKey(),
      counter,
      out.subarray(FMP_ESTABLISHED_HEADER_LEN, FMP_ESTABLISHED_HEADER_LEN + innerLen),
      out.subarray(0, FMP_ESTABLISHED_HEADER_LEN),
      out.subarray(FMP_ESTABLISHED_HEADER_LEN),
    );
    return out;
  }

  encryptKeepalive(): Uint8Array {
    return this.encryptOutgoing(new Uint8Array(0), FMP_INNER_KEEPALIVE);
  }

  decryptIncoming(packet: Uint8Array): { msgType: number; payload: Uint8Array } {
    return this.decryptParsed(parseFmpEstablished(packet));
  }

  /** Internal hot-path decrypt when the caller already parsed the outer frame. */
  decryptParsed(
    est: FmpEstablished & { aad: Uint8Array },
  ): { msgType: number; payload: Uint8Array } {
    if (this.state !== "established" || !this.rx) {
      throw new Error("FMP link not established");
    }
    if (est.receiverIdx !== this.localSessionIdx) {
      throw new Error("FMP Established receiver_idx mismatch");
    }
    if (!this.rxReplay.check(est.counter)) {
      throw new Error("FMP replay/duplicate counter");
    }
    let timestamp = 0;
    let msgType = 0;
    let payload: Uint8Array | undefined;
    aeadOpenExtract(
      this.rx.getKey(),
      est.counter,
      est.ciphertext,
      est.aad,
      (plaintext) => {
        if (plaintext.length < 5) return;
        timestamp = readU32le(plaintext, 0);
        msgType = plaintext[4]!;
        payload = plaintext.slice(5);
      },
    );
    this.rxReplay.accept(est.counter);
    this.currentKBit = (est.flags & FMP_FLAG_KEY_EPOCH) !== 0;
    if (!payload) throw new Error("FMP inner packet too short");
    this.receiverReports.recordPacket(
      est.counter,
      timestamp,
      est.aad.length + est.ciphertext.length,
      performance.now(),
      (est.flags & 0x02) !== 0,
    );
    return { msgType, payload };
  }

  /** Report on this authenticated key/counter epoch; no timer or RR replies. */
  receiverReportFor(senderReport: Uint8Array): Uint8Array | undefined {
    if (this.state !== "established") return undefined;
    return this.receiverReports.forSenderReport(senderReport, performance.now());
  }

  close(): void {
    this.state = "closed";
  }
}

export { FMP_PHASE_ESTABLISHED, FMP_PHASE_MSG1, FMP_PHASE_MSG2 };

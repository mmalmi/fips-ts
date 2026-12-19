/**
 * FSP end-to-end session — same Rust-compatible wire envelope as before,
 * with the inner handshake now using the real Noise_XK_secp256k1_ChaChaPoly_SHA256
 * pattern. 8-byte epoch payloads at handshake steps 2 and 3 (XK msg1 has no
 * payload).
 */
import { aeadOpenExtract, aeadSealInto, MAX_TRANSPORT_PLAINTEXT } from "../crypto/aead.js";
import { ReplayWindow } from "../crypto/replay.js";
import { readU16le, readU32le, writeU16le, writeU32le } from "../codec/binary.js";
import { bytesEqual, toHex } from "../codec/hex.js";
import { NoiseHandshake } from "../noise/index.js";
import { deriveNodeAddr } from "../nodeaddr/index.js";
import { decodeSessionAck, decodeSessionMsg3, decodeSessionSetup, encodeSessionAck, encodeSessionMsg3, encodeSessionSetup, SESSION_FLAG_DIRECT_FSP_TRANSPORT, } from "../protocol/session.js";
import { allocateFspEstablishedFrame, decodeFspHandshake, encodeFspHandshake, FSP_ESTABLISHED_HEADER_LEN, FSP_INNER_HEADER_LEN, FSP_MSG_DATA, FSP_MSG_ENDPOINT_DATA, FSP_MSG_KEEPALIVE, FSP_FLAG_DIRECT_TRANSPORT, FSP_FLAG_CP, FSP_FLAG_K, NOISE_XK_MSG1_LEN, NOISE_XK_MSG2_LEN, NOISE_XK_MSG3_LEN, parseFspEstablished, } from "./wire.js";
const EPOCH_LEN = 8;
const EMPTY_BYTES = new Uint8Array(0);
export class FspSession {
    identity;
    role;
    remotePubkey;
    remoteEpoch;
    authenticatedPeerId;
    /** X-only identity proven by this handshake, retained across close. */
    get peerId() { return this.authenticatedPeerId; }
    /** Peer coordinates from SessionSetup/SessionAck, exposed only after authentication. */
    get authenticatedRemoteCoords() { return this.remoteCoords; }
    localEpoch;
    strictClient;
    hs;
    tx;
    rx;
    receivedSessionSetup;
    sentSessionAck;
    receivedSessionAck;
    sentSessionMsg3;
    establishedMsg3;
    pendingRemoteDirectFspTransport = false;
    remoteDirectFspTransport = false;
    pendingRemoteCoords;
    remoteCoords;
    txCounter = 0n;
    sessionStartMs = 0;
    /** Same wrapping clock as our encrypted timestamp field. */
    elapsedMs(now) { return Math.floor(now - this.sessionStartMs) >>> 0; }
    replay = new ReplayWindow();
    state = "init";
    constructor(init) {
        this.identity = init.identity;
        this.role = init.role;
        this.strictClient = init.strictClient ?? false;
        this.localEpoch = init.localEpoch ? new Uint8Array(init.localEpoch) : new Uint8Array(EPOCH_LEN);
        if (this.localEpoch.length !== EPOCH_LEN) {
            throw new Error(`FSP local epoch must be ${EPOCH_LEN} bytes`);
        }
        if (init.remotePubkey)
            this.remotePubkey = init.remotePubkey;
        this.hs = new NoiseHandshake({
            pattern: "XK",
            role: init.role,
            identity: init.identity,
            remoteStatic: init.remotePubkey,
            ephemeralOverride: init.ephemeralOverride,
        });
    }
    get remoteSupportsDirectFspTransport() {
        return this.remoteDirectFspTransport;
    }
    buildMsg1(_rand) {
        const noiseMsg = this.writeXkMsg1("only initiator builds XK msg1");
        return encodeFspHandshake({ phase: 1, noiseMsg });
    }
    buildSessionSetup(_rand, srcCoords, destCoords) {
        const noiseMsg = this.writeXkMsg1("only initiator builds SessionSetup");
        return encodeSessionSetup({
            srcCoords: this.strictClient ? [this.identity.nodeAddr] : normalizeCoords(srcCoords),
            destCoords: this.strictClient ? [deriveNodeAddr(this.remotePubkey)] : normalizeCoords(destCoords),
            flags: 0,
            handshakePayload: noiseMsg,
        });
    }
    handleMsg1(packet, _rand) {
        if (this.role !== "responder")
            throw new Error("only responder handles XK msg1");
        const frame = decodeFspHandshake(packet);
        if (frame.phase !== 1)
            throw new Error("expected XK msg1");
        return encodeFspHandshake({ phase: 2, noiseMsg: this.respondToXkMsg1(frame.noiseMsg) });
    }
    handleSessionSetup(packet, _rand, localCoords, remoteNodeAddr) {
        if (this.role !== "responder")
            throw new Error("only responder handles SessionSetup");
        if (this.receivedSessionSetup) {
            if (bytesEqual(packet, this.receivedSessionSetup) && this.sentSessionAck) {
                return new Uint8Array(this.sentSessionAck);
            }
            throw new Error("unexpected FSP SessionSetup after handshake start");
        }
        const setup = decodeSessionSetup(packet);
        if (setup.handshakePayload.length !== NOISE_XK_MSG1_LEN)
            throw new Error("bad XK msg1 length");
        const noiseMsg = this.respondToXkMsg1(setup.handshakePayload);
        // XK Msg1 does not yet authenticate the initiator's static identity.
        this.pendingRemoteDirectFspTransport = (setup.flags & SESSION_FLAG_DIRECT_FSP_TRANSPORT) !== 0;
        this.pendingRemoteCoords = setup.srcCoords.map((entry) => new Uint8Array(entry));
        const reply = encodeSessionAck({
            srcCoords: this.strictClient ? [this.identity.nodeAddr] : normalizeCoords(localCoords),
            destCoords: this.strictClient ? (remoteNodeAddr ? [remoteNodeAddr] : setup.srcCoords.slice(0, 1)) : setup.srcCoords,
            flags: 0,
            handshakePayload: noiseMsg,
        });
        this.state = "handshaking";
        this.receivedSessionSetup = new Uint8Array(packet);
        this.sentSessionAck = new Uint8Array(reply);
        return reply;
    }
    matchesSessionSetup(packet) {
        return this.receivedSessionSetup !== undefined && bytesEqual(packet, this.receivedSessionSetup);
    }
    handleMsg2(packet, _rand) {
        if (this.role !== "initiator")
            throw new Error("only initiator handles XK msg2");
        const frame = decodeFspHandshake(packet);
        if (frame.phase !== 2)
            throw new Error("expected XK msg2");
        const noiseMsg = this.completeInitiatorXk(frame.noiseMsg);
        this.finalize();
        return encodeFspHandshake({ phase: 3, noiseMsg });
    }
    handleSessionAck(packet, _rand) {
        if (this.role !== "initiator")
            throw new Error("only initiator handles SessionAck");
        if (this.receivedSessionAck) {
            if (bytesEqual(packet, this.receivedSessionAck) && this.sentSessionMsg3) {
                return new Uint8Array(this.sentSessionMsg3);
            }
            throw new Error("unexpected FSP SessionAck after establishment");
        }
        const ack = decodeSessionAck(packet);
        const noiseMsg = this.completeInitiatorXk(ack.handshakePayload);
        this.remoteDirectFspTransport = (ack.flags & SESSION_FLAG_DIRECT_FSP_TRANSPORT) !== 0;
        this.remoteCoords = ack.srcCoords.map((entry) => new Uint8Array(entry));
        const reply = encodeSessionMsg3({ flags: 0, handshakePayload: noiseMsg });
        this.receivedSessionAck = new Uint8Array(packet);
        this.sentSessionMsg3 = new Uint8Array(reply);
        this.finalize();
        return reply;
    }
    handleMsg3(packet) {
        if (this.role !== "responder")
            throw new Error("only responder handles XK msg3");
        if (this.checkEstablishedMsg3Replay(packet))
            return;
        const frame = decodeFspHandshake(packet);
        if (frame.phase !== 3)
            throw new Error("expected XK msg3");
        this.completeResponderXk(frame.noiseMsg, packet, false);
    }
    handleSessionMsg3(packet) {
        if (this.role !== "responder")
            throw new Error("only responder handles SessionMsg3");
        if (this.checkEstablishedMsg3Replay(packet))
            return;
        const msg3 = decodeSessionMsg3(packet);
        this.completeResponderXk(msg3.handshakePayload, packet, true);
    }
    encryptDatagram(data, flags = 0, coords) {
        if (!Number.isInteger(data.srcPort) || data.srcPort < 0 || data.srcPort > 0xffff) {
            throw new RangeError(`u16 out of range: ${data.srcPort}`);
        }
        if (!Number.isInteger(data.dstPort) || data.dstPort < 0 || data.dstPort > 0xffff) {
            throw new RangeError(`u16 out of range: ${data.dstPort}`);
        }
        return this.sealMessage(FSP_MSG_DATA, data.payload, flags, coords, data.srcPort, data.dstPort);
    }
    encryptEndpointData(payload, flags = 0) {
        return this.encryptMessage(FSP_MSG_ENDPOINT_DATA, payload, flags);
    }
    encryptMessage(msgType, payload, flags = 0, coords) {
        if (!Number.isInteger(msgType) || msgType < 0 || msgType > 0xff) {
            throw new Error("FSP message type must be one byte");
        }
        return this.sealMessage(msgType, payload, flags, coords);
    }
    encryptKeepalive(flags = 0) {
        return this.encryptMessage(FSP_MSG_KEEPALIVE, EMPTY_BYTES, flags);
    }
    decryptIncoming(packet, onAuthenticated) {
        if (this.state !== "established" || !this.rx)
            throw new Error("FSP not established");
        const est = parseFspEstablished(packet, false);
        const decoded = this.decryptParsed(est);
        if (decoded.bytes >= FSP_INNER_HEADER_LEN) {
            onAuthenticated?.({ counter: est.counter, timestamp: decoded.timestamp, bytes: decoded.bytes });
        }
        if (decoded.error)
            throw new Error(decoded.error);
        if (decoded.data)
            return { msgType: decoded.msgType, data: decoded.data };
        if (decoded.endpointData) {
            return { msgType: decoded.msgType, endpointData: decoded.endpointData, payload: decoded.payload };
        }
        return { msgType: decoded.msgType, payload: decoded.payload };
    }
    /**
     * Internal hot-path decrypt when the caller already parsed the outer frame.
     * Throws on AEAD/replay failure; returns `error` only for authenticated-but-malformed inner frames.
     */
    decryptParsed(est) {
        if (this.state !== "established" || !this.rx)
            throw new Error("FSP not established");
        if (!this.replay.check(est.counter))
            throw new Error("FSP replay/duplicate counter");
        let msgType = 0;
        let timestamp = 0;
        let bytes = 0;
        let data;
        let endpointData;
        let payload;
        let error;
        aeadOpenExtract(this.rx.getKey(), est.counter, est.ciphertext, est.aad, (plaintext) => {
            bytes = plaintext.length;
            if (bytes < FSP_INNER_HEADER_LEN) {
                error = "FSP inner packet too short";
                return;
            }
            timestamp = readU32le(plaintext, 0);
            msgType = plaintext[4];
            if (msgType === FSP_MSG_DATA) {
                if (bytes < FSP_INNER_HEADER_LEN + 4) {
                    error = "DataPacket too short";
                    return;
                }
                data = {
                    srcPort: readU16le(plaintext, FSP_INNER_HEADER_LEN),
                    dstPort: readU16le(plaintext, FSP_INNER_HEADER_LEN + 2),
                    payload: plaintext.slice(FSP_INNER_HEADER_LEN + 4),
                };
                return;
            }
            payload = plaintext.slice(FSP_INNER_HEADER_LEN);
            if (msgType === FSP_MSG_ENDPOINT_DATA)
                endpointData = payload;
        });
        this.replay.accept(est.counter);
        return { msgType, timestamp, bytes, data, endpointData, payload, error };
    }
    close() {
        this.state = "closed";
        this.hs = undefined;
        this.tx = undefined;
        this.rx = undefined;
        this.pendingRemoteCoords = undefined;
    }
    writeXkMsg1(roleErr) {
        if (this.role !== "initiator")
            throw new Error(roleErr);
        if (!this.remotePubkey)
            throw new Error("initiator needs remote pubkey");
        if (!this.hs)
            throw new Error("noise handshake state missing");
        this.state = "handshaking";
        const noiseMsg = this.hs.writeMessage(EMPTY_BYTES);
        if (noiseMsg.length !== NOISE_XK_MSG1_LEN) {
            throw new Error(`XK msg1 size ${noiseMsg.length} != ${NOISE_XK_MSG1_LEN}`);
        }
        return noiseMsg;
    }
    respondToXkMsg1(noiseMsg1) {
        if (!this.hs)
            throw new Error("noise handshake state missing");
        const payload = this.hs.readMessage(noiseMsg1);
        if (payload.length !== 0)
            throw new Error("XK msg1 inner payload must be empty");
        const noiseMsg = this.hs.writeMessage(this.localEpoch);
        if (noiseMsg.length !== NOISE_XK_MSG2_LEN) {
            throw new Error(`XK msg2 size ${noiseMsg.length} != ${NOISE_XK_MSG2_LEN}`);
        }
        return noiseMsg;
    }
    completeInitiatorXk(noiseMsg2) {
        if (!this.hs)
            throw new Error("noise handshake state missing");
        if (noiseMsg2.length !== NOISE_XK_MSG2_LEN)
            throw new Error("bad XK msg2 length");
        const payload = this.hs.readMessage(noiseMsg2);
        if (payload.length !== EPOCH_LEN)
            throw new Error("XK msg2 inner payload must be 8 bytes");
        this.remoteEpoch = new Uint8Array(payload);
        const noiseMsg = this.hs.writeMessage(this.localEpoch);
        if (noiseMsg.length !== NOISE_XK_MSG3_LEN) {
            throw new Error(`XK msg3 size ${noiseMsg.length} != ${NOISE_XK_MSG3_LEN}`);
        }
        return noiseMsg;
    }
    checkEstablishedMsg3Replay(packet) {
        if (this.state !== "established")
            return false;
        if (this.establishedMsg3 && bytesEqual(packet, this.establishedMsg3))
            return true;
        throw new Error("unexpected FSP Msg3 after establishment");
    }
    completeResponderXk(noiseMsg3, packet, promoteDirect) {
        if (!this.hs)
            throw new Error("noise handshake state missing");
        if (noiseMsg3.length !== NOISE_XK_MSG3_LEN)
            throw new Error("bad XK msg3 length");
        const payload = this.hs.readMessage(noiseMsg3);
        if (payload.length !== EPOCH_LEN)
            throw new Error("XK msg3 inner payload must be 8 bytes");
        this.remoteEpoch = new Uint8Array(payload);
        const rs = this.hs.getRemoteStatic();
        if (!rs)
            throw new Error("XK responder did not capture remote static");
        this.remotePubkey = rs;
        if (promoteDirect) {
            this.remoteDirectFspTransport = this.pendingRemoteDirectFspTransport;
            this.remoteCoords = this.pendingRemoteCoords;
        }
        this.pendingRemoteCoords = undefined;
        this.establishedMsg3 = new Uint8Array(packet);
        this.finalize();
    }
    finalize() {
        if (!this.hs)
            throw new Error("noise handshake state missing");
        const remoteStatic = this.hs.getRemoteStatic();
        if (!remoteStatic || remoteStatic.length !== 33) {
            throw new Error("missing authenticated compressed peer key");
        }
        const { tx, rx } = this.hs.splitTxRx();
        this.authenticatedPeerId = toHex(remoteStatic.subarray(1));
        this.tx = tx;
        this.rx = rx;
        this.sessionStartMs = performance.now();
        this.state = "established";
        this.hs = undefined;
    }
    sealMessage(msgType, payload, flags, coords, srcPort, dstPort) {
        if (this.state !== "established" || !this.tx)
            throw new Error("FSP not established");
        if (this.txCounter >= 0xffffffffffffffffn)
            throw new Error("FSP nonce exhausted");
        validateEstablishedFlags(flags);
        if (coords) {
            flags |= FSP_FLAG_CP;
            if (this.strictClient) {
                coords = {
                    srcCoords: [this.identity.nodeAddr],
                    destCoords: this.remotePubkey ? [deriveNodeAddr(this.remotePubkey)] : [],
                };
            }
        }
        const hasPorts = srcPort !== undefined;
        const innerLen = FSP_INNER_HEADER_LEN + (hasPorts ? 4 : 0) + payload.length;
        if (innerLen > MAX_TRANSPORT_PLAINTEXT)
            throw new RangeError("Noise plaintext too large");
        const counter = this.txCounter++;
        const { frame, payloadOffset } = allocateFspEstablishedFrame({ flags, counter }, innerLen, coords);
        writeU32le(frame, payloadOffset, Math.floor(performance.now() - this.sessionStartMs) >>> 0);
        frame[payloadOffset + 4] = msgType & 0xff;
        frame[payloadOffset + 5] = 0;
        if (hasPorts) {
            writeU16le(frame, payloadOffset + FSP_INNER_HEADER_LEN, srcPort);
            writeU16le(frame, payloadOffset + FSP_INNER_HEADER_LEN + 2, dstPort);
            frame.set(payload, payloadOffset + FSP_INNER_HEADER_LEN + 4);
        }
        else {
            frame.set(payload, payloadOffset + FSP_INNER_HEADER_LEN);
        }
        aeadSealInto(this.tx.getKey(), counter, frame.subarray(payloadOffset, payloadOffset + innerLen), frame.subarray(0, FSP_ESTABLISHED_HEADER_LEN), frame.subarray(payloadOffset));
        return frame;
    }
}
function validateEstablishedFlags(flags) {
    if (!Number.isInteger(flags) || flags < 0 || flags > 0xff) {
        throw new Error("FSP flags must be one byte");
    }
    if ((flags & ~(FSP_FLAG_DIRECT_TRANSPORT | FSP_FLAG_K)) !== 0) {
        throw new Error("unsupported FSP established flags");
    }
}
function normalizeCoords(coords) {
    return coords instanceof Uint8Array ? [coords] : coords;
}

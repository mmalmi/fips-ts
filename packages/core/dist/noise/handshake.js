/**
 * Noise HandshakeState for the two patterns FIPS uses:
 *
 *   Noise_IK_secp256k1_ChaChaPoly_SHA256
 *     <- s
 *     ...
 *     -> e, es, s, ss
 *     <- e, ee, se
 *
 *   Noise_XK_secp256k1_ChaChaPoly_SHA256
 *     <- s
 *     ...
 *     -> e
 *     <- e, ee
 *     -> s, se
 *
 * DH function: secp256k1 ECDH. Public keys are 33-byte compressed; the
 * shared-secret material is the 32-byte x-coordinate.
 *
 * AEAD: ChaCha20-Poly1305; nonce = 4×0 || u64 LE counter (matches Rust FIPS).
 * HASH: SHA-256.
 */
import { secp256k1 } from "@noble/curves/secp256k1";
import { randomBytes } from "@noble/hashes/utils";
import { concatBytes } from "../codec/hex.js";
import { ecdh } from "../identity/index.js";
import { SymmetricState } from "./symmetricState.js";
const DHLEN = 33; // compressed pubkey size in our wire format
const HASHLEN = 32;
const TAGLEN = 16;
const PROTOCOL_NAMES = {
    IK: "Noise_IK_secp256k1_ChaChaPoly_SHA256",
    XK: "Noise_XK_secp256k1_ChaChaPoly_SHA256",
};
function deriveKeyPair(priv) {
    return { priv, pub: secp256k1.getPublicKey(priv, true) };
}
function genKeyPair(override) {
    if (override) {
        if (override.length !== 32)
            throw new Error("ephemeral override must be 32 bytes");
        return deriveKeyPair(override);
    }
    return deriveKeyPair(randomBytes(32));
}
/**
 * NoiseHandshake state machine. `writeMessage` and `readMessage` advance one
 * pattern step at a time. Call `split()` after the final step to obtain a pair
 * of CipherStates `(initiatorTx, responderTx)`.
 */
export class NoiseHandshake {
    pattern;
    role;
    ss;
    s; // local static
    e; // local ephemeral
    rs; // remote static (33)
    re; // remote ephemeral (33)
    ephemeralOverride;
    step = 0;
    constructor(init) {
        this.pattern = init.pattern;
        this.role = init.role;
        this.s = init.identity.publicKey.length === DHLEN
            ? { priv: init.identity.secretKey, pub: init.identity.publicKey }
            : deriveKeyPair(init.identity.secretKey);
        this.rs = init.remoteStatic;
        this.ephemeralOverride = init.ephemeralOverride;
        const protocol = PROTOCOL_NAMES[init.pattern];
        this.ss = new SymmetricState(protocol);
        // Pre-message: `<- s` means the responder's static is known to both before
        // the handshake. Both sides MixHash(responder_static).
        //
        // FIPS-specific: normalize the parity byte to 0x02 before hashing. The
        // initiator may only have the x-only key (e.g., from an npub) and not
        // know the responder's true parity, so both sides hash the same bytes
        // regardless of parity. This does NOT affect ECDH (which already hashes
        // only the x-coordinate) or `e`/`s` bytes on the wire.
        const responderStatic = this.role === "responder" ? this.s.pub : this.rs;
        if (!responderStatic) {
            throw new Error("noise IK/XK initiator must know responder's static pubkey");
        }
        if (responderStatic.length !== DHLEN
            || (responderStatic[0] !== 0x02 && responderStatic[0] !== 0x03)) {
            throw new Error("noise responder static pubkey must be 33-byte compressed secp256k1 key");
        }
        const normalized = new Uint8Array(responderStatic);
        normalized[0] = 0x02;
        this.ss.mixHash(normalized);
    }
    /** Returns the running handshake hash for diagnostics. */
    getHandshakeHash() {
        return this.ss.getHandshakeHash();
    }
    /** Build the next outbound handshake message, encrypting the given payload. */
    writeMessage(payload) {
        const tokens = this.tokensForStep(this.step);
        if (!this.isSenderForStep(this.step)) {
            throw new Error(`not our turn to write at step ${this.step}`);
        }
        let out = new Uint8Array(0);
        for (const tok of tokens) {
            switch (tok) {
                case "e": {
                    this.e = genKeyPair(this.ephemeralOverride);
                    out = concatBytes(out, this.e.pub);
                    this.ss.mixHash(this.e.pub);
                    break;
                }
                case "s": {
                    const enc = this.ss.encryptAndHash(this.s.pub);
                    out = concatBytes(out, enc);
                    break;
                }
                case "ee":
                    this.dh("ee");
                    break;
                case "es":
                    this.dh("es");
                    break;
                case "se":
                    this.dh("se");
                    break;
                case "ss":
                    this.dh("ss");
                    break;
                default:
                    throw new Error(`unknown token ${tok}`);
            }
        }
        // FIPS-specific: only XK message 1 (step 0) omits the trailing payload AEAD
        // when there is no payload (matches Rust write_xk_message_1, which emits a
        // 33-byte msg without an empty-payload tag). All other steps carry an AEAD
        // payload that authenticates the handshake transcript.
        if (payload.length > 0 || !(this.pattern === "XK" && this.step === 0)) {
            const encPayload = this.ss.encryptAndHash(payload);
            out = concatBytes(out, encPayload);
        }
        this.step += 1;
        return out;
    }
    /** Consume an inbound handshake message; returns the plaintext payload. */
    readMessage(message) {
        // Reading mixes DH keys before authenticating the whole message. Failed
        // authentication must not poison a pending handshake retained for retry.
        const previous = { ss: this.ss.clone(), rs: this.rs, re: this.re, step: this.step };
        try {
            return this.readMessageInPlace(message);
        }
        catch (error) {
            this.ss = previous.ss;
            this.rs = previous.rs;
            this.re = previous.re;
            this.step = previous.step;
            throw error;
        }
    }
    readMessageInPlace(message) {
        const tokens = this.tokensForStep(this.step);
        if (this.isSenderForStep(this.step)) {
            throw new Error(`not our turn to read at step ${this.step}`);
        }
        let off = 0;
        for (const tok of tokens) {
            switch (tok) {
                case "e": {
                    if (message.length - off < DHLEN) {
                        throw new Error("noise: short message reading e");
                    }
                    this.re = message.subarray(off, off + DHLEN);
                    off += DHLEN;
                    this.ss.mixHash(this.re);
                    break;
                }
                case "s": {
                    const encLen = this.ss.cipherHasKey() ? DHLEN + TAGLEN : DHLEN;
                    if (message.length - off < encLen) {
                        throw new Error("noise: short message reading s");
                    }
                    const encS = message.subarray(off, off + encLen);
                    off += encLen;
                    this.rs = this.ss.decryptAndHash(encS);
                    if (this.rs.length !== DHLEN) {
                        throw new Error("noise: decrypted s is wrong length");
                    }
                    break;
                }
                case "ee":
                    this.dh("ee");
                    break;
                case "es":
                    this.dh("es");
                    break;
                case "se":
                    this.dh("se");
                    break;
                case "ss":
                    this.dh("ss");
                    break;
                default:
                    throw new Error(`unknown token ${tok}`);
            }
        }
        const remaining = message.subarray(off);
        // Symmetric to writeMessage: only XK message 1 (step 0) may omit the
        // trailing AEAD payload (matching Rust read_xk_message_1). Every other step
        // must decrypt and authenticate its trailing payload (at least a 16-byte
        // AEAD tag when a key is set) so empty messages cannot bypass auth.
        const payload = remaining.length === 0 && this.pattern === "XK" && this.step === 0
            ? new Uint8Array(0)
            : this.ss.decryptAndHash(remaining);
        this.step += 1;
        return payload;
    }
    /** Returns `(tx, rx)` where `tx` is for sending from our role. */
    splitTxRx() {
        const finalStep = this.pattern === "IK" ? 2 : 3;
        if (this.step !== finalStep) {
            throw new Error(`noise ${this.pattern} handshake incomplete at step ${this.step}`);
        }
        const [c1, c2] = this.ss.split();
        if (this.role === "initiator")
            return { tx: c1, rx: c2 };
        return { tx: c2, rx: c1 };
    }
    /** Remote static, captured during the handshake (for IK responder etc.). */
    getRemoteStatic() {
        return this.rs?.slice();
    }
    tokensForStep(step) {
        if (this.pattern === "IK") {
            if (step === 0)
                return ["e", "es", "s", "ss"];
            if (step === 1)
                return ["e", "ee", "se"];
        }
        else if (this.pattern === "XK") {
            // Standard Noise XK:  -> e, es    <- e, ee    -> s, se
            if (step === 0)
                return ["e", "es"];
            if (step === 1)
                return ["e", "ee"];
            if (step === 2)
                return ["s", "se"];
        }
        throw new Error(`no tokens for ${this.pattern} step ${step}`);
    }
    isSenderForStep(step) {
        // Both IK and XK alternate initiator/responder starting with initiator at step 0.
        return (step % 2 === 0) === (this.role === "initiator");
    }
    dh(token) {
        let priv;
        let pub;
        switch (token) {
            case "ee":
                priv = this.e.priv;
                pub = this.re;
                break;
            case "es":
                if (this.role === "initiator") {
                    priv = this.e.priv;
                    pub = this.rs;
                }
                else {
                    priv = this.s.priv;
                    pub = this.re;
                }
                break;
            case "se":
                // Rust FIPS deviates from Noise spec for `se` in IK msg2: it
                // computes DH(e_initiator, s_responder) — same operands as `es`,
                // mixed in a second time. For Rust interop on the IK pattern we
                // match that behavior. XK msg3 `se` uses the standard Noise
                // semantics (DH between initiator's static and responder's
                // ephemeral). See ~/src/fips/crates/fips-core/src/noise/handshake.rs
                // write_message_2 / read_message_2.
                if (this.pattern === "IK") {
                    if (this.role === "initiator") {
                        priv = this.e.priv;
                        pub = this.rs;
                    }
                    else {
                        priv = this.s.priv;
                        pub = this.re;
                    }
                }
                else if (this.role === "initiator") {
                    priv = this.s.priv;
                    pub = this.re;
                }
                else {
                    priv = this.e.priv;
                    pub = this.rs;
                }
                break;
            case "ss":
                priv = this.s.priv;
                pub = this.rs;
                break;
        }
        const shared = ecdh(priv, pub); // 32-byte x-coordinate
        if (shared.length !== HASHLEN) {
            throw new Error("noise DH must produce 32-byte output");
        }
        this.ss.mixKey(shared);
    }
}
//# sourceMappingURL=handshake.js.map
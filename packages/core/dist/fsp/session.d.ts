/**
 * FSP end-to-end session — same Rust-compatible wire envelope as before,
 * with the inner handshake now using the real Noise_XK_secp256k1_ChaChaPoly_SHA256
 * pattern. 8-byte epoch payloads at handshake steps 2 and 3 (XK msg1 has no
 * payload).
 */
import type { FipsIdentity } from "../identity/index.js";
import { type NodeAddr } from "../nodeaddr/index.js";
import { type DataPacket, type FspEstablished, type ParsedFspEstablished } from "./wire.js";
export type FspRole = "initiator" | "responder";
export interface FspSessionInit {
    identity: FipsIdentity;
    remotePubkey?: Uint8Array;
    role: FspRole;
    ephemeralOverride?: Uint8Array;
    localEpoch?: Uint8Array;
    strictClient?: boolean;
}
export interface DecryptedFspRecord {
    msgType: number;
    timestamp: number;
    bytes: number;
    data?: DataPacket;
    endpointData?: Uint8Array;
    payload?: Uint8Array;
    error?: string;
}
export declare class FspSession {
    readonly identity: FipsIdentity;
    readonly role: FspRole;
    remotePubkey?: Uint8Array;
    remoteEpoch?: Uint8Array;
    private authenticatedPeerId?;
    /** X-only identity proven by this handshake, retained across close. */
    get peerId(): string | undefined;
    /** Peer coordinates from SessionSetup/SessionAck, exposed only after authentication. */
    get authenticatedRemoteCoords(): NodeAddr[] | undefined;
    private readonly localEpoch;
    private readonly strictClient;
    private hs?;
    private tx?;
    private rx?;
    private receivedSessionSetup?;
    private sentSessionAck?;
    private receivedSessionAck?;
    private sentSessionMsg3?;
    private establishedMsg3?;
    private pendingRemoteDirectFspTransport;
    private remoteDirectFspTransport;
    private pendingRemoteCoords?;
    private remoteCoords?;
    private txCounter;
    private sessionStartMs;
    /** Same wrapping clock as our encrypted timestamp field. */
    elapsedMs(now: number): number;
    private replay;
    state: "init" | "handshaking" | "established" | "closed";
    constructor(init: FspSessionInit);
    get remoteSupportsDirectFspTransport(): boolean;
    buildMsg1(_rand: (n: number) => Uint8Array): Uint8Array;
    buildSessionSetup(_rand: (n: number) => Uint8Array, srcCoords: NodeAddr | NodeAddr[], destCoords: NodeAddr | NodeAddr[]): Uint8Array;
    handleMsg1(packet: Uint8Array, _rand: (n: number) => Uint8Array): Uint8Array;
    handleSessionSetup(packet: Uint8Array, _rand: (n: number) => Uint8Array, localCoords: NodeAddr | NodeAddr[], remoteNodeAddr?: NodeAddr): Uint8Array;
    matchesSessionSetup(packet: Uint8Array): boolean;
    handleMsg2(packet: Uint8Array, _rand: (n: number) => Uint8Array): Uint8Array;
    handleSessionAck(packet: Uint8Array, _rand: (n: number) => Uint8Array): Uint8Array;
    handleMsg3(packet: Uint8Array): void;
    handleSessionMsg3(packet: Uint8Array): void;
    encryptDatagram(data: DataPacket, flags?: number, coords?: Pick<FspEstablished, "srcCoords" | "destCoords">): Uint8Array;
    encryptEndpointData(payload: Uint8Array, flags?: number): Uint8Array;
    encryptMessage(msgType: number, payload: Uint8Array, flags?: number, coords?: Pick<FspEstablished, "srcCoords" | "destCoords">): Uint8Array;
    encryptKeepalive(flags?: number): Uint8Array;
    decryptIncoming(packet: Uint8Array, onAuthenticated?: (received: {
        counter: bigint;
        timestamp: number;
        bytes: number;
    }) => void): {
        msgType: number;
        data?: DataPacket;
        endpointData?: Uint8Array;
        payload?: Uint8Array;
    };
    /**
     * Internal hot-path decrypt when the caller already parsed the outer frame.
     * Throws on AEAD/replay failure; returns `error` only for authenticated-but-malformed inner frames.
     */
    decryptParsed(est: ParsedFspEstablished): DecryptedFspRecord;
    close(): void;
    private writeXkMsg1;
    private respondToXkMsg1;
    private completeInitiatorXk;
    private checkEstablishedMsg3Replay;
    private completeResponderXk;
    private finalize;
    private sealMessage;
}

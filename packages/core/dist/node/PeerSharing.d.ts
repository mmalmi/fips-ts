/** Local sharing only. Credit is a bounded grant of service, never authority to spend money. */
export interface SharingOptions {
    bytesPerSecond?: number;
    packetsPerSecond?: number;
    freePeerRate?: number;
    freePeerBurst?: number;
    freeTotalRate?: number;
    freeTotalBurst?: number;
    freeDailyBytes?: number;
    /** Return true under local load, on a metered connection, or on battery. */
    paused?: () => boolean;
    now?: () => number;
}
export interface SharingReservation {
    delayMs: number;
    /** Return an unwritten suffix of a local upload, at most once. */
    refund?: (unused: number) => void;
}
/** One ledger for a node's authenticated transit neighbors and verified application peers. */
export declare class PeerSharing {
    private readonly accounts;
    private readonly hours;
    private freeUsed;
    private hour;
    private last;
    private epoch;
    private bytes;
    private packets;
    private readonly pool;
    private readonly limits;
    private readonly now;
    private readonly paused?;
    constructor(options?: SharingOptions);
    private account;
    /** Only report locally verified useful deliveries. Incoming transit earns nothing. */
    recordContribution(peer: string, bytes: number): void;
    /** Replace the remaining local service allowance. Zero revokes unused credit. */
    setCredit(peer: string, bytes: number): void;
    balance(peer: string): number;
    private advance;
    /** Upper bound for an application write. A smaller fair share can apply after contention. */
    chunkLimit(peer: string, paid?: boolean): number;
    /** A trusted local application may authorize a paid upload separately. Never used for transit. */
    reserve(peer: string, bytes: number, paid?: boolean, refundable?: boolean): SharingReservation;
    private takeFree;
    private reservation;
}

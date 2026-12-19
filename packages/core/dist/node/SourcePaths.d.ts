/** Local estimates for a permitted path, including any downstream relays. */
export interface SourcePath {
    /** Compressed public key or node address, in hex. */
    nextHop: string;
    /** Sustainable wire bytes per second. */
    bytesPerSecond: number;
    /** One-way propagation delay in milliseconds. */
    delayMs: number;
}
/** One virtual serialization clock per path, no packet buffering or timers. */
export declare class SourcePaths {
    private fallbackUntil;
    private packets;
    private reordered;
    private readonly paths;
    constructor(paths: readonly SourcePath[]);
    includes(nextHop: string): boolean;
    resetFeedback(): void;
    receiverReport(body: Uint8Array, nowMs: number): void;
    select<T>(nowMs: number, bytes: number, resolve: (nextHop: string) => T | undefined): T | undefined;
}

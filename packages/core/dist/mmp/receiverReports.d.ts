/** Receiver-side MMP measurements shared by FMP links and FSP sessions. */
export declare class ReceiverReports {
    private packets;
    private bytes;
    private highest;
    private expected?;
    private intervalPackets;
    private intervalBytes;
    private reordered;
    private ecnCe;
    private timestamp;
    private receivedAt?;
    private jitterUs;
    private burst;
    private bursts;
    private maxBurst;
    private totalBurst;
    private readonly sampleTimes;
    private readonly sampleTransits;
    private sampleHead;
    private sampleCount;
    private lastTransit;
    resetEpoch(): void;
    record(received: {
        counter: bigint;
        timestamp: number;
        bytes: number;
        ceFlag?: boolean;
    }, nowMs: number, currentEpoch?: boolean): void;
    recordPacket(counter: bigint, timestamp: number, bytes: number, nowMs: number, ceFlag?: boolean, currentEpoch?: boolean): void;
    build(nowMs: number): Uint8Array | undefined;
    private finishBurst;
    private transitTrend;
}

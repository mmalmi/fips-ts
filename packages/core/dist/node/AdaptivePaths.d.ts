/** One authenticated session, one trial at a time. No probe packets or timers.
 * Keep thresholds in sync with fips-core's dataplane/adaptive.rs. */
export declare class AdaptivePaths {
    readonly primary: string;
    readonly alternate: string;
    private last?;
    private baseline;
    private baselineRtt;
    private bestRate;
    private bestShare;
    private share;
    private debt;
    private until;
    private lastBulk;
    private bulk;
    private sampledAlternate;
    constructor(primary: string, alternate: string);
    private backoff;
    /** Small packets and traffic after silence always start on the primary. */
    select(now: number, bytes: number): string;
    /** Only authenticated, current-session receiver reports reach this method.
     * Arrival rate is an estimate of delivered FSP bytes, including retries. */
    report(body: Uint8Array, now: number, sessionMs: number): void;
}

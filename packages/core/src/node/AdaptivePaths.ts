const SHARES = [0, 3, 6, 8, 12]; // Twenty-fourths of bulk wire bytes.

/** One authenticated session, one trial at a time. No probe packets or timers.
 * Keep thresholds in sync with fips-core's dataplane/adaptive.rs. */
export class AdaptivePaths {
  private last?: { time: number; packets: bigint; bytes: bigint; highest: bigint; reordered: number; ce: number };
  private baseline = 0;
  private baselineRtt = 0;
  private bestRate = 0;
  private bestShare = 0;
  private share = 0;
  private debt = 0;
  private until = 0;
  private lastBulk = -Infinity;
  private bulk = 0;
  private sampledAlternate = false;

  constructor(readonly primary: string, readonly alternate: string) {}

  private backoff(now: number): void {
    this.share = this.bestShare = this.bestRate = this.baseline = this.baselineRtt = this.debt = 0;
    this.until = now + 30_000;
  }

  /** Small packets and traffic after silence always start on the primary. */
  select(now: number, bytes: number): string {
    if (bytes < 512) return this.primary;
    if (this.share && (now - this.lastBulk > 500 || !this.last || now - this.last.time > 3000)) {
      this.backoff(now);
    }
    this.lastBulk = now;
    this.bulk = Math.min(0xffff_ffff, this.bulk + bytes);
    if (this.share) {
      this.debt += bytes * SHARES[this.share]!;
      if (this.debt >= 24 * bytes) {
        this.debt -= 24 * bytes;
        this.sampledAlternate = true;
        return this.alternate;
      }
    }
    return this.primary;
  }

  /** Only authenticated, current-session receiver reports reach this method.
   * Arrival rate is an estimate of delivered FSP bytes, including retries. */
  report(body: Uint8Array, now: number, sessionMs: number): void {
    if (body.length !== 66) return;
    const v = new DataView(body.buffer, body.byteOffset, body.length);
    const packets = v.getBigUint64(10, true), bytes = v.getBigUint64(18, true);
    const highest = v.getBigUint64(2, true), reordered = v.getUint32(54, true), ce = v.getUint32(42, true);
    const prev = this.last;
    if (!packets || (prev && (packets <= prev.packets || bytes <= prev.bytes || highest < prev.highest))) return;
    const bulk = this.bulk, sampled = this.sampledAlternate;
    this.bulk = 0;
    this.sampledAlternate = false;
    this.last = { time: now, packets, bytes, highest, reordered, ce };
    if (!prev || now < this.until) return;
    const dt = now - prev.time;
    const count = Number(packets - prev.packets), delivered = Number(bytes - prev.bytes);
    const span = Number(highest - prev.highest);
    const echo = v.getUint32(26, true), dwell = v.getUint16(30, true);
    const age = (Math.floor(sessionMs) - echo) >>> 0;
    const rtt = echo && age >= dwell && age < 0x80000000 ? age - dwell : 0;
    // A faster alternate can outrun an already queued primary by many
    // packets. A jump in highest counter then includes holes still in flight.
    // Tolerate this only with faster feedback AND a measured delivery gain.
    const disorder = ((reordered - prev.reordered) >>> 0) * 20 > count;
    const congested = (span - count) * (disorder ? 10 : 50) > span
      || (disorder && !(this.share && rtt && rtt < this.baselineRtt * 0.9))
      || ce > prev.ce || (this.baselineRtt > 0 && rtt > this.baselineRtt * 1.5 + 10);
    if (dt < 250 || dt > 3000 || count < 32 || delivered < 32768 || bulk < 32768
      || now - this.lastBulk > 500 || delivered > count * 65535 || congested) {
      if (this.share) this.backoff(now);
      else this.baseline = this.baselineRtt = 0;
      return;
    }
    const rate = delivered * 1000 / dt;
    if (!this.share) {
      // Wait for a sustained plateau with enough offered load to fill it.
      if (!this.baseline || rate < this.baseline * 0.9 || rate > this.baseline * 1.1
        || bulk < delivered * 0.9) {
        this.baseline = rate;
        this.baselineRtt = rtt;
        return;
      }
      this.bestRate = this.baseline = Math.max(this.baseline, rate);
      this.share = 1;
    } else if (!sampled || rate < this.baseline * 1.05) {
      this.backoff(now);
    } else if (this.share > this.bestShare) {
      // Grow only while the larger split pays for itself.
      if (rate >= this.bestRate * 1.05) {
        this.bestRate = rate;
        this.bestShare = this.share;
        this.share = Math.min(disorder ? 3 : 4, this.share + 1);
      } else {
        this.share = this.bestShare;
      }
    } else if (rate < this.bestRate * 0.85) {
      this.backoff(now);
    }
  }
}

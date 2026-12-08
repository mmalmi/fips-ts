const MAX_TRANSIT_SAMPLES = 32;
/** Receiver-side MMP measurements shared by FMP links and FSP sessions. */
export class ReceiverReports {
    packets = 0;
    bytes = 0;
    highest = 0n;
    expected;
    intervalPackets = 0;
    intervalBytes = 0;
    reordered = 0;
    ecnCe = 0;
    timestamp = 0;
    receivedAt;
    jitterUs = 0;
    burst = 0;
    bursts = 0;
    maxBurst = 0;
    totalBurst = 0;
    sampleTimes = new Float64Array(MAX_TRANSIT_SAMPLES);
    sampleTransits = new Float64Array(MAX_TRANSIT_SAMPLES);
    sampleHead = 0;
    sampleCount = 0;
    lastTransit = 0;
    resetEpoch() {
        this.highest = 0n;
        this.expected = undefined;
        this.intervalPackets = this.intervalBytes = this.reordered = 0;
        this.ecnCe = 0;
        this.timestamp = this.jitterUs = 0;
        this.receivedAt = undefined;
        this.burst = this.bursts = this.maxBurst = this.totalBurst = 0;
        this.sampleHead = this.sampleCount = this.lastTransit = 0;
    }
    record(received, nowMs, currentEpoch = true) {
        this.recordPacket(received.counter, received.timestamp, received.bytes, nowMs, received.ceFlag ?? false, currentEpoch);
    }
    recordPacket(counter, timestamp, bytes, nowMs, ceFlag = false, currentEpoch = true) {
        this.packets++;
        this.bytes += bytes;
        // Delayed old keys remain readable, but their counters and timestamps
        // cannot describe the new epoch. Keep only lifetime totals for them.
        if (!currentEpoch)
            return;
        this.intervalPackets = Math.min(this.intervalPackets + 1, 0xffff_ffff);
        this.intervalBytes = Math.min(this.intervalBytes + bytes, 0xffff_ffff);
        if (ceFlag)
            this.ecnCe = Math.min(this.ecnCe + 1, 0xffff_ffff);
        if (counter < this.highest)
            this.reordered = (this.reordered + 1) >>> 0;
        else
            this.highest = counter;
        if (this.expected !== undefined && counter > this.expected) {
            if (this.burst === 0)
                this.bursts++;
            this.burst = Math.min(this.burst + Number(counter - this.expected), 0xffff);
        }
        else if (this.burst !== 0) {
            this.finishBurst();
        }
        if (this.expected === undefined || counter >= this.expected) {
            this.expected = counter + 1n;
        }
        let transit = 0;
        if (this.receivedAt !== undefined) {
            const sentDeltaMs = (timestamp - this.timestamp) | 0;
            const transitDeltaUs = ((nowMs - this.receivedAt) - sentDeltaMs) * 1_000;
            this.jitterUs += (Math.abs(transitDeltaUs) - this.jitterUs) / 16;
            transit = this.lastTransit + transitDeltaUs / 1_000;
        }
        this.lastTransit = transit;
        const slot = (this.sampleHead + this.sampleCount) & (MAX_TRANSIT_SAMPLES - 1);
        this.sampleTimes[slot] = nowMs;
        this.sampleTransits[slot] = transit;
        if (this.sampleCount < MAX_TRANSIT_SAMPLES)
            this.sampleCount++;
        else
            this.sampleHead = (this.sampleHead + 1) & (MAX_TRANSIT_SAMPLES - 1);
        this.timestamp = timestamp;
        this.receivedAt = nowMs;
    }
    build(nowMs) {
        if (this.intervalPackets === 0 || this.receivedAt === undefined)
            return undefined;
        this.finishBurst();
        const body = new Uint8Array(66);
        const view = new DataView(body.buffer);
        const dwell = Math.max(0, Math.floor(nowMs - this.receivedAt));
        view.setBigUint64(2, this.highest, true);
        view.setBigUint64(10, BigInt(this.packets), true);
        view.setBigUint64(18, BigInt(this.bytes), true);
        view.setUint32(26, dwell > 0xffff ? 0 : this.timestamp, true);
        view.setUint16(30, Math.min(dwell, 0xffff), true);
        view.setUint16(32, this.maxBurst, true);
        view.setUint16(34, this.bursts ? Math.min(0xffff, this.totalBurst * 256 / this.bursts) : 0, true);
        view.setUint32(38, Math.min(0xffff_ffff, Math.floor(this.jitterUs)), true);
        // Direct FSP does not supply CE; FMP uses its authenticated outer flag.
        view.setUint32(42, this.ecnCe, true);
        view.setInt32(46, this.transitTrend(), true);
        view.setUint32(50, this.bursts, true);
        view.setUint32(54, this.reordered, true);
        view.setUint32(58, this.intervalPackets, true);
        view.setUint32(62, this.intervalBytes, true);
        this.intervalPackets = this.intervalBytes = 0;
        this.bursts = this.maxBurst = this.totalBurst = 0;
        return body;
    }
    finishBurst() {
        this.maxBurst = Math.max(this.maxBurst, this.burst);
        this.totalBurst += this.burst;
        this.burst = 0;
    }
    transitTrend() {
        const n = this.sampleCount;
        if (n < 2)
            return 0;
        let sumTime = 0;
        let sumTransit = 0;
        for (let i = 0; i < n; i++) {
            const idx = (this.sampleHead + i) & (MAX_TRANSIT_SAMPLES - 1);
            sumTime += this.sampleTimes[idx];
            sumTransit += this.sampleTransits[idx];
        }
        const meanTime = sumTime / n;
        const meanTransit = sumTransit / n;
        let covariance = 0;
        let variance = 0;
        for (let i = 0; i < n; i++) {
            const idx = (this.sampleHead + i) & (MAX_TRANSIT_SAMPLES - 1);
            const time = this.sampleTimes[idx] - meanTime;
            covariance += time * (this.sampleTransits[idx] - meanTransit);
            variance += time * time;
        }
        const slope = variance > 0 ? covariance / variance * 1_000_000 : 0;
        return Math.trunc(Math.max(-0x8000_0000, Math.min(0x7fff_ffff, slope)));
    }
}

/** One virtual serialization clock per path, no packet buffering or timers. */
export class SourcePaths {
    fallbackUntil = 0;
    packets = 0n;
    reordered = 0;
    paths;
    constructor(paths) {
        if (paths.length < 2 || paths.length > 4)
            throw new RangeError("expected two to four source paths");
        const seen = new Set();
        this.paths = paths.map(({ nextHop, bytesPerSecond, delayMs }) => {
            if (seen.has(nextHop) || !Number.isInteger(bytesPerSecond) || bytesPerSecond <= 0
                || bytesPerSecond > 0xffff_ffff || !Number.isInteger(delayMs) || delayMs < 0 || delayMs > 0xffff) {
                throw new RangeError("invalid or duplicate source path");
            }
            seen.add(nextHop);
            return { nextHop, bytesPerSecond, delayMs, freeUs: 0 };
        });
    }
    includes(nextHop) {
        return this.paths.some(path => path.nextHop === nextHop);
    }
    resetFeedback() {
        this.packets = 0n;
        this.reordered = this.fallbackUntil = 0;
    }
    // Session-wide authenticated MMP feedback. It cannot identify a guilty
    // relay. Temporarily prefer the first usable path on severe reordering.
    receiverReport(body, nowMs) {
        if (body.length !== 66)
            return;
        const view = new DataView(body.buffer, body.byteOffset, body.length);
        const packets = view.getBigUint64(10, true);
        if (packets <= this.packets)
            return;
        const count = packets - this.packets;
        const reordered = view.getUint32(54, true);
        const delta = (reordered - this.reordered) >>> 0;
        if (count >= 32n && delta <= count && 3 * delta > count
            && (this.packets !== 0n || view.getUint32(58, true) === Number(count))) {
            this.fallbackUntil = nowMs + 5000;
        }
        this.packets = packets;
        this.reordered = reordered;
    }
    select(nowMs, bytes, resolve) {
        const now = Math.floor(nowMs) * 1000;
        let selected;
        let next;
        let earliest = Infinity;
        let freeUs = 0;
        for (const path of this.paths) {
            const finish = Math.max(path.freeUs, now) + Math.ceil(bytes * 1_000_000 / path.bytesPerSecond);
            const arrival = finish + path.delayMs * 1000;
            if (arrival >= earliest)
                continue;
            const peer = resolve(path.nextHop);
            if (peer === undefined)
                continue;
            earliest = arrival;
            freeUs = finish;
            selected = path;
            next = peer;
            if (nowMs < this.fallbackUntil)
                break;
        }
        if (selected)
            selected.freeUs = freeUs;
        return next;
    }
}

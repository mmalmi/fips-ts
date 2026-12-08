const U64_MAX = 0xffffffffffffffffn;
const WINDOW_MASK = 2047n;
/**
 * Sliding replay window (WireGuard-style, 2048 packets) over a u64 counter.
 * Returns true if `counter` is acceptable (and updates state); false if it's a
 * duplicate or too old.
 */
export class ReplayWindow {
    static WINDOW = 2048n;
    high = -1n;
    // U64_MAX is reserved for nonce exhaustion and always rejected by check(),
    // so it acts as a zero-allocation empty sentinel in a flat BigUint64Array.
    seen = new BigUint64Array(Number(ReplayWindow.WINDOW)).fill(U64_MAX);
    accept(counter) {
        if (!this.check(counter))
            return false;
        if (counter > this.high)
            this.high = counter;
        this.seen[Number(counter & WINDOW_MASK)] = counter;
        return true;
    }
    /**
     * Non-destructive check: would `accept(counter)` succeed right now?
     * Mirrors Rust ReplayWindow::check.
     */
    check(counter) {
        return counter >= 0n && counter < U64_MAX
            && this.high - counter < ReplayWindow.WINDOW
            && this.seen[Number(counter & WINDOW_MASK)] !== counter;
    }
    /** Highest counter ever accepted, or 0 if none (Rust returns 0 too). */
    get highest() {
        return this.high < 0n ? 0n : this.high;
    }
    /** Forget all state. */
    reset() {
        this.high = -1n;
        this.seen.fill(U64_MAX);
    }
}

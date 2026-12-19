const MAX_PEERS = 256;
const MAX_BANK = 64 * 1024 * 1024;
const INTERVAL = 250;
const HOUR = 3600_000;
class Bucket {
    tokens;
    updated;
    constructor(tokens, updated) {
        this.tokens = tokens;
        this.updated = updated;
    }
    delay(now, rate, cap, amount) {
        this.tokens = Math.min(cap, this.tokens + (now - this.updated) * rate / 1000);
        this.updated = now;
        return amount <= this.tokens ? 0 : rate && amount <= cap
            ? Math.ceil((amount - this.tokens) * 1000 / rate) : Infinity;
    }
}
class Account {
    free;
    earned = 0;
    credit = 0;
    lastSeen = 0;
    revision = 0;
    limited = false;
    weight = 0;
    used = 0;
    share = Infinity;
    constructor(free) {
        this.free = free;
    }
}
function key(peer) {
    const id = peer.toLowerCase();
    return id.length === 66 && (id.startsWith("02") || id.startsWith("03")) ? id.slice(2) : id;
}
/** One ledger for a node's authenticated transit neighbors and verified application peers. */
export class PeerSharing {
    accounts = new Map();
    hours = new Float64Array(25);
    freeUsed = 0;
    hour = 0;
    last = 0;
    epoch = -1;
    bytes = 0;
    packets = 0;
    pool;
    limits;
    now;
    paused;
    constructor(options = {}) {
        this.limits = {
            rate: options.bytesPerSecond ?? 16 * 1024 * 1024,
            packets: options.packetsPerSecond ?? 16_384,
            free: options.freePeerRate ?? 8192,
            burst: options.freePeerBurst ?? 16_384,
            pool: options.freeTotalRate ?? 32_768,
            totalBurst: options.freeTotalBurst ?? 65_536,
            daily: options.freeDailyBytes ?? 100 * 1024 * 1024,
        };
        for (const n of Object.values(this.limits)) {
            if (!Number.isSafeInteger(n) || n < 0 || n > 2 ** 40)
                throw new RangeError("invalid sharing limit");
        }
        this.now = options.now ?? (() => performance.now());
        this.paused = options.paused;
        this.pool = new Bucket(this.limits.totalBurst, 0);
    }
    account(id) {
        if (!id || id.length > 128)
            return;
        let a = this.accounts.get(id);
        if (!a) {
            if (this.accounts.size >= MAX_PEERS)
                return;
            a = new Account(new Bucket(this.limits.burst, this.last));
            this.accounts.set(id, a);
        }
        a.lastSeen = this.last;
        return a;
    }
    /** Only report locally verified useful deliveries. Incoming transit earns nothing. */
    recordContribution(peer, bytes) {
        if (!Number.isSafeInteger(bytes) || bytes <= 0)
            return;
        this.last = Math.max(this.last, Math.floor(this.now()));
        this.advance(this.last);
        const a = this.account(key(peer));
        if (a)
            a.earned = Math.min(MAX_BANK, a.earned + bytes);
    }
    /** Replace the remaining local service allowance. Zero revokes unused credit. */
    setCredit(peer, bytes) {
        if (!Number.isSafeInteger(bytes) || bytes < 0)
            throw new RangeError("invalid credit");
        this.last = Math.max(this.last, Math.floor(this.now()));
        this.advance(this.last);
        const a = bytes ? this.account(key(peer)) : this.accounts.get(key(peer));
        if (a) {
            a.revision++;
            a.credit = Math.min(MAX_BANK, bytes);
        }
    }
    balance(peer) {
        const a = this.accounts.get(key(peer));
        return a ? a.credit + a.earned : 0;
    }
    advance(now) {
        const epoch = Math.floor(now / INTERVAL);
        if (epoch === this.epoch)
            return;
        const hour = Math.floor(now / HOUR);
        this.hour = Math.max(this.hour, hour - this.hours.length);
        while (this.hour < hour) {
            const i = ++this.hour % this.hours.length;
            this.freeUsed -= this.hours[i];
            this.hours[i] = 0;
        }
        const capacity = Math.floor(this.limits.rate / 4);
        // Retain a weighted share for contenders. Peers that stopped asking
        // release their unused share at the next boundary, even with a large bank.
        let total = 0, competing = 0, slack = capacity;
        if (epoch === this.epoch + 1) {
            for (const a of this.accounts.values()) {
                total += a.weight;
                if (a.limited)
                    competing += a.weight;
                else
                    slack -= a.used;
            }
        }
        for (const [id, a] of this.accounts) {
            if (now - a.lastSeen >= (a.earned || a.credit ? 24 * HOUR : 60_000)) {
                this.accounts.delete(id);
                continue;
            }
            a.share = total && a.weight ? Math.max(1500, Math.floor(capacity * a.weight / total)) : Infinity;
            if (a.limited && competing)
                a.share = Math.max(a.share, Math.floor(slack * a.weight / competing));
            a.limited = false;
            a.used = 0;
            a.weight = 0;
        }
        this.epoch = epoch;
        this.bytes = capacity;
        this.packets = Math.floor(this.limits.packets / 4);
    }
    /** Upper bound for an application write. A smaller fair share can apply after contention. */
    chunkLimit(peer, paid = false) {
        const a = this.accounts.get(key(peer));
        const priority = paid ? Infinity : (a?.credit ?? 0) + (a?.earned ?? 0);
        return Math.max(1, Math.min(Math.floor(this.limits.rate / 4), a?.share ?? Infinity, priority || Math.min(this.limits.burst, this.limits.totalBurst)));
    }
    /** A trusted local application may authorize a paid upload separately. Never used for transit. */
    reserve(peer, bytes, paid = false, refundable = false) {
        if (this.paused?.() || !Number.isSafeInteger(bytes) || bytes <= 0)
            return { delayMs: Infinity };
        const now = Math.max(this.last, Math.floor(this.now()));
        if (!Number.isSafeInteger(now))
            return { delayMs: Infinity };
        this.last = now;
        this.advance(now);
        const a = this.account(key(peer));
        if (!a)
            return { delayMs: Infinity };
        const priority = paid ? bytes : Math.min(bytes, a.earned + a.credit);
        const free = bytes - priority;
        // Include donors and strangers in contention. Bound the advantage of a large bank.
        const weight = paid ? 1024 * 1024 : Math.min(1024 * 1024, a.earned + a.credit);
        a.weight = Math.max(a.weight, weight, priority ? 65536 : 4096);
        const retry = INTERVAL - now % INTERVAL;
        if (this.packets <= 0 || this.bytes < bytes || a.used + bytes > a.share) {
            a.limited = true;
            return { delayMs: retry };
        }
        if (free) {
            const delayMs = this.takeFree(a, now, free);
            if (delayMs)
                return { delayMs };
        }
        const earned = paid ? 0 : Math.min(priority, a.earned);
        const credit = paid ? 0 : priority - earned;
        a.earned -= earned;
        a.credit -= credit;
        a.used += bytes;
        this.bytes -= bytes;
        this.packets--;
        if (!refundable)
            return { delayMs: 0 };
        return this.reservation(a, bytes, free, paid, credit);
    }
    takeFree(a, now, free) {
        const l = this.limits;
        if (free + this.freeUsed > l.daily)
            return Infinity;
        const delay = Math.max(a.free.delay(now, l.free, l.burst, free), this.pool.delay(now, l.pool, l.totalBurst, free));
        if (delay)
            return delay;
        a.free.tokens -= free;
        this.pool.tokens -= free;
        this.freeUsed += free;
        this.hours[this.hour % 25] += free;
        return 0;
    }
    reservation(a, bytes, free, paid, credit) {
        const l = this.limits;
        const revision = a.revision;
        const epoch = this.epoch;
        const hour = this.hour;
        let done = false;
        return { delayMs: 0, refund: (unused) => {
                if (done || !Number.isSafeInteger(unused) || unused <= 0 || unused > bytes)
                    return;
                done = true;
                const returned = Math.min(free, unused);
                a.free.tokens = Math.min(l.burst, a.free.tokens + returned);
                this.pool.tokens = Math.min(l.totalBurst, this.pool.tokens + returned);
                if (this.hour - hour < 25) {
                    this.freeUsed -= returned;
                    this.hours[hour % 25] -= returned;
                }
                // An application may have revoked a credit grant during an async write.
                if (!paid) {
                    if (revision === a.revision)
                        a.credit += Math.min(credit, unused - returned);
                    a.earned = Math.min(MAX_BANK, a.earned + Math.max(0, unused - returned - credit));
                }
                if (this.epoch === epoch) {
                    this.bytes += unused;
                    a.used -= unused;
                }
            } };
    }
}

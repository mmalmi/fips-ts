export function transportAddressKey(a) {
    return `${a.transport}:${a.addr}`;
}
export const noopLogger = {
    debug: () => { },
    info: () => { },
    warn: () => { },
    error: () => { },
};
/** Bounded single-consumer async queue shared by transport discovery streams. */
export class AsyncEventStream {
    maxValues;
    values = [];
    waiters = [];
    closed = false;
    constructor(maxValues = 256) {
        this.maxValues = maxValues;
    }
    push(value) {
        if (this.closed)
            return;
        const waiter = this.waiters.shift();
        if (waiter) {
            waiter({ done: false, value });
            return;
        }
        if (this.values.length >= this.maxValues)
            this.values.shift();
        this.values.push(value);
    }
    close() {
        if (this.closed)
            return;
        this.closed = true;
        this.values.length = 0;
        for (const waiter of this.waiters.splice(0))
            waiter({ done: true, value: undefined });
    }
    [Symbol.asyncIterator]() {
        return {
            next: () => {
                const value = this.values.shift();
                if (value !== undefined)
                    return Promise.resolve({ done: false, value });
                if (this.closed)
                    return Promise.resolve({ done: true, value: undefined });
                return new Promise((resolve) => {
                    this.waiters.push(resolve);
                });
            },
        };
    }
}
export async function* emptyAsyncIterable() {
    return;
}
/** Insert or refresh a Map entry while bounding total size by oldest insertion order. */
export function putBounded(map, key, value, maxEntries) {
    map.delete(key);
    if (map.size >= maxEntries) {
        const oldest = map.keys().next().value;
        if (oldest !== undefined)
            map.delete(oldest);
    }
    map.set(key, value);
}
/** Insert or refresh a Set member while bounding total size by oldest insertion order. */
export function addBounded(set, key, maxEntries) {
    set.delete(key);
    if (set.size >= maxEntries) {
        const oldest = set.values().next().value;
        if (oldest !== undefined)
            set.delete(oldest);
    }
    set.add(key);
}

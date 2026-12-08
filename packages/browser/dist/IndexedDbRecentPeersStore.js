import { createRecentPeers, parseRecentPeers, } from "@fips/core";
import { idbRequest, withIdbStore } from "./idb.js";
export const DEFAULT_RECENT_PEERS_DB_NAME = "fips-recent-peers";
const STORE_NAME = "recent-peers";
/**
 * Stores reconnect hints separately from durable FIPS identity material.
 * Loaded entries remain untrusted hints; callers must apply admission policy.
 */
export class IndexedDbRecentPeersStore {
    dbName;
    constructor(dbName = DEFAULT_RECENT_PEERS_DB_NAME) {
        this.dbName = dbName;
    }
    async load(localNpub, scope) {
        const empty = createRecentPeers(localNpub, scope);
        const raw = await this.run("readonly", (store) => idbRequest(store.get([localNpub, scope])));
        return raw === undefined ? empty : parseRecentPeers(raw, localNpub, scope);
    }
    async save(recentPeers) {
        const validated = parseRecentPeers(recentPeers, recentPeers.local_npub, recentPeers.scope);
        await this.run("readwrite", (store) => { store.put(validated); });
    }
    async clear(localNpub, scope) {
        createRecentPeers(localNpub, scope);
        await this.run("readwrite", (store) => { store.delete([localNpub, scope]); });
    }
    run(mode, fn) {
        return withIdbStore(this.dbName, STORE_NAME, mode, (db) => { db.createObjectStore(STORE_NAME, { keyPath: ["local_npub", "scope"] }); }, fn);
    }
}

import {
  createRecentPeers,
  parseRecentPeers,
  type RecentPeers,
} from "@fips/core";

import { idbRequest, withIdbStore } from "./idb.js";

export const DEFAULT_RECENT_PEERS_DB_NAME = "fips-recent-peers";

const STORE_NAME = "recent-peers";

export interface RecentPeersStore {
  load(localNpub: string, scope: string): Promise<RecentPeers>;
  save(recentPeers: RecentPeers): Promise<void>;
  clear(localNpub: string, scope: string): Promise<void>;
}

/**
 * Stores reconnect hints separately from durable FIPS identity material.
 * Loaded entries remain untrusted hints; callers must apply admission policy.
 */
export class IndexedDbRecentPeersStore implements RecentPeersStore {
  constructor(private readonly dbName = DEFAULT_RECENT_PEERS_DB_NAME) {}

  async load(localNpub: string, scope: string): Promise<RecentPeers> {
    const empty = createRecentPeers(localNpub, scope);
    const raw = await this.run("readonly", (store) => idbRequest(store.get([localNpub, scope])));
    return raw === undefined ? empty : parseRecentPeers(raw, localNpub, scope);
  }

  async save(recentPeers: RecentPeers): Promise<void> {
    const validated = parseRecentPeers(recentPeers, recentPeers.local_npub, recentPeers.scope);
    await this.run("readwrite", (store) => { store.put(validated); });
  }

  async clear(localNpub: string, scope: string): Promise<void> {
    createRecentPeers(localNpub, scope);
    await this.run("readwrite", (store) => { store.delete([localNpub, scope]); });
  }

  private run<T>(mode: IDBTransactionMode, fn: (store: IDBObjectStore) => Promise<T> | void): Promise<T> {
    return withIdbStore(
      this.dbName,
      STORE_NAME,
      mode,
      (db) => { db.createObjectStore(STORE_NAME, { keyPath: ["local_npub", "scope"] }); },
      fn,
    );
  }
}

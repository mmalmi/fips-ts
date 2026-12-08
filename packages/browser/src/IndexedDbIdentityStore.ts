import {
  exportIdentity,
  generateIdentity,
  importIdentity,
  type FipsIdentity,
} from "@fips/core";

import { idbRequest, withIdbStore } from "./idb.js";

export interface IdentityStore {
  getOrCreateIdentity(): Promise<FipsIdentity>;
  exportNsec?: () => Promise<string>;
  importNsec?: (nsec: string) => Promise<void>;
}

const STORE_NAME = "fips-identity";
const KEY_NAME = "default";

export class IndexedDbIdentityStore implements IdentityStore {
  constructor(private readonly dbName = "fips") {}

  async getOrCreateIdentity(): Promise<FipsIdentity> {
    const candidate = await generateIdentity();
    const secretKeyHex = await this.run("readwrite", async (store) => {
      const existing = await idbRequest<{ secretKeyHex: string } | undefined>(store.get(KEY_NAME));
      if (existing) return existing.secretKeyHex;
      const serialized = exportIdentity(candidate);
      store.put(serialized, KEY_NAME);
      return serialized.secretKeyHex;
    });
    return importIdentity({ type: "fips-identity-v1", secretKeyHex });
  }

  async importNsec(secretKeyHex: string): Promise<void> {
    const id = await importIdentity({ type: "fips-identity-v1", secretKeyHex });
    await this.run("readwrite", (store) => { store.put(exportIdentity(id), KEY_NAME); });
  }

  async exportNsec(): Promise<string> {
    const data = await this.run("readonly", (store) =>
      idbRequest<{ secretKeyHex: string } | undefined>(store.get(KEY_NAME)),
    );
    if (!data) throw new Error("no identity to export");
    return exportIdentity(await importIdentity({ type: "fips-identity-v1", secretKeyHex: data.secretKeyHex })).secretKeyHex;
  }

  private run<T>(mode: IDBTransactionMode, fn: (store: IDBObjectStore) => Promise<T> | void): Promise<T> {
    return withIdbStore(this.dbName, STORE_NAME, mode, (db) => { db.createObjectStore(STORE_NAME); }, fn);
  }
}

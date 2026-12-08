import { exportIdentity, generateIdentity, importIdentity, } from "@fips/core";
import { idbRequest, withIdbStore } from "./idb.js";
const STORE_NAME = "fips-identity";
const KEY_NAME = "default";
export class IndexedDbIdentityStore {
    dbName;
    constructor(dbName = "fips") {
        this.dbName = dbName;
    }
    async getOrCreateIdentity() {
        const candidate = await generateIdentity();
        const secretKeyHex = await this.run("readwrite", async (store) => {
            const existing = await idbRequest(store.get(KEY_NAME));
            if (existing)
                return existing.secretKeyHex;
            const serialized = exportIdentity(candidate);
            store.put(serialized, KEY_NAME);
            return serialized.secretKeyHex;
        });
        return importIdentity({ type: "fips-identity-v1", secretKeyHex });
    }
    async importNsec(secretKeyHex) {
        const id = await importIdentity({ type: "fips-identity-v1", secretKeyHex });
        await this.run("readwrite", (store) => { store.put(exportIdentity(id), KEY_NAME); });
    }
    async exportNsec() {
        const data = await this.run("readonly", (store) => idbRequest(store.get(KEY_NAME)));
        if (!data)
            throw new Error("no identity to export");
        return exportIdentity(await importIdentity({ type: "fips-identity-v1", secretKeyHex: data.secretKeyHex })).secretKeyHex;
    }
    run(mode, fn) {
        return withIdbStore(this.dbName, STORE_NAME, mode, (db) => { db.createObjectStore(STORE_NAME); }, fn);
    }
}

/** Shared IndexedDB open / transaction / close helper for browser stores. */
export declare function withIdbStore<T>(dbName: string, storeName: string, mode: IDBTransactionMode, createStore: (db: IDBDatabase) => void, run: (store: IDBObjectStore, tx: IDBTransaction) => Promise<T> | void): Promise<T>;
export declare function idbRequest<T>(req: IDBRequest<T>): Promise<T>;

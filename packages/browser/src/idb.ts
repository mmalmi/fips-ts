/** Shared IndexedDB open / transaction / close helper for browser stores. */
export async function withIdbStore<T>(
  dbName: string,
  storeName: string,
  mode: IDBTransactionMode,
  createStore: (db: IDBDatabase) => void,
  run: (store: IDBObjectStore, tx: IDBTransaction) => Promise<T> | void,
): Promise<T> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open(dbName, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(storeName)) createStore(req.result);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(storeName, mode);
      let result: T | undefined;
      let hasResult = false;
      tx.oncomplete = () => resolve(result as T);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error ?? new Error(`${storeName} transaction aborted`));
      try {
        const pending = run(tx.objectStore(storeName), tx);
        if (pending) {
          pending.then((value) => {
            if (!hasResult) {
              hasResult = true;
              result = value;
            }
          }, reject);
        }
      } catch (error) {
        reject(error);
      }
    });
  } finally {
    db.close();
  }
}

export function idbRequest<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

/**
 * IndexedDB Structured Storage Layer for SessionVault
 * Manages schema, migrations, and typed object-store operations.
 */

const DB_NAME = 'SessionVaultDB';
const DB_VERSION = 1;

export const STORES = Object.freeze({
  VAULT_META: 'vault_meta',
  PROFILES: 'profiles',
  SESSIONS: 'sessions',
  OBSERVATIONS: 'observations',
  AUDIT_LOG: 'audit_log',
});

/**
 * Open (and upgrade if needed) the SessionVault IndexedDB database.
 * Uses dependency-injectable indexedDB instance for testability.
 *
 * @param {IDBFactory} [idbFactory]
 * @returns {Promise<IDBDatabase>}
 */
export function openDatabase(idbFactory = globalThis.indexedDB) {
  if (!idbFactory) {
    return Promise.reject(new Error('IndexedDB is unavailable in this environment.'));
  }

  return new Promise((resolve, reject) => {
    const request = idbFactory.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = event.target.result;

      if (!db.objectStoreNames.contains(STORES.VAULT_META)) {
        db.createObjectStore(STORES.VAULT_META, { keyPath: 'id' });
      }

      if (!db.objectStoreNames.contains(STORES.PROFILES)) {
        const profileStore = db.createObjectStore(STORES.PROFILES, { keyPath: 'origin' });
        profileStore.createIndex('domain', 'domain', { unique: false });
        profileStore.createIndex('updatedAt', 'updatedAt', { unique: false });
        profileStore.createIndex('lifecycleStatus', 'lifecycleStatus', { unique: false });
      }

      if (!db.objectStoreNames.contains(STORES.SESSIONS)) {
        const sessionStore = db.createObjectStore(STORES.SESSIONS, { keyPath: 'id' });
        sessionStore.createIndex('origin', 'origin', { unique: false });
        sessionStore.createIndex('capturedAt', 'capturedAt', { unique: false });
        sessionStore.createIndex('expiresAt', 'expiresAt', { unique: false });
      }

      if (!db.objectStoreNames.contains(STORES.OBSERVATIONS)) {
        const obsStore = db.createObjectStore(STORES.OBSERVATIONS, { keyPath: 'origin' });
        obsStore.createIndex('updatedAt', 'updatedAt', { unique: false });
      }

      if (!db.objectStoreNames.contains(STORES.AUDIT_LOG)) {
        const auditStore = db.createObjectStore(STORES.AUDIT_LOG, { keyPath: 'id' });
        auditStore.createIndex('timestamp', 'timestamp', { unique: false });
        auditStore.createIndex('origin', 'origin', { unique: false });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Failed to open SessionVaultDB.'));
  });
}

/**
 * Low-level IndexedDB adapter wrapping common CRUD transactions.
 */
export class IndexedDbClient {
  /**
   * @param {IDBFactory} [idbFactory]
   */
  constructor(idbFactory = globalThis.indexedDB) {
    this.idbFactory = idbFactory;
    this.dbPromise = null;
  }

  /**
   * @returns {Promise<IDBDatabase>}
   */
  async getDb() {
    if (!this.dbPromise) {
      this.dbPromise = openDatabase(this.idbFactory);
    }
    const db = await this.dbPromise;
    db.onversionchange = () => {
      db.close();
      this.dbPromise = null;
    };
    return db;
  }

  /**
   * @param {string} storeName
   * @param {'readonly'|'readwrite'} mode
   * @param {(store: IDBObjectStore) => IDBRequest|Promise<any>} fn
   */
  async withStore(storeName, mode, fn) {
    const db = await this.getDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, mode);
      const store = tx.objectStore(storeName);
      let reqResult;
      let hasResult = false;

      tx.oncomplete = () => resolve(hasResult ? reqResult : undefined);
      tx.onerror = () => reject(tx.error || new Error(`IndexedDB transaction failed on ${storeName}`));
      tx.onabort = () => reject(tx.error || new Error(`IndexedDB transaction aborted on ${storeName}`));

      try {
        const req = fn(store);
        if (req && typeof req === 'object' && 'onsuccess' in req) {
          req.onsuccess = () => {
            reqResult = req.result;
            hasResult = true;
          };
          req.onerror = () => reject(req.error || new Error(`IndexedDB request failed on ${storeName}`));
        } else if (req && typeof req.then === 'function') {
          req.then((val) => {
            reqResult = val;
            hasResult = true;
          }).catch(reject);
        }
      } catch (err) {
        reject(err);
      }
    });
  }

  async get(storeName, key) {
    return this.withStore(storeName, 'readonly', (store) => store.get(key));
  }

  async getAll(storeName) {
    return this.withStore(storeName, 'readonly', (store) => store.getAll());
  }

  async getByIndex(storeName, indexName, value) {
    return this.withStore(storeName, 'readonly', (store) => {
      const index = store.index(indexName);
      return index.getAll(value);
    });
  }

  async put(storeName, record) {
    return this.withStore(storeName, 'readwrite', (store) => store.put(record));
  }

  async delete(storeName, key) {
    return this.withStore(storeName, 'readwrite', (store) => store.delete(key));
  }

  async clear(storeName) {
    return this.withStore(storeName, 'readwrite', (store) => store.clear());
  }
}


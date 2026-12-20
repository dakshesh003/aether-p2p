// Local-first IndexedDB storage for cryptographic identities, trusted contacts, and settings.
// Falls back cleanly to an in-memory map when IndexedDB is unavailable.

const DB_NAME = 'aether-p2p-vault';
const DB_VERSION = 1;
const STORES = ['identities', 'contacts', 'settings'];

const memoryFallback = {
  identities: new Map(),
  contacts: new Map(),
  settings: new Map()
};

function hasIndexedDb() {
  return typeof globalThis.indexedDB !== 'undefined';
}

function openDb() {
  if (!hasIndexedDb()) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const req = globalThis.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('identities')) {
        db.createObjectStore('identities', { keyPath: 'peerId' });
      }
      if (!db.objectStoreNames.contains('contacts')) {
        db.createObjectStore('contacts', { keyPath: 'peerId' });
      }
      if (!db.objectStoreNames.contains('settings')) {
        db.createObjectStore('settings', { keyPath: 'key' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function withStore(storeName, mode, fn) {
  if (!STORES.includes(storeName)) throw new Error(`Unknown store: ${storeName}`);
  const db = await openDb();
  if (!db) {
    return fn(null, memoryFallback[storeName]);
  }
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, mode);
    const store = tx.objectStore(storeName);
    let result;
    const req = fn(store, null);
    if (req && typeof req === 'object' && 'onsuccess' in req) {
      req.onsuccess = () => { result = req.result; };
    }
    tx.oncomplete = () => {
      db.close();
      resolve(result !== undefined ? result : req?.result);
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error);
    };
  });
}

export async function putRecord(storeName, record) {
  const keyProp = storeName === 'settings' ? 'key' : 'peerId';
  return withStore(storeName, 'readwrite', (store, mem) => {
    if (!store) {
      mem.set(record[keyProp], structuredClone(record));
      return record;
    }
    return store.put(record);
  });
}

export async function getRecord(storeName, key) {
  return withStore(storeName, 'readonly', (store, mem) => {
    if (!store) return mem.get(key) ? structuredClone(mem.get(key)) : undefined;
    return store.get(key);
  });
}

export async function getAllRecords(storeName) {
  return withStore(storeName, 'readonly', (store, mem) => {
    if (!store) return Array.from(mem.values()).map((v) => structuredClone(v));
    return store.getAll();
  });
}

export async function deleteRecord(storeName, key) {
  return withStore(storeName, 'readwrite', (store, mem) => {
    if (!store) {
      mem.delete(key);
      return true;
    }
    return store.delete(key);
  });
}

export async function clearAllVaultData() {
  for (const storeName of STORES) {
    await withStore(storeName, 'readwrite', (store, mem) => {
      if (!store) {
        mem.clear();
        return true;
      }
      return store.clear();
    });
  }
}

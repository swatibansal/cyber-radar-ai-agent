// SQLite in the extension: sql.js (SQLite compiled to WebAssembly, vendored)
// with a tiny adapter exposing the prepare().run/get/all API the store uses.
// The database lives in memory and is persisted as one byte array in
// IndexedDB after each committed transaction (debounced) and at run end.
// Only the service worker opens the database; pages talk to it via messages.
import initSqlJs from '../vendor/sql-wasm.mjs';

let sqlPromise;
export function loadSqlJs(options = {}) {
  sqlPromise ??= initSqlJs(options);
  return sqlPromise;
}

const toSql = (v) => (v === undefined ? null : typeof v === 'boolean' ? (v ? 1 : 0) : v);

export function wrapDatabase(sqlDb) {
  const withStatement = (sql, params, fn) => {
    const st = sqlDb.prepare(sql);
    try {
      if (params.length) st.bind(params.map(toSql));
      return fn(st);
    } finally {
      st.free();
    }
  };
  return {
    prepare: (sql) => ({
      run: (...params) => {
        withStatement(sql, params, (st) => st.step());
        const changes = sqlDb.getRowsModified();
        const id = sqlDb.exec('SELECT last_insert_rowid()')[0]?.values[0][0] ?? 0;
        return { changes, lastInsertRowid: id };
      },
      get: (...params) => withStatement(sql, params, (st) => (st.step() ? st.getAsObject() : undefined)),
      all: (...params) => withStatement(sql, params, (st) => { const rows = []; while (st.step()) rows.push(st.getAsObject()); return rows; }),
    }),
    exec: (sql) => { sqlDb.exec(sql); },
    // export() closes and reopens the database internally, resetting pragmas.
    export: () => { const bytes = sqlDb.export(); sqlDb.exec('PRAGMA foreign_keys = ON'); return bytes; },
    close: () => sqlDb.close(),
  };
}

export async function openDatabase({ SQL, bytes = null }) {
  return wrapDatabase(new SQL.Database(bytes ?? undefined));
}

// --- IndexedDB key-value persistence -------------------------------------------
const IDB_NAME = 'cyber-radar';
const IDB_STORE = 'kv';

export function openKv(indexedDBImpl = globalThis.indexedDB) {
  const dbp = new Promise((resolve, reject) => {
    const req = indexedDBImpl.open(IDB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(IDB_STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  const run = async (mode, fn) => {
    const db = await dbp;
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, mode);
      const req = fn(tx.objectStore(IDB_STORE));
      tx.oncomplete = () => resolve(req?.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  };
  return {
    get: (key) => run('readonly', (s) => s.get(key)),
    set: (key, value) => run('readwrite', (s) => s.put(value, key)),
    delete: (key) => run('readwrite', (s) => s.delete(key)),
  };
}

// Debounced persistence of the SQLite bytes; flush() forces a write now.
export function createPersister({ db, save, delayMs = 400 }) {
  let timer = null;
  let writing = Promise.resolve();
  let lastError = null; // surfaced in /api/status: a failed save must not look durable
  const flush = () => {
    clearTimeout(timer);
    timer = null;
    writing = writing.then(() => save(db.export())).then(() => { lastError = null; }, (err) => {
      lastError = String(err?.message ?? err).slice(0, 200);
      console.error('[csa] database persist failed', lastError);
    });
    return writing;
  };
  return {
    schedule: () => { if (!timer) timer = setTimeout(flush, delayMs); },
    flush,
    get lastError() { return lastError; },
  };
}

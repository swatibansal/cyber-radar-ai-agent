// BYOK key storage for the standalone extension. Keys are encrypted at rest
// with AES-256-GCM (Web Crypto); plaintext keys exist only in service-worker
// memory for the duration of an LLM call.
//
// Two protection modes:
//  - 'device' (default, works with unattended scheduled checks): the AES key
//    is a NON-EXTRACTABLE CryptoKey generated in this browser profile and kept
//    in IndexedDB. Page or extension JavaScript can use it but can never
//    export its bytes; ciphertext copied elsewhere is useless.
//  - 'passphrase' (stronger): the AES key is derived from the user's
//    passphrase (PBKDF2-SHA-256, 600,000 iterations, random salt) and is never
//    stored on disk. After unlocking it is cached only in memory-only
//    chrome.storage.session (cleared when the browser closes); scheduled
//    checks pause while locked.
// Never used: chrome.storage.sync (uploads to the Google account),
// localStorage, plaintext storage, URLs, logs or traces.
// Each ciphertext is bound to its provider via AES-GCM additional data.

const STATE_KEY = 'keystore';
const DEVICE_KEY = 'keystore-device-key';
const SESSION_KEY = 'keystore-unlocked';
const PBKDF2_ITERATIONS = 600_000;
const VERIFIER = 'cyber-radar-keystore-v1';
export const KEY_FORMAT = /^[\x21-\x7e]{16,300}$/; // printable ASCII, no spaces
export const MIN_PASSPHRASE = 10;

export class KeystoreError extends Error {
  constructor(code, message) { super(message); this.code = code; } // LOCKED | BAD_PASSPHRASE | INVALID_KEY | NOT_FOUND
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export function createKeystore({ kv, session, crypto = globalThis.crypto }) {
  const subtle = crypto.subtle;
  let memoryKey = null; // unlocked passphrase key, this worker lifetime only
  // Every read-modify-write of the stored state runs one at a time, so a key
  // saved during a slow PBKDF2 derivation is never overwritten.
  let queue = Promise.resolve();
  const serial = (fn) => { const p = queue.then(fn); queue = p.catch(() => {}); return p; };

  const loadState = async () => (await kv.get(STATE_KEY)) ?? { version: 1, mode: 'device', providers: {} };
  const saveState = (state) => kv.set(STATE_KEY, state);

  let deviceKeyPromise = null;
  const deviceKey = () => (deviceKeyPromise ??= loadDeviceKey().catch((e) => { deviceKeyPromise = null; throw e; }));
  async function loadDeviceKey() {
    let key = await kv.get(DEVICE_KEY);
    if (!key) {
      key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); // non-extractable
      await kv.set(DEVICE_KEY, key);
    }
    return key;
  }

  async function deriveRaw(passphrase, salt, iterations = PBKDF2_ITERATIONS) {
    const base = await subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
    return subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, 256);
  }
  const importAes = (raw) => subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

  async function encrypt(key, plaintext, aad) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(plaintext));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function decrypt(key, { iv, ct }, aad) {
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv), additionalData: enc.encode(aad) }, key, unb64(ct));
    return dec.decode(pt);
  }

  // The key that currently protects stored secrets (throws LOCKED if needed).
  async function activeKey(state) {
    if (state.mode === 'device') return deviceKey();
    if (memoryKey) return memoryKey;
    const cached = (await session.get(SESSION_KEY))?.[SESSION_KEY];
    if (cached) { memoryKey = await importAes(unb64(cached)); return memoryKey; }
    throw new KeystoreError('LOCKED', 'Keys are locked. Unlock with your passphrase in Settings to resume checks.');
  }

  // Derive with the stored salt and iteration count and check the verifier.
  async function verifyPassphrase(state, passphrase, { remember = false } = {}) {
    const raw = await deriveRaw(String(passphrase ?? ''), unb64(state.salt), state.iterations ?? PBKDF2_ITERATIONS);
    const key = await importAes(raw);
    try { if (await decrypt(key, state.verifier, 'verifier') !== VERIFIER) throw new Error(); }
    catch { throw new KeystoreError('BAD_PASSPHRASE', 'Wrong passphrase.'); }
    if (remember) { memoryKey = key; await session.set({ [SESSION_KEY]: b64(raw) }); }
    return key;
  }

  async function reencryptAll(state, fromKey, toKey) {
    for (const [provider, entry] of Object.entries(state.providers)) {
      if (!entry.secret) continue;
      const plain = await decrypt(fromKey, entry.secret, provider);
      entry.secret = await encrypt(toKey, plain, provider);
    }
  }

  return {
    async status() {
      const state = await loadState();
      let locked = false;
      if (state.mode === 'passphrase') { try { await activeKey(state); } catch { locked = true; } }
      const providers = Object.fromEntries(Object.entries(state.providers).map(([id, e]) => [id, { hasKey: Boolean(e.secret), model: e.model ?? null, keyHint: e.keyHint ?? null, savedAt: e.savedAt ?? null }]));
      return { mode: state.mode, locked, providers };
    },

    saveKey: (provider, apiKey, model = null, { fallbackModel = null } = {}) => serial(async () => {
      const key = String(apiKey ?? '').trim();
      if (!KEY_FORMAT.test(key)) throw new KeystoreError('INVALID_KEY', 'That does not look like an API key (16–300 printable characters, no spaces).');
      const state = await loadState();
      const aes = await activeKey(state);
      const prev = state.providers[provider] ?? {};
      state.providers[provider] = { secret: await encrypt(aes, key, provider), keyHint: `…${key.slice(-4)}`, model: model ?? prev.model ?? null,
        fallbackModel: fallbackModel ?? prev.fallbackModel ?? null, savedAt: new Date().toISOString() };
      await saveState(state);
    }),

    setFallbackModel: (provider, model) => serial(async () => {
      const state = await loadState();
      if (!state.providers[provider]?.secret) return;
      state.providers[provider].fallbackModel = model;
      await saveState(state);
    }),

    setModel: (provider, model) => serial(async () => {
      const state = await loadState();
      if (!state.providers[provider]?.secret) throw new KeystoreError('NOT_FOUND', 'Add an API key first.');
      state.providers[provider].model = model;
      await saveState(state);
    }),

    // Plaintext key for one LLM call. Callers must not store or log it.
    async getKey(provider) {
      const state = await loadState();
      const entry = state.providers[provider];
      if (!entry?.secret) return null;
      return decrypt(await activeKey(state), entry.secret, provider);
    },

    async getModel(provider) { return (await loadState()).providers[provider]?.model ?? null; },
    // The provider's recommended model, used once when the chosen one is busy.
    async getFallbackModel(provider) { return (await loadState()).providers[provider]?.fallbackModel ?? null; },

    removeKey: (provider) => serial(async () => {
      const state = await loadState();
      delete state.providers[provider];
      await saveState(state);
    }),

    // Set a passphrase, or change it: changing requires the current one, so an
    // unlocked browser alone cannot replace it.
    enablePassphrase: (passphrase, currentPassphrase) => serial(async () => {
      if (String(passphrase ?? '').length < MIN_PASSPHRASE) throw new KeystoreError('BAD_PASSPHRASE', `Use a passphrase of at least ${MIN_PASSPHRASE} characters.`);
      const state = await loadState();
      const from = state.mode === 'passphrase' ? await verifyPassphrase(state, currentPassphrase) : await activeKey(state);
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const raw = await deriveRaw(passphrase, salt);
      const to = await importAes(raw);
      await reencryptAll(state, from, to);
      Object.assign(state, { mode: 'passphrase', salt: b64(salt), iterations: PBKDF2_ITERATIONS, verifier: await encrypt(to, VERIFIER, 'verifier') });
      await saveState(state);
      memoryKey = to;
      await session.set({ [SESSION_KEY]: b64(raw) });
    }),

    async unlock(passphrase) {
      const state = await loadState();
      if (state.mode !== 'passphrase') return;
      await verifyPassphrase(state, passphrase, { remember: true });
    },

    async lock() {
      memoryKey = null;
      await session.remove(SESSION_KEY);
    },

    // Back to device protection; requires the current passphrase.
    disablePassphrase: (passphrase) => serial(async () => {
      const state = await loadState();
      if (state.mode !== 'passphrase') return;
      const from = await verifyPassphrase(state, passphrase);
      await reencryptAll(state, from, await deviceKey());
      for (const k of ['salt', 'iterations', 'verifier']) delete state[k];
      state.mode = 'device';
      await saveState(state);
      memoryKey = null;
      await session.remove(SESSION_KEY);
    }),

    // Every stored secret, decrypted, for trace redaction only.
    async allKeys() {
      const state = await loadState();
      let key;
      try { key = await activeKey(state); } catch { return []; }
      const out = [];
      for (const [provider, e] of Object.entries(state.providers)) if (e.secret) out.push(await decrypt(key, e.secret, provider));
      return out;
    },
  };
}

// In-memory kv/session implementations (tests and Node scripts).
export function memoryKv() {
  const m = new Map();
  return { get: async (k) => m.get(k), set: async (k, v) => { m.set(k, v); }, delete: async (k) => { m.delete(k); }, raw: m };
}
export function memorySession() {
  const m = new Map();
  return { get: async (k) => ({ [k]: m.get(k) }), set: async (o) => { for (const [k, v] of Object.entries(o)) m.set(k, v); }, remove: async (k) => { m.delete(k); }, raw: m };
}

// Local credential store for LLM API keys entered in the extension.
// The extension sends a key once over the authenticated loopback API; it is
// kept ONLY here (backend/data/credentials.json, owner-only permissions) and
// is never returned to any client — only a masked hint ("…a1b2").
// Saved keys take precedence over backend/.env values.
import { readFileSync, writeFileSync, renameSync, mkdirSync, chmodSync, existsSync } from 'node:fs';
import path from 'node:path';

export const KEY_FORMAT = /^[\x21-\x7e]{16,300}$/; // printable ASCII, no spaces

export function createCredentialStore(file) {
  const read = () => {
    if (!file || file === ':memory:' || !existsSync(file)) return memory;
    try { return JSON.parse(readFileSync(file, 'utf8')); } catch { throw new Error('credentials.json is unreadable; remove it and re-enter keys'); }
  };
  let memory = {};
  const write = (data) => {
    memory = data;
    if (!file || file === ':memory:') return;
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    renameSync(tmp, file); // atomic replace
    chmodSync(file, 0o600);
  };
  return {
    get: (provider) => read()[provider] ?? null,
    set(provider, { apiKey, model }) {
      const all = read();
      const prev = all[provider] ?? {};
      all[provider] = { apiKey: apiKey ?? prev.apiKey, model: model ?? prev.model ?? null, savedAt: new Date().toISOString() };
      write(all);
      return all[provider];
    },
    remove(provider) {
      const all = read();
      delete all[provider];
      write(all);
    },
    allKeys: () => Object.values(read()).map((c) => c.apiKey).filter(Boolean),
  };
}

const FIELDS = { openai: ['openaiApiKey', 'openaiModel'], anthropic: ['anthropicApiKey', 'anthropicModel'], google: ['googleApiKey', 'googleModel'] };

// Config with saved credentials layered over .env, plus where each came from.
export function effectiveConfig(config, creds) {
  const out = { ...config, credentialSource: {} };
  for (const [provider, [keyField, modelField]] of Object.entries(FIELDS)) {
    const saved = creds?.get(provider);
    if (saved?.apiKey) { out[keyField] = saved.apiKey; out.credentialSource[provider] = 'saved'; }
    else out.credentialSource[provider] = config[keyField] ? 'env' : null;
    if (saved?.model) out[modelField] = saved.model;
  }
  return out;
}

export const keyHint = (key) => (key ? `…${key.slice(-4)}` : null);
export const keyFieldFor = (provider) => FIELDS[provider]?.[0];
export const modelFieldFor = (provider) => FIELDS[provider]?.[1];

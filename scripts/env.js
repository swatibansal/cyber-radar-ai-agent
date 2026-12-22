// Developer scripts only (the extension never reads files or env vars).
// Loads ./.env (or the legacy ./backend/.env) and returns provider keys/models.
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { lookup } from 'node:dns/promises';
import { loadSqlJs } from '../extension/core/db.js';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
for (const f of ['.env', 'backend/.env']) {
  const p = path.join(ROOT, f);
  if (existsSync(p)) { process.loadEnvFile(p); break; }
}
export const env = process.env;
export const providerKeys = {
  openai: { apiKey: env.OPENAI_API_KEY, model: env.OPENAI_MODEL },
  anthropic: { apiKey: env.ANTHROPIC_API_KEY, model: env.ANTHROPIC_MODEL || 'claude-opus-5-5' },
  google: { apiKey: env.GOOGLE_API_KEY || env.GEMINI_API_KEY, model: env.GOOGLE_MODEL },
};
export const dnsLookup = lookup;
export const wasmBinary = () => readFileSync(path.join(ROOT, 'extension', 'vendor', 'sql-wasm.wasm'));
export const loadSql = () => loadSqlJs({ wasmBinary: wasmBinary() });
export const loadScenario = async (name) => JSON.parse(readFileSync(path.join(ROOT, 'extension', 'core', 'scenarios', `${name}.json`), 'utf8'));
export const arg = (name, def) => { const i = process.argv.indexOf(`--${name}`); return i >= 0 ? process.argv[i + 1] : def; };

// Shared test wiring: in-memory SQLite (the same vendored sql.js the
// extension ships), fixed clock, mock/scripted LLMs, demo scenarios.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createConfig } from '../extension/core/config.js';
import { loadSqlJs, openDatabase } from '../extension/core/db.js';
import { openStore } from '../extension/core/store.js';
import { createRunner } from '../extension/core/runner.js';
import { createMockClient } from '../extension/core/llm.js';
import { scenarioFetcher } from '../extension/core/sources/ingest.js';

export const NOW = new Date('2026-12-21T12:00:00Z');
const here = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(here, '..');
export const EXT = path.join(ROOT, 'extension');
export const fixture = (name) => readFileSync(path.join(here, 'fixtures', 'sources', name), 'utf8');
export const wasmBinary = readFileSync(path.join(EXT, 'vendor', 'sql-wasm.wasm'));
export const SQL = await loadSqlJs({ wasmBinary });
export const loadScenario = (name) => JSON.parse(readFileSync(path.join(EXT, 'core', 'scenarios', `${name}.json`), 'utf8'));

export const openDb = (bytes = null) => openDatabase({ SQL, bytes });
export async function memStore(bytes = null, opts) { return openStore(await openDb(bytes), opts); }

export function testConfig(overrides = {}) {
  const { limits, ...rest } = overrides;
  return createConfig({ mode: 'demo', limits, ...rest });
}

// Spy that records every request the loop sends to the "LLM".
export function spyClient(inner = createMockClient()) {
  const requests = [];
  return { name: inner.name, model: inner.model, requests,
    async complete(req, opts) { requests.push(structuredClone(req)); return inner.complete(req, opts); } };
}

export async function makeEnv({ scenario = 'critical', scenarioObj, client, config: cfg, store: existing, secrets = [] } = {}) {
  const config = testConfig(cfg);
  const store = existing ?? await memStore();
  const llm = client ?? spyClient();
  const sc = scenarioObj ?? loadScenario(scenario);
  const deps = { createClient: async () => ({ client: llm, secrets }), fetcherFor: (now) => scenarioFetcher(sc, now), enrich: null };
  const runner = createRunner({ store, config, deps, clock: () => new Date(NOW) });
  async function run(trigger = 'manual') {
    const { runId, conflict } = runner.startRun({ trigger });
    if (conflict) throw new Error('unexpected conflict');
    await runner.wait(runId);
    return { runId, run: store.getRun(runId), trace: store.getTrace(runId) };
  }
  return { store, config, runner, llm, run };
}

// Build an assistant message requesting one or more tool calls.
export const toolCall = (id, name, args, raw = false) => ({ id, type: 'function', function: { name, arguments: raw ? args : JSON.stringify(args) } });
export const assistantCalls = (...calls) => ({ message: { role: 'assistant', content: null, tool_calls: calls } });
export const assistantText = (text, finish_reason = 'stop') => ({ message: { role: 'assistant', content: text }, finish_reason });
export const lastToolResults = (req) => req.messages.filter((m) => m.role === 'tool').map((m) => ({ id: m.tool_call_id, ...JSON.parse(m.content) }));

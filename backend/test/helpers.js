// Shared test wiring: in-memory DB, fixed clock, mock/scripted LLMs, scenarios.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { openStore } from '../src/store.js';
import { createRunner, loadScenario } from '../src/runner.js';
import { createMockClient } from '../src/llm.js';
import { scenarioFetcher } from '../src/sources/ingest.js';

export const NOW = new Date('2026-12-21T12:00:00Z');
const here = path.dirname(fileURLToPath(import.meta.url));
export const fixture = (name) => readFileSync(path.join(here, 'fixtures', 'sources', name), 'utf8');

export function testConfig(overrides = {}) {
  const config = loadConfig({ MOCK_MODE: 'true', DB_PATH: ':memory:', LOCAL_PAIRING_TOKEN: 'test-pairing-token-0123456789abcdef', OPENAI_API_KEY: 'sk-testsecretvalue0123456789' });
  return { ...config, ...overrides, limits: { ...config.limits, ...(overrides.limits || {}) } };
}

// Spy that records every request the loop sends to the "LLM".
export function spyClient(inner = createMockClient()) {
  const requests = [];
  return { name: inner.name, model: inner.model, requests,
    async complete(req, opts) { requests.push(structuredClone(req)); return inner.complete(req, opts); } };
}

export function makeEnv({ scenario = 'critical', scenarioObj, client, config: cfg, store: existing } = {}) {
  const config = testConfig(cfg);
  const store = existing ?? openStore(':memory:');
  const llm = client ?? spyClient();
  const sc = scenarioObj ?? loadScenario(scenario);
  const deps = { clientFactory: () => llm, fetcherFor: (now) => scenarioFetcher(sc, now), enrich: null };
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

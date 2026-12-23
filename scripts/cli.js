// Run one check in the terminal and print the execution trace (demo fixtures
// + mock LLM by default; --provider uses a real key from env/.env).
//   npm run run:cli -- --scenario campaign
//   npm run run:cli -- --provider google --full
//   npm run run:cli -- --provider google --live   # real sources, like the extension's Live mode
import { providerKeys, loadScenario, wasmBinary, arg } from './env.js';
import { openDatabase, loadSqlJs } from '../extension/core/db.js';
import { openStore } from '../extension/core/store.js';
import { createConfig } from '../extension/core/config.js';
import { createRunner } from '../extension/core/runner.js';
import { createLlmClient, createMockClient } from '../extension/core/llm.js';
import { scenarioFetcher, liveFetcher } from '../extension/core/sources/ingest.js';
import { createHttp } from '../extension/core/sources/http.js';
import { lookupCve } from '../extension/core/sources/adapters/nist-nvd.js';

const provider = arg('provider', 'mock');
const scenarioName = arg('scenario', 'critical');
const full = process.argv.includes('--full');
const live = process.argv.includes('--live');
const scenario = live ? null : await loadScenario(scenarioName);
const store = openStore(await openDatabase({ SQL: await loadSqlJs({ wasmBinary: wasmBinary() }) }));
const config = createConfig({ mode: live ? 'live' : 'demo' });
// Live: the same fetch mode the extension uses (follow redirects, final-URL check).
const http = createHttp({ fetchImpl: fetch, redirectMode: 'follow', timeoutMs: config.limits.sourceTimeoutMs });
const isKnownFor = (sourceId) => (recordId) => Boolean(store.db.prepare('SELECT 1 FROM source_records WHERE source_id = ? AND source_record_id = ? LIMIT 1').get(sourceId, recordId));
const creds = providerKeys[provider];
const runner = createRunner({ store, config, deps: {
  createClient: async () => (provider === 'mock' ? { client: createMockClient(), secrets: [] }
    : { client: createLlmClient(provider, { ...creds, config }), secrets: [creds.apiKey] }),
  resolveProvider: async () => provider,
  fetcherFor: (now) => (live ? liveFetcher({ http, options: {}, isKnownFor }) : scenarioFetcher(scenario, now)),
  enrich: live ? (cveId) => lookupCve(cveId, { http }) : null,
} });
const { runId } = runner.startRun({ trigger: 'manual' });
await runner.wait(runId);

const short = (v, n = 220) => { const s = typeof v === 'string' ? v : JSON.stringify(v); return s.length > n ? `${s.slice(0, n)}…` : s; };
console.log(`\n=== run ${runId} (${live ? 'live sources' : `scenario: ${scenarioName}`}, llm: ${provider}) ===`);
for (const e of store.getTrace(runId)) {
  const d = e.data;
  const head = `#${String(e.seq).padStart(2)} s${e.session ?? 0} +${e.elapsed_ms}ms ${e.type}`;
  if (e.type === 'llm_request') console.log(`${head}  step ${d.step}: sending ${d.messageCount} messages [${d.messages.map((m) => m.role).join(', ')}]`);
  else if (e.type === 'llm_response') console.log(`${head}  finish=${d.finishReason} ${d.message.tool_calls ? `tool_calls=${d.message.tool_calls.map((c) => `${c.function.name}#${c.id}`).join(',')}` : `content=${short(d.message.content)}`}`);
  else if (e.type === 'tool_call') console.log(`${head}  ${d.name}#${d.id} ${d.arguments}`);
  else if (e.type === 'tool_result') console.log(`${head}  #${d.id} ${short(d.result)}`);
  else if (e.type === 'ingest') console.log(`${head}  coverage complete=${d.coverage.complete} inbox=${d.inbox} states=${JSON.stringify(d.incidentStates)}`);
  else console.log(`${head}  ${short(d, 400)}`);
  if (full && e.type === 'llm_request') console.log(JSON.stringify(d.messages, null, 2));
}
const run = store.getRun(runId);
console.log(`\nStatus: ${run.status}\nSummary: ${run.summary}\nLLM calls: ${run.llm_calls}, tokens: ${run.usage?.total_tokens ?? 0}`);
for (const p of store.pendingDeliveries('chrome')) console.log(`Notification (shown by the extension): ${p.title}\n  ${p.message.replaceAll('\n', '\n  ')}`);

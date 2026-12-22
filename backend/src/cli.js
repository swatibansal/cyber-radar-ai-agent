// Run one agent check from the terminal and print the execution trace.
//   node src/cli.js                      # mock mode, scenario from MOCK_SCENARIO (default: critical)
//   node src/cli.js --scenario campaign  # pick a mock scenario
//   node src/cli.js --fresh              # use a throwaway in-memory database
//   node src/cli.js --full               # print full redacted message arrays
import { loadConfig } from './config.js';
import { openStore } from './store.js';
import { createRunner, defaultDeps } from './runner.js';

const args = process.argv.slice(2);
const flag = (name) => args.includes(`--${name}`);
const value = (name) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : undefined; };

const config = loadConfig();
if (value('scenario')) config.mockScenario = value('scenario');
if (flag('fresh')) config.dbPath = ':memory:';

const store = openStore(config.dbPath);
store.recoverAfterRestart();
const runner = createRunner({ store, config, deps: defaultDeps(config, store) });
const { runId, conflict } = runner.startRun({ trigger: 'manual' });
if (conflict) { console.error(`Another run is active: ${runId}`); process.exit(1); }
await runner.wait(runId);

const short = (v, n = 220) => { const s = typeof v === 'string' ? v : JSON.stringify(v); return s.length > n ? `${s.slice(0, n)}…` : s; };
console.log(`\n=== ${config.mode.toUpperCase()} run ${runId}${config.mockMode ? ` (scenario: ${config.mockScenario})` : ''} ===`);
for (const e of store.getTrace(runId)) {
  const d = e.data;
  const head = `#${String(e.seq).padStart(2)} s${e.session ?? 0} +${e.elapsed_ms}ms ${e.type}`;
  if (e.type === 'llm_request') console.log(`${head}  step ${d.step}: sending ${d.messageCount} messages [${d.messages.map((m) => m.role).join(', ')}]`);
  else if (e.type === 'llm_response') console.log(`${head}  finish=${d.finishReason} ${d.message.tool_calls ? `tool_calls=${d.message.tool_calls.map((c) => `${c.function.name}#${c.id}`).join(',')}` : `content=${short(d.message.content)}`}`);
  else if (e.type === 'tool_call') console.log(`${head}  ${d.name}#${d.id} ${d.arguments}`);
  else if (e.type === 'tool_result') console.log(`${head}  #${d.id} ${short(d.result)}`);
  else if (e.type === 'ingest') console.log(`${head}  coverage complete=${d.coverage.complete} inbox=${d.inbox} states=${JSON.stringify(d.incidentStates)} degraded=${JSON.stringify(d.coverage.sources.filter((s) => s.status !== 'healthy').map((s) => `${s.sourceId}:${s.status}`))}`);
  else console.log(`${head}  ${short(d, 400)}`);
  if (flag('full') && e.type === 'llm_request') console.log(JSON.stringify(d.messages, null, 2));
}
const run = store.getRun(runId);
console.log(`\nStatus: ${run.status}\nSummary: ${run.summary}\nLLM calls: ${run.llm_calls}, tokens: ${run.usage?.total_tokens ?? 0}`);
const pending = store.pendingDeliveries('chrome');
if (pending.length) console.log(`Outbox (pending Chrome notifications, delivered only by the extension):\n${pending.map((p) => `  ${p.title}\n    ${p.message.replaceAll('\n', '\n    ')}`).join('\n')}`);
store.close();

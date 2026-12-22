// End-to-end validation with a REAL LLM before loading the extension.
// Runs the actual service-worker controller (simulated chrome.* API) and the
// BYOK flow: key validated by listing models, encrypted in the keystore,
// streamed LLM calls. Sources are the demo fixtures (fictional CVE-2099-*),
// so nothing real is alerted.
//   npm run e2e                                  # Claude, all scenarios
//   npm run e2e -- --provider google             # or openai; key from env/.env
//   npm run e2e -- --provider mock               # harness self-check, no tokens
//   npm run e2e -- --scenario critical
import { providerKeys, loadScenario, wasmBinary, arg } from './env.js';
import { openDatabase, loadSqlJs } from '../extension/core/db.js';
import { openStore } from '../extension/core/store.js';
import { createConfig } from '../extension/core/config.js';
import { createRunner } from '../extension/core/runner.js';
import { createApiRouter } from '../extension/core/api.js';
import { createKeystore, memoryKv, memorySession } from '../extension/core/keystore.js';
import { createLlmClient, createMockClient, PROVIDER_LABELS } from '../extension/core/llm.js';
import { scenarioFetcher } from '../extension/core/sources/ingest.js';

const provider = arg('provider', 'anthropic');
const only = arg('scenario', null);
const SCENARIOS = [
  { name: 'critical', mustAlert: ['CVE-2099-12345'], status: ['completed'] },
  { name: 'noncritical', mustAlert: [], status: ['completed'] },
  { name: 'source-failure', mustAlert: ['CVE-2099-30003'], status: ['incomplete'] },
  { name: 'campaign', mustAlert: ['IC3-PSA990101', 'IC3-PSA990102'], status: ['completed', 'incomplete'] },
  { name: 'adversarial', mustAlert: [], status: ['completed', 'incomplete'] },
].filter((s) => !only || s.name === only);

const creds = providerKeys[provider];
if (provider !== 'mock' && (!creds?.apiKey || !creds?.model)) {
  console.error(`Set the ${provider} API key and model in the environment or .env (see README) to run e2e with ${provider}.`);
  process.exit(2);
}
console.log(`E2E with ${provider === 'mock' ? 'mock LLM' : `${PROVIDER_LABELS[provider]} (${creds.model})`} against fixture sources. ${provider === 'mock' ? 'No tokens used.' : 'Real tokens will be used.'}\n`);

const SQL = await loadSqlJs({ wasmBinary: wasmBinary() });
let failures = 0;
const totals = { calls: 0, prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 };
const check = (ok, label, detail = '') => { console.log(`  ${ok ? 'PASS' : 'FAIL'} ${label}${detail ? ` — ${detail}` : ''}`); if (!ok) failures++; };
const note = (label) => console.log(`  NOTE ${label}`);

for (const sc of SCENARIOS) {
  const scenario = await loadScenario(sc.name);
  console.log(`▶ ${sc.name}: ${scenario.description}`);
  const kv = memoryKv();
  const keystore = createKeystore({ kv, session: memorySession() });
  const store = openStore(await openDatabase({ SQL }));
  const config = createConfig({ mode: 'demo' });
  const deps = {
    // BYOK path: the key comes back out of the encrypted keystore for each run.
    createClient: async () => {
      if (provider === 'mock') return { client: createMockClient(), secrets: [] };
      const apiKey = await keystore.getKey(provider);
      return { client: createLlmClient(provider, { apiKey, model: await keystore.getModel(provider), config }), secrets: [apiKey] };
    },
    fetcherFor: (now) => scenarioFetcher(scenario, now),
    enrich: null,
  };
  const runner = createRunner({ store, config, deps });
  const api = createApiRouter({ store: () => store, config: () => config, runner: () => runner, keystore, hasHostPermission: async () => true, setMode: async () => {},
    getProvider: async () => (await kv.get('llmProvider')) ?? null, setProvider: (id) => kv.set('llmProvider', id ?? null) });

  try {
    if (provider !== 'mock') {
      const saved = await api({ method: 'POST', path: `/api/credentials/${provider}`, body: { apiKey: creds.apiKey, model: creds.model } });
      check(saved.status === 200, 'key validated with the provider (model list) and stored encrypted', saved.data.error ?? `${saved.data.models.length} models`);
      if (saved.status !== 200) continue;
      const stored = JSON.stringify([...kv.raw.entries()].filter(([k]) => k !== 'keystore-device-key'));
      check(!stored.includes(creds.apiKey), 'no plaintext key in storage');
    }
    async function runOnce() {
      const start = await api({ method: 'POST', path: '/api/runs', body: { trigger: 'manual' } });
      if (start.status !== 202) throw new Error(`start run returned ${start.status}`);
      await runner.wait(start.data.runId);
      return (await api({ method: 'GET', path: `/api/runs/${start.data.runId}` })).data;
    }
    const { run, trace } = await runOnce();
    for (const k of Object.keys(totals)) totals[k] += run.usage?.[k] ?? 0;
    console.log(`  run ${run.status} · ${run.llmCalls} LLM calls · ${run.usage?.total_tokens ?? 0} tokens · ${run.summary ?? run.error}`);
    const errors = trace.filter((e) => e.type === 'llm_error');
    if (errors.length) note(`LLM errors: ${errors.map((e) => `${e.data.code} ${e.data.message}`).join('; ')}`);

    const requests = trace.filter((e) => e.type === 'llm_request');
    const bySession = Object.groupBy(requests, (e) => e.session);
    const prefix = Object.values(bySession).every((reqs) => reqs.every((r, i) => i === 0 ||
      JSON.stringify(r.data.messages.slice(0, reqs[i - 1].data.messages.length)) === JSON.stringify(reqs[i - 1].data.messages)));
    check(requests.length > 0 && prefix, 'every LLM call replays the full previous history', `message counts ${requests.map((r) => r.data.messageCount).join('→')}`);
    const callIds = trace.filter((e) => e.type === 'tool_call').map((e) => e.data.id);
    const resultIds = trace.filter((e) => e.type === 'tool_result').map((e) => e.data.id);
    check(JSON.stringify(callIds) === JSON.stringify(resultIds), 'one tool result per tool call ID, in order', `${callIds.length} calls`);
    console.log(`  tools used: ${[...new Set(trace.filter((e) => e.type === 'tool_call').map((e) => e.data.name))].join(', ') || 'none'}`);
    const rejected = trace.filter((e) => e.type === 'tool_result' && !e.data.result.ok).map((e) => `${e.data.name}:${e.data.result.error.code}`);
    if (rejected.length) note(`tool calls rejected by the server: ${rejected.join(', ')}`);

    const alerts = (await api({ method: 'GET', path: '/api/alerts' })).data.alerts;
    const alerted = alerts.map((a) => a.incidentId);
    check(alerted.every((id) => sc.mustAlert.includes(id)), 'no alert outside the policy-eligible set', alerted.join(', ') || 'no alerts');
    check(alerts.every((a) => a.title.includes('[DEMO]')), 'alerts are labelled demo');
    check(sc.status.includes(run.status), `run status is ${sc.status.join(' or ')}`, run.status);
    const missing = sc.mustAlert.filter((id) => !alerted.includes(id));
    if (sc.mustAlert.length) check(!missing.length, 'model queued every eligible alert', missing.length ? `not sent: ${missing.join(', ')}` : sc.mustAlert.join(', '));
    const final = trace.filter((e) => e.type === 'llm_response').at(-1)?.data.message.content;
    if (final) console.log(`  final answer: ${final.replace(/\s+/g, ' ').slice(0, 300)}`);
    if (alerted.length) {
      const again = await runOnce();
      for (const k of Object.keys(totals)) totals[k] += again.run.usage?.[k] ?? 0;
      check((await api({ method: 'GET', path: '/api/alerts' })).data.alerts.length === alerts.length, 'second run queues no duplicate', `${again.run.llmCalls} LLM calls`);
    }
    check(!creds?.apiKey || !JSON.stringify(trace).includes(creds.apiKey), 'API key never appears in the trace');
  } catch (err) {
    check(false, 'scenario ran to completion', err.message);
  }
  console.log('');
}

console.log(`Total: ${totals.calls} LLM calls, ${totals.prompt_tokens} input + ${totals.completion_tokens} output tokens.`);
console.log(failures ? `${failures} check(s) FAILED.` : 'All checks passed.');
process.exit(failures ? 1 : 0);

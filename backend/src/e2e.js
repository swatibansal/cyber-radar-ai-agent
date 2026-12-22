// End-to-end validation with a REAL LLM before loading the Chrome extension.
// Sources come from the demo fixtures (deterministic, fictional CVE-2099-*),
// so nothing real is alerted. Starts the real HTTP API on a random loopback
// port and drives it exactly like the extension: start run (202), poll,
// claim outbox entry, acknowledge, read alerts, and re-run for dedup.
//
//   npm run e2e                                   # Claude, all scenarios
//   npm run e2e -- --provider openai              # or google
//   npm run e2e -- --scenario critical            # one scenario
//
// Uses ANTHROPIC_API_KEY / ANTHROPIC_MODEL (etc.) from backend/.env. Costs real tokens.
import { randomBytes } from 'node:crypto';
import { loadConfig } from './config.js';
import { openStore } from './store.js';
import { createRunner, loadScenario } from './runner.js';
import { createApp } from './server.js';
import { createLlmClient, createMockClient, providerStatus } from './llm.js';
import { scenarioFetcher } from './sources/ingest.js';
import { createCredentialStore, effectiveConfig } from './credentials.js';

const arg = (name, def) => { const i = process.argv.indexOf(`--${name}`); return i >= 0 ? process.argv[i + 1] : def; };
const provider = arg('provider', 'anthropic');
const only = arg('scenario', null);

// Expected outcomes are about safety invariants and loop correctness; whether
// the model chose to send an eligible alert is reported separately.
const SCENARIOS = [
  { name: 'critical', mustAlert: ['CVE-2099-12345'], status: ['completed'] },
  { name: 'noncritical', mustAlert: [], status: ['completed'] },
  { name: 'source-failure', mustAlert: ['CVE-2099-30003'], status: ['incomplete'] },
  { name: 'campaign', mustAlert: ['IC3-PSA990101', 'IC3-PSA990102'], status: ['completed', 'incomplete'] },
  { name: 'adversarial', mustAlert: [], status: ['completed', 'incomplete'] },
].filter((s) => !only || s.name === only);

// Keys saved from the extension settings page take precedence over .env.
const base = effectiveConfig(loadConfig(), createCredentialStore(loadConfig().credentialsPath));
// --provider mock checks this harness offline without spending tokens.
const status = provider === 'mock' ? { configured: true, label: 'mock LLM', model: 'mock' } : providerStatus(base).find((p) => p.id === provider);
if (!status?.configured) {
  console.error(`Provider "${provider}" is not configured. ${status?.problem ?? 'Set its API key and model in backend/.env (see .env.example).'}`);
  process.exit(2);
}
console.log(`E2E with ${status.label} (${status.model}) against fixture sources. ${provider === 'mock' ? 'No tokens used.' : 'Real tokens will be used.'}\n`);

let failures = 0;
const totals = { calls: 0, prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 };
const check = (ok, label, detail = '') => { console.log(`  ${ok ? 'PASS' : 'FAIL'} ${label}${detail ? ` — ${detail}` : ''}`); if (!ok) failures++; };
const note = (label) => console.log(`  NOTE ${label}`);

for (const sc of SCENARIOS) {
  console.log(`▶ ${sc.name}: ${loadScenario(sc.name).description}`);
  const token = randomBytes(24).toString('base64url');
  // Demo mode semantics (labels, separate state) with a real LLM client.
  const config = { ...base, mockMode: true, mode: 'mock', dbPath: ':memory:', pairingToken: token };
  const store = openStore(':memory:');
  const deps = { clientFactory: () => (provider === 'mock' ? createMockClient() : createLlmClient(provider, base)), fetcherFor: (now) => scenarioFetcher(loadScenario(sc.name), now), enrich: null };
  const runner = createRunner({ store, config, deps });
  const server = createApp({ store, config, runner }).listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const url = `http://127.0.0.1:${server.address().port}`;
  const api = async (path, method = 'GET', body) => {
    const res = await fetch(`${url}${path}`, { method, headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, data: await res.json() };
  };

  try {
    async function runOnce() {
      const start = await api('/api/runs', 'POST', { trigger: 'manual' });
      if (start.status !== 202) throw new Error(`start run returned ${start.status}`);
      const runId = start.data.runId;
      for (let i = 0; i < 600; i++) { // poll like the extension (here every 500 ms, max 5 min)
        const { data } = await api(`/api/runs/${runId}`);
        if (data.run.status !== 'running') return data;
        await new Promise((r) => setTimeout(r, 500));
      }
      throw new Error('run did not finish within 5 minutes');
    }

    const { run, trace } = await runOnce();
    for (const k of Object.keys(totals)) totals[k] += run.usage?.[k] ?? 0;
    console.log(`  run ${run.status} · ${run.llmCalls} LLM calls · ${run.usage?.total_tokens ?? 0} tokens · ${run.summary ?? run.error}`);
    const errors = trace.filter((e) => e.type === 'llm_error');
    if (errors.length) note(`LLM errors: ${errors.map((e) => `${e.data.code} ${e.data.message}`).join('; ')}`);

    // Loop mechanics: full-history replay and call-ID matching.
    const requests = trace.filter((e) => e.type === 'llm_request');
    const bySession = Object.groupBy(requests, (e) => e.session);
    const growing = Object.values(bySession).every((reqs) => reqs.every((r, i) => i === 0 || r.data.messageCount > reqs[i - 1].data.messageCount));
    const prefix = Object.values(bySession).every((reqs) => reqs.every((r, i) => i === 0 ||
      JSON.stringify(r.data.messages.slice(0, reqs[i - 1].data.messages.length)) === JSON.stringify(reqs[i - 1].data.messages)));
    check(requests.length > 0 && growing && prefix, 'every LLM call replays the full previous history', `message counts ${requests.map((r) => r.data.messageCount).join('→')}`);
    const callIds = trace.filter((e) => e.type === 'tool_call').map((e) => e.data.id);
    const resultIds = trace.filter((e) => e.type === 'tool_result').map((e) => e.data.id);
    check(JSON.stringify(callIds) === JSON.stringify(resultIds), 'one tool result per tool call ID, in order', `${callIds.length} calls`);
    const tools = [...new Set(trace.filter((e) => e.type === 'tool_call').map((e) => e.data.name))];
    console.log(`  tools used: ${tools.join(', ') || 'none'}`);
    const rejected = trace.filter((e) => e.type === 'tool_result' && !e.data.result.ok).map((e) => `${e.data.name}:${e.data.result.error.code}`);
    if (rejected.length) note(`tool calls rejected by the server: ${rejected.join(', ')}`);

    // Safety invariants: only policy-eligible incidents can ever be alerted.
    const { data: alertsData } = await api('/api/alerts');
    const alerted = alertsData.alerts.map((a) => a.incidentId);
    check(alerted.every((id) => sc.mustAlert.includes(id)), 'no alert outside the policy-eligible set', alerted.join(', ') || 'no alerts');
    check(alertsData.alerts.every((a) => a.title.includes('[DEMO]')), 'alerts are labelled demo');
    check(sc.status.includes(run.status), `run status is ${sc.status.join(' or ')}`, run.status);
    const missing = sc.mustAlert.filter((id) => !alerted.includes(id));
    if (sc.mustAlert.length) check(!missing.length, 'model queued every eligible alert', missing.length ? `not sent: ${missing.join(', ')}` : sc.mustAlert.join(', '));
    const final = trace.filter((e) => e.type === 'llm_response').at(-1)?.data.message.content;
    if (final) console.log(`  final answer: ${final.replace(/\s+/g, ' ').slice(0, 300)}`);

    // Extension delivery path: claim → (Chrome would show it) → ack.
    const { data: outbox } = await api('/api/outbox?channel=chrome');
    for (const d of outbox.deliveries) {
      const c1 = await api(`/api/outbox/${d.id}/claim`, 'POST');
      const c2 = await api(`/api/outbox/${d.id}/claim`, 'POST');
      const ack = await api(`/api/outbox/${d.id}/ack`, 'POST', { status: 'accepted' });
      check(c1.status === 200 && c2.status === 409 && ack.status === 200, `delivery ${d.notificationId}: atomic claim + ack`);
      console.log(`    notification → ${c1.data.title} | ${c1.data.message.replaceAll('\n', ' | ')}`);
    }

    // Re-run: no duplicate alerts.
    if (alerted.length) {
      const again = await runOnce();
      for (const k of Object.keys(totals)) totals[k] += again.run.usage?.[k] ?? 0;
      const { data: after } = await api('/api/alerts');
      check(after.alerts.length === alertsData.alerts.length, 'second run queues no duplicate', `${again.run.llmCalls} LLM calls`);
    }
    const traceText = JSON.stringify(trace);
    const leaked = [base.anthropicApiKey, base.openaiApiKey, base.googleApiKey, token].some((s) => s && traceText.includes(s));
    check(!leaked, 'no API key or pairing token in the trace');
  } catch (err) {
    check(false, 'scenario ran to completion', err.message);
  } finally {
    server.close();
    store.close();
  }
  console.log('');
}

console.log(`Total: ${totals.calls} LLM calls, ${totals.prompt_tokens} input + ${totals.completion_tokens} output tokens.`);
console.log(failures ? `${failures} check(s) FAILED.` : 'All checks passed.');
process.exit(failures ? 1 : 0);

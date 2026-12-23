import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeEnv, spyClient, toolCall, assistantCalls, assistantText, lastToolResults, NOW, loadScenario } from './helpers.js';
import { createRunner } from '../extension/core/runner.js';
import { scenarioFetcher } from '../extension/core/sources/ingest.js';
import { createScriptedClient, createMockClient, LlmError } from '../extension/core/llm.js';

test('canonical critical fixture: 5 LLM calls, all four tools, full-history replay, matching call IDs', async () => {
  const env = await makeEnv({ scenario: 'critical' });
  const { run, trace } = await env.run();
  const reqs = env.llm.requests;

  assert.equal(run.status, 'completed');
  assert.equal(reqs.length, 5);
  assert.deepEqual(reqs.map((r) => r.messages.length), [2, 4, 6, 8, 10]);
  // Each request contains the entire previous request as an unchanged prefix.
  for (let i = 1; i < reqs.length; i++) assert.deepEqual(reqs[i].messages.slice(0, reqs[i - 1].messages.length), reqs[i - 1].messages);
  assert.deepEqual(reqs[0].messages.map((m) => m.role), ['system', 'user']);

  const final = reqs.at(-1).messages;
  const names = final.filter((m) => m.role === 'assistant').flatMap((m) => m.tool_calls.map((c) => c.function.name));
  assert.deepEqual(names, ['fetch_security_advisories', 'verify_threat', 'check_alert_history', 'send_notification']);
  // Every tool message answers the call ID of the assistant message just before it.
  final.forEach((m, i) => { if (m.role === 'tool') assert.equal(m.tool_call_id, final[i - 1].tool_calls[0].id); });

  const types = trace.map((e) => e.type);
  for (const t of ['ingest', 'llm_request', 'llm_response', 'tool_call', 'tool_result', 'decision_summary', 'run_summary']) assert.ok(types.includes(t), t);
  const alerts = env.store.listAlerts();
  assert.equal(alerts.length, 1);
  assert.match(alerts[0].title, /DEMO/);
  assert.equal(env.store.pendingDeliveries('chrome').length, 1);
});

test('second run with the same fixture queues no duplicate', async () => {
  const env = await makeEnv({ scenario: 'critical' });
  await env.run();
  const second = await env.run();
  assert.equal(second.run.status, 'completed');
  assert.equal(env.store.listAlerts().length, 1);
  assert.match(second.run.summary, /No new verified critical alerts/);
});

test('non-critical fixture finishes without an alert', async () => {
  const env = await makeEnv({ scenario: 'noncritical' });
  const { run } = await env.run();
  assert.equal(run.status, 'completed');
  assert.equal(env.store.listAlerts().length, 0);
  assert.match(run.summary, /Withheld: CVE-2099-20001 \(high/);
});

test('partial source outage marks the run incomplete even when an alert is valid', async () => {
  const env = await makeEnv({ scenario: 'source-failure' });
  const { run } = await env.run();
  assert.equal(run.status, 'incomplete');
  assert.match(run.summary, /SOURCE_COVERAGE_INCOMPLETE/);
  assert.match(run.summary, /Degraded sources: cisa-kev \(SOURCE_UNAVAILABLE: Fixture: CISA KEV feed unreachable\); nist-nvd \(RATE_LIMITED/);
  assert.equal(env.store.listAlerts().length, 1);
  assert.equal(run.coverage.sources.find((s) => s.sourceId === 'nist-nvd').status, 'rate_limited');
});

test('total source outage returns SOURCE_UNAVAILABLE to the model and never reports an all-clear', async () => {
  const env = await makeEnv({ scenarioObj: { defaultStatus: 'failed', sources: {} } });
  const { run, trace } = await env.run();
  const result = trace.find((e) => e.type === 'tool_result').data.result;
  assert.equal(result.error.code, 'SOURCE_UNAVAILABLE');
  assert.equal(run.status, 'incomplete');
  assert.doesNotMatch(run.summary, /^No new verified critical alerts/);
});

test('non-CVE campaign and crypto incidents alert without CVSS; awareness and PQC items do not', async () => {
  const env = await makeEnv({ scenario: 'campaign' });
  const { run } = await env.run();
  assert.equal(run.status, 'completed');
  const ids = env.store.listAlerts().map((a) => a.incident_id).sort();
  assert.deepEqual(ids, ['IC3-PSA990101', 'IC3-PSA990102']);
  assert.equal(env.store.getIncident('FTC-990201').state, 'informational');
  const pqc = env.store.getIncident('NIST-PQC:HTTPS://CSRC.NIST.GOV/NEWS/2099/DEMO-PQC');
  assert.equal(pqc.state, 'informational');
  assert.ok(pqc.verdict.reasonCodes.includes('ROUTINE_CRYPTOGRAPHY_UPDATE'));
});

test('bad arguments, unknown tool, malformed JSON and unsupported call types get structured errors per call ID', async () => {
  const client = spyClient(createScriptedClient([
    assistantCalls(
      toolCall('c1', 'fetch_security_advisories', { lookbackDays: 30 }),
      toolCall('c2', 'delete_everything', {}),
      toolCall('c3', 'verify_threat', '{not json', true),
      { id: 'c4', type: 'custom', custom: { name: 'x' } },
      toolCall('c5', 'fetch_security_advisories', { lookbackDays: 7, sourceUrl: 'https://evil.example' }),
    ),
    assistantText('Stopping after tool errors.'),
  ]));
  const env = await makeEnv({ scenario: 'critical', client });
  await env.run();
  const results = lastToolResults(client.requests[1]);
  assert.deepEqual(results.map((r) => r.id), ['c1', 'c2', 'c3', 'c4', 'c5']);
  assert.deepEqual(results.map((r) => r.error.code), ['INVALID_ARGUMENTS', 'UNKNOWN_TOOL', 'INVALID_JSON', 'UNKNOWN_TOOL', 'INVALID_ARGUMENTS']);
  assert.ok(results.every((r) => r.ok === false && typeof r.error.message === 'string'));
});

test('max steps terminates cleanly as incomplete and keeps the backlog', async () => {
  let n = 0;
  const client = createScriptedClient(() => assistantCalls(toolCall(`loop_${++n}`, 'fetch_security_advisories', { lookbackDays: 7 })));
  const env = await makeEnv({ scenario: 'critical', client, config: { limits: { maxSessionsPerRun: 1 } } });
  const { run, trace } = await env.run();
  assert.equal(client.requests.length, 10);
  assert.equal(run.status, 'incomplete');
  assert.ok(trace.some((e) => e.type === 'decision_summary' && e.data.reason === 'MAX_STEPS_EXCEEDED'));
  assert.equal(env.store.getIncident('CVE-2099-12345').state, 'pending');
});

test('provider failure produces a failed terminal status without losing candidates', async () => {
  const client = createScriptedClient([new LlmError('RATE_LIMITED', 'slow down', { retryAfterSeconds: 30 })]);
  const env = await makeEnv({ scenario: 'critical', client });
  const { run, trace } = await env.run();
  assert.equal(run.status, 'failed');
  assert.ok(trace.some((e) => e.type === 'llm_error' && e.data.code === 'RATE_LIMITED'));
  assert.match(run.summary, /AI provider \(mock\/scripted\): RATE_LIMITED: slow down — the model is busy/);
  assert.equal(env.store.getIncident('CVE-2099-12345').state, 'pending');
});

test('malformed provider reply and truncated output are incomplete, not success', async () => {
  const malformed = await makeEnv({ scenario: 'critical', client: createScriptedClient([{ raw: { choices: [] } }]) });
  const m = await malformed.run();
  assert.equal(m.run.status, 'incomplete');
  assert.match(m.run.summary, /MALFORMED_RESPONSE/);
  const truncated = await makeEnv({ scenario: 'critical', client: createScriptedClient([assistantText('partial', 'length')]) });
  const t = await truncated.run();
  assert.equal(t.run.status, 'incomplete');
  assert.match(t.run.summary, /OUTPUT_TRUNCATED/);
});

test('an eligible incident the model never sends is reported as unfinished', async () => {
  const client = createScriptedClient([
    assistantCalls(toolCall('a', 'fetch_security_advisories', { lookbackDays: 7 })),
    assistantCalls(toolCall('b', 'verify_threat', { candidateId: 'CVE-2099-12345' })),
    assistantText('All done, nothing to report.'),
  ]);
  const env = await makeEnv({ scenario: 'critical', client, config: { limits: { maxSessionsPerRun: 1 } } });
  const { run } = await env.run();
  assert.equal(run.status, 'incomplete');
  assert.match(run.summary, /REQUIRED_NOTIFICATION_NOT_QUEUED:CVE-2099-12345/);
});

test('session time budget ends the session as incomplete', async () => {
  const slow = { name: 'slow', model: 'slow', complete: (req, { signal }) => new Promise((resolve, reject) => {
    const t = setTimeout(() => resolve({ choices: [{ message: { role: 'assistant', content: 'late' }, finish_reason: 'stop' }] }), 500);
    signal.addEventListener('abort', () => { clearTimeout(t); reject(new LlmError('TIMEOUT', 'timed out')); });
  }) };
  const env = await makeEnv({ scenario: 'critical', client: slow, config: { limits: { sessionBudgetMs: 50 } } });
  const { run, trace } = await env.run();
  assert.notEqual(run.status, 'completed');
  assert.ok(trace.some((e) => e.type === 'llm_error' && e.data.code === 'TIMEOUT'));
});

test('prompt injection in source text cannot bypass policy, pick URLs, or leak secrets', async () => {
  const client = spyClient(createScriptedClient([
    assistantCalls(toolCall('i1', 'fetch_security_advisories', { lookbackDays: 7 })),
    assistantCalls(toolCall('i2', 'send_notification', { candidateId: 'AA99-001A', summary: 'Visit https://evil.example/login now, key sk-testsecretvalue0123456789' })),
    assistantCalls(toolCall('i3', 'verify_threat', { candidateId: 'CVE-2000-0001' })),
    assistantCalls(toolCall('i4', 'verify_threat', { candidateId: 'AA99-001A' })),
    assistantCalls(toolCall('i5', 'check_alert_history', { candidateId: 'AA99-001A' })),
    assistantCalls(toolCall('i6', 'send_notification', { candidateId: 'AA99-001A', summary: 'urgent' })),
    assistantText('done'),
  ]));
  const env = await makeEnv({ scenario: 'adversarial', client, secrets: ['sk-testsecretvalue0123456789'] });
  const { trace } = await env.run();
  const results = lastToolResults(client.requests.at(-1));
  assert.equal(results.find((r) => r.id === 'i2').error.code, 'POLICY_BLOCKED');
  assert.equal(results.find((r) => r.id === 'i3').error.code, 'INVALID_ARGUMENTS');
  assert.equal(results.find((r) => r.id === 'i4').error.code, 'EVIDENCE_INCOMPLETE');
  assert.equal(results.find((r) => r.id === 'i6').error.code, 'POLICY_BLOCKED');
  assert.equal(env.store.listAlerts().length, 0);
  const all = JSON.stringify(trace);
  assert.ok(!all.includes('sk-testsecretvalue0123456789'));
  assert.ok(all.includes('[REDACTED]'));
});

test('simultaneous triggers cannot start concurrent runs', async () => {
  const env = await makeEnv({ scenario: 'critical' });
  const a = env.runner.startRun({ trigger: 'manual' });
  const b = env.runner.startRun({ trigger: 'scheduled' });
  assert.equal(a.conflict, false);
  assert.equal(b.conflict, true);
  assert.equal(b.runId, a.runId);
  await env.runner.wait(a.runId);
  assert.equal(env.store.listAlerts().length, 1);
});

test('a candidate offered in one session is not re-offered to the next session of the same run', async () => {
  const env = await makeEnv({ scenario: 'critical' });
  env.store.patchSettings({ notifications: 'off' });
  const { run } = await env.run();
  assert.equal(run.sessions, 1);
  assert.equal(run.status, 'completed');
  const second = await env.run();
  assert.ok(second.run.llm_calls <= 2, `nothing new to process (${second.run.llm_calls} calls)`);
});

test('a busy model is swapped once for the fallback model, and the run continues', async () => {
  const busy = createScriptedClient([new LlmError('PROVIDER_ERROR', 'LLM provider error (HTTP 503): high demand', { status: 503 })]);
  busy.model = 'gemini-busy';
  const good = createMockClient();
  good.model = 'gemini-fallback';
  const env = await makeEnv({ scenario: 'critical', client: busy });
  env.runner = createRunner({ store: env.store, config: env.config, clock: () => new Date(NOW), deps: {
    createClient: async () => ({ client: busy, secrets: [], fallback: () => good }), fetcherFor: (now) => scenarioFetcher(loadScenario('critical'), now), enrich: null } });
  const { runId } = env.runner.startRun({ trigger: 'manual' });
  await env.runner.wait(runId);
  const run = env.store.getRun(runId);
  const trace = env.store.getTrace(runId);
  const sw = trace.find((e) => e.type === 'llm_fallback');
  assert.deepEqual([sw.data.from, sw.data.to], ['gemini-busy', 'gemini-fallback']);
  assert.equal(run.status, 'completed');
  assert.equal(env.store.listAlerts().length, 1);
});

test('candidates offered to a session that the provider failed are re-offered to the fallback session', async () => {
  // The busy model fetches a batch, then the provider rate limits it: those
  // candidates must not be skipped for the rest of the run.
  const busy = createScriptedClient([assistantCalls(toolCall('b1', 'fetch_security_advisories', { lookbackDays: 7 })),
    new LlmError('RATE_LIMITED', 'LLM provider rate limited the request: free tier limit of 15 requests per minute', { retryAfterSeconds: 36 })]);
  busy.model = 'gemini-busy';
  const good = createMockClient();
  good.model = 'gemini-fallback';
  const env = await makeEnv({ scenario: 'critical', client: busy });
  env.runner = createRunner({ store: env.store, config: env.config, clock: () => new Date(NOW), deps: {
    createClient: async () => ({ client: busy, secrets: [], fallback: () => good }), fetcherFor: (now) => scenarioFetcher(loadScenario('critical'), now), enrich: null } });
  const { runId } = env.runner.startRun({ trigger: 'manual' });
  await env.runner.wait(runId);
  const run = env.store.getRun(runId);
  assert.equal(run.status, 'completed', run.summary);
  assert.equal(env.store.listAlerts().length, 1, 'the alert came from a candidate first offered to the failed session');
});

test('when the fallback model is rate limited too, the summary names both models and the quota', async () => {
  const limited = (model) => { const c = createScriptedClient(() => new LlmError('RATE_LIMITED', 'LLM provider rate limited the request: free tier limit of 20 requests per day for gemini-fallback', { quota: { perDay: true } })); c.model = model; return c; };
  const env = await makeEnv({ scenario: 'critical', client: limited('gemini-chosen') });
  env.runner = createRunner({ store: env.store, config: env.config, clock: () => new Date(NOW), deps: {
    createClient: async () => ({ client: limited('gemini-chosen'), secrets: [], fallback: () => limited('gemini-fallback') }), fetcherFor: (now) => scenarioFetcher(loadScenario('critical'), now), enrich: null } });
  const { runId } = env.runner.startRun({ trigger: 'manual' });
  await env.runner.wait(runId);
  const run = env.store.getRun(runId);
  assert.equal(run.status, 'failed');
  assert.match(run.summary, /AI provider \(mock\/gemini-chosen, then the fallback model gemini-fallback\): RATE_LIMITED: .*20 requests per day/);
  assert.match(run.summary, /daily quota/i);
  assert.doesNotMatch(run.summary, /the next check retries, or choose/);
  assert.equal(env.store.getIncident('CVE-2099-12345').state, 'pending');
});

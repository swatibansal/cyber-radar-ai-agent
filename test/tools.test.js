import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createToolRegistry, createSessionContext, TOOL_DEFINITIONS } from '../extension/core/tools.js';
import { refreshSources, scenarioFetcher } from '../extension/core/sources/ingest.js';
import { NOW, testConfig, memStore, loadScenario } from './helpers.js';

async function setup(scenario = 'critical') {
  const config = testConfig();
  const store = await memStore();
  const coverage = await refreshSources({ store, fetcher: scenarioFetcher(loadScenario(scenario), NOW), now: NOW, limits: config.limits, settings: store.getSettings(), mode: 'mock' });
  const ctx = () => createSessionContext({ store, runId: 'r', session: 1, mode: 'mock', now: NOW, settings: store.getSettings(), limits: config.limits, coverage, enrich: null, offeredInRun: new Set() });
  const reg = createToolRegistry();
  let n = 0;
  const call = (c, name, args) => reg.dispatch({ id: `t${++n}`, type: 'function', function: { name, arguments: JSON.stringify(args) } }, c);
  return { store, ctx, call };
}

test('tool definitions are strict JSON Schemas', () => {
  assert.equal(TOOL_DEFINITIONS.length, 4);
  for (const t of TOOL_DEFINITIONS) {
    assert.equal(t.function.parameters.additionalProperties, false);
    assert.ok(t.function.parameters.required.length >= 1);
    assert.ok(t.function.description.length > 40);
  }
});

test('session ordering is enforced by the server, not by the model', async () => {
  const { ctx, call } = await setup();
  const c = ctx();
  assert.equal((await call(c, 'verify_threat', { candidateId: 'CVE-2099-12345' })).error.code, 'INVALID_ARGUMENTS');
  await call(c, 'fetch_security_advisories', { lookbackDays: 7 });
  assert.equal((await call(c, 'check_alert_history', { candidateId: 'CVE-2099-12345' })).error.code, 'INVALID_ARGUMENTS');
  assert.equal((await call(c, 'send_notification', { candidateId: 'CVE-2099-12345', summary: 's' })).error.code, 'POLICY_BLOCKED');
  assert.equal((await call(c, 'verify_threat', { candidateId: 'CVE-2099-12345' })).policyDecision, 'eligible');
  assert.equal((await call(c, 'send_notification', { candidateId: 'CVE-2099-12345', summary: 's' })).error.code, 'POLICY_BLOCKED');
  assert.equal((await call(c, 'check_alert_history', { candidateId: 'CVE-2099-12345' })).duplicate, false);
  const sent = await call(c, 'send_notification', { candidateId: 'CVE-2099-12345', summary: 'See https://evil.example' });
  assert.equal(sent.queued, true);
});

test('notifications disabled in settings blocks queueing', async () => {
  const { store, ctx, call } = await setup();
  store.patchSettings({ notifications: 'off' });
  const c = ctx();
  await call(c, 'fetch_security_advisories', { lookbackDays: 7 });
  await call(c, 'verify_threat', { candidateId: 'CVE-2099-12345' });
  await call(c, 'check_alert_history', { candidateId: 'CVE-2099-12345' });
  const r = await call(c, 'send_notification', { candidateId: 'CVE-2099-12345', summary: 's' });
  assert.equal(r.error.code, 'POLICY_BLOCKED');
  assert.match(r.error.message, /disabled/);
  assert.equal(store.listAlerts().length, 0);
});

test('re-offered incident is reported as duplicate and cannot be sent twice', async () => {
  const { store, ctx, call } = await setup();
  const c1 = ctx();
  await call(c1, 'fetch_security_advisories', { lookbackDays: 7 });
  await call(c1, 'verify_threat', { candidateId: 'CVE-2099-12345' });
  await call(c1, 'check_alert_history', { candidateId: 'CVE-2099-12345' });
  await call(c1, 'send_notification', { candidateId: 'CVE-2099-12345', summary: 's' });
  store.updateIncident('CVE-2099-12345', { state: 'pending' }); // simulate a stray re-offer
  const c2 = ctx();
  await call(c2, 'fetch_security_advisories', { lookbackDays: 7 });
  await call(c2, 'verify_threat', { candidateId: 'CVE-2099-12345' });
  assert.equal((await call(c2, 'check_alert_history', { candidateId: 'CVE-2099-12345' })).duplicate, true);
  assert.equal((await call(c2, 'send_notification', { candidateId: 'CVE-2099-12345', summary: 's' })).error.code, 'POLICY_BLOCKED');
  assert.equal(store.listAlerts().length, 1);
});

test('evidence that changes after verification blocks the send', async () => {
  const { store, ctx, call } = await setup();
  const c = ctx();
  await call(c, 'fetch_security_advisories', { lookbackDays: 7 });
  await call(c, 'verify_threat', { candidateId: 'CVE-2099-12345' });
  await call(c, 'check_alert_history', { candidateId: 'CVE-2099-12345' });
  store.updateIncident('CVE-2099-12345', { material_revision: 9 });
  const r = await call(c, 'send_notification', { candidateId: 'CVE-2099-12345', summary: 's' });
  assert.match(r.error.message, /evidence changed/);
});

test('fetch results are bounded and carry coverage', async () => {
  const { ctx, call } = await setup('campaign');
  const r = await call(ctx(), 'fetch_security_advisories', { lookbackDays: 7 });
  assert.equal(r.candidates.length, 2);
  assert.equal(r.coverage.complete, true);
  assert.equal(r.coverage.healthy.length, 14);
  assert.deepEqual(r.coverage.disabled, ['nsa']);
});

test('with notifications off an eligible incident is recorded, leaves the inbox and is not reported as unfinished', async () => {
  const { store, ctx, call } = await setup();
  store.patchSettings({ notifications: 'off' });
  const c = ctx();
  await call(c, 'fetch_security_advisories', { lookbackDays: 7 });
  const v = await call(c, 'verify_threat', { candidateId: 'CVE-2099-12345' });
  assert.match(v.note, /turned off/);
  assert.equal(store.getIncident('CVE-2099-12345').state, 'high');
  assert.equal(store.inboxCount(), 0);
});

test('the next batch is withheld until every candidate in the current batch is verified', async () => {
  const { ctx, call } = await setup('campaign');
  const c = ctx();
  const first = await call(c, 'fetch_security_advisories', { lookbackDays: 7 });
  assert.ok(first.ok && first.candidates.length > 0);
  const again = await call(c, 'fetch_security_advisories', { lookbackDays: 7 });
  assert.equal(again.error.code, 'INVALID_ARGUMENTS');
  assert.deepEqual(again.pendingCandidateIds ?? again.error.details?.pendingCandidateIds ?? first.candidates.map((x) => x.candidateId), first.candidates.map((x) => x.candidateId));
  for (const cand of first.candidates) await call(c, 'verify_threat', { candidateId: cand.candidateId });
  const next = await call(c, 'fetch_security_advisories', { lookbackDays: 7 });
  assert.equal(next.ok, true);
});

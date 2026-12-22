import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createApp } from '../src/server.js';
import { makeEnv } from './helpers.js';

const ORIGIN = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
let server, base, env;
const TOKEN = 'test-pairing-token-0123456789abcdef';

before(async () => {
  env = makeEnv({ scenario: 'critical', config: { extensionOrigin: ORIGIN, anthropicApiKey: 'sk-ant-xxxxxxxxxxxxxxxx', anthropicModel: 'claude-opus-5-5', mockMode: false, mode: 'mock' } });
  server = createApp({ store: env.store, config: env.config, runner: env.runner }).listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const api = (path, { method = 'GET', body, token = TOKEN, origin, headers = {} } = {}) => fetch(`${base}${path}`, {
  method, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(origin ? { origin } : {}), ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
  body: body ? JSON.stringify(body) : undefined,
});

test('health is public and contains no secrets', async () => {
  const r = await fetch(`${base}/health`);
  assert.equal(r.status, 200);
  const text = await r.text();
  assert.ok(!text.includes(TOKEN));
});

test('pairing token is required; other origins are rejected; exact origin gets CORS', async () => {
  assert.equal((await api('/api/status', { token: null })).status, 401);
  assert.equal((await api('/api/status', { token: 'wrong' })).status, 401);
  assert.equal((await api('/api/status', { origin: 'https://evil.example' })).status, 403);
  const ok = await api('/api/status', { origin: ORIGIN });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('access-control-allow-origin'), ORIGIN);
  const body = await ok.json();
  assert.ok(!JSON.stringify(body).includes('sk-ant'));
  assert.equal(body.providers.find((p) => p.id === 'anthropic').configured, true);
});

test('requests addressed to a foreign Host are refused (DNS rebinding)', async () => {
  const status = await new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port: server.address().port, path: '/api/status', headers: { host: 'attacker.example', authorization: `Bearer ${TOKEN}` } },
      (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject);
  });
  assert.equal(status, 421);
});

test('POST /api/runs returns 409 while another run is active', async () => {
  const blocking = env.store.createRun({ trigger: 'manual', mode: 'mock' });
  env.store.acquireLease('run', blocking, 60_000);
  const r = await api('/api/runs', { method: 'POST', body: { trigger: 'manual' } });
  assert.equal(r.status, 409);
  assert.equal((await r.json()).runId, blocking);
  env.store.updateRun(blocking, { status: 'failed', error: 'test cleanup' });
  env.store.releaseLease('run', blocking);
});

test('POST /api/runs returns 202 and the run completes in the background', async () => {
  const a = await api('/api/runs', { method: 'POST', body: { trigger: 'manual' } });
  assert.equal(a.status, 202);
  const { runId } = await a.json();
  await env.runner.wait(runId);
  const detail = await (await api(`/api/runs/${runId}`)).json();
  assert.equal(detail.run.status, 'completed');
  assert.ok(detail.trace.some((e) => e.type === 'llm_request'));
});

test('outbox claim is atomic and acknowledgement is recorded', async () => {
  const { deliveries } = await (await api('/api/outbox?channel=chrome')).json();
  assert.equal(deliveries.length, 1);
  const id = deliveries[0].id;
  const [c1, c2] = await Promise.all([api(`/api/outbox/${id}/claim`, { method: 'POST' }), api(`/api/outbox/${id}/claim`, { method: 'POST' })]);
  assert.deepEqual([c1.status, c2.status].sort(), [200, 409]);
  assert.equal((await api(`/api/outbox/${id}/ack`, { method: 'POST', body: { status: 'bogus' } })).status, 400);
  assert.equal((await api(`/api/outbox/${id}/ack`, { method: 'POST', body: { status: 'accepted' } })).status, 200);
  const { alerts, unread } = await (await api('/api/alerts')).json();
  assert.equal(alerts[0].deliveryStatus, 'accepted');
  assert.equal(unread, 1);
  assert.equal((await api(`/api/alerts/${alerts[0].id}/read`, { method: 'POST' })).status, 200);
});

test('settings are validated; provider must be configured', async () => {
  assert.equal((await api('/api/settings', { method: 'PATCH', body: { notifications: 'sometimes' } })).status, 400);
  assert.equal((await api('/api/settings', { method: 'PATCH', body: { recipient: 'x@y' } })).status, 400);
  assert.equal((await api('/api/settings', { method: 'PATCH', body: { llmProvider: 'google' } })).status, 400);
  assert.equal((await api('/api/settings', { method: 'PATCH', body: { scheduleMinutes: 5 } })).status, 400);
  assert.equal((await api('/api/settings', { method: 'PATCH', body: { scheduleMinutes: 60 } })).status, 200);
  const ok = await api('/api/settings', { method: 'PATCH', body: { llmProvider: 'anthropic', monitoringEnabled: false } });
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).settings.llmProvider, 'anthropic');
  assert.equal((await api('/api/runs', { method: 'POST', body: { trigger: 'scheduled' } })).status, 409);
});

test('malformed JSON and wrong content type are rejected without stack traces', async () => {
  const bad = await fetch(`${base}/api/settings`, { method: 'PATCH', headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' }, body: '{oops' });
  assert.equal(bad.status, 400);
  assert.ok(!(await bad.text()).includes('at '));
  const wrongType = await fetch(`${base}/api/settings`, { method: 'PATCH', headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'text/plain' }, body: 'x' });
  assert.equal(wrongType.status, 415);
});

test('sources endpoint exposes all 15 sources with status', async () => {
  const { sources } = await (await api('/api/sources')).json();
  assert.equal(sources.length, 15);
  assert.ok(sources.every((s) => s.status));
});

test('operator review: needs_review incidents can be dismissed or requeued with an audit trail, never forced to alert', async () => {
  env.store.createIncident({ id: 'AA99-777A', type: 'campaign', title: 't', state: 'needs_review', fingerprint: 'f', latestSourceAt: null, now: new Date().toISOString() });
  env.store.updateIncident('AA99-777A', { verdict: { decision: 'needs_review', reasonCodes: ['MITIGATION_MISSING'] } });
  const { incidents } = await (await api('/api/review')).json();
  assert.deepEqual(incidents.map((i) => i.id), ['AA99-777A']);
  assert.deepEqual(incidents[0].reasonCodes, ['MITIGATION_MISSING']);
  assert.equal((await api('/api/review/AA99-777A', { method: 'POST', body: { action: 'approve' } })).status, 400);
  const r = await api('/api/review/AA99-777A', { method: 'POST', body: { action: 'requeue', note: 'source fixed' } });
  assert.equal(r.status, 200);
  const body = await r.json();
  assert.equal(body.state, 'pending');
  assert.equal(body.history[0].note, 'source fixed');
  assert.equal((await api('/api/review/AA99-777A', { method: 'POST', body: { action: 'dismiss' } })).status, 409);
});

test('credentials: keys are validated with the provider, stored backend-side, never returned, and override .env', async () => {
  const { createCredentialStore } = await import('../src/credentials.js');
  const { LlmError } = await import('../src/llm.js');
  const creds = createCredentialStore(':memory:');
  const seen = [];
  const fakeList = async (provider, key) => { seen.push([provider, key]); if (key.startsWith('bad')) throw new LlmError('AUTH_ERROR', 'nope'); return ['gemini-3.5-flash-lite', 'gemini-3.5-flash']; };
  const app = createApp({ store: env.store, config: env.config, runner: env.runner, creds, listModelsImpl: fakeList }).listen(0, '127.0.0.1');
  await new Promise((r) => app.once('listening', r));
  const u = `http://127.0.0.1:${app.address().port}`;
  const call = (path, method = 'GET', body) => fetch(`${u}${path}`, { method, headers: { authorization: `Bearer ${TOKEN}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  try {
    const KEY = 'AIzaTESTKEYtestkey1234567890abcd';
    assert.equal((await call('/api/credentials/google', 'POST', { apiKey: 'short' })).status, 400);
    assert.equal((await call('/api/credentials/google', 'POST', { apiKey: 'has spaces in it but long enough' })).status, 400);
    assert.equal((await call('/api/credentials/nope', 'POST', { apiKey: KEY })).status, 404);
    const bad = await call('/api/credentials/google', 'POST', { apiKey: 'bad-key-0123456789abcdef' });
    assert.equal(bad.status, 400);
    assert.equal(creds.get('google'), null);
    const ok = await call('/api/credentials/google', 'POST', { apiKey: KEY });
    const body = await ok.json();
    assert.equal(ok.status, 200);
    assert.deepEqual(body.models, ['gemini-3.5-flash-lite', 'gemini-3.5-flash']);
    assert.equal(body.provider.keyHint, '…abcd');
    assert.equal(body.provider.source, 'saved');
    assert.equal(body.provider.configured, false); // no model chosen yet
    assert.equal((await call('/api/credentials/google', 'PATCH', { model: 'Gemini 3.5 Flash-Lite' })).status, 400);
    const m = await (await call('/api/credentials/google', 'PATCH', { model: 'gemini-3.5-flash-lite' })).json();
    assert.equal(m.provider.configured, true);
    const all = await (await call('/api/credentials')).text();
    assert.ok(!all.includes(KEY), 'key must never be returned');
    const status = await (await call('/api/status')).text();
    assert.ok(!status.includes(KEY));
    assert.equal((await call('/api/settings', 'PATCH', { llmProvider: 'google' })).status, 200);
    assert.equal((await call('/api/credentials/google', 'DELETE')).status, 200);
    assert.equal(creds.get('google'), null);
    assert.equal(env.store.getSettings().llmProvider, null);
  } finally { app.close(); }
});

test('credential file is written with owner-only permissions', async () => {
  const { mkdtempSync, statSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const path = await import('node:path');
  const { createCredentialStore } = await import('../src/credentials.js');
  const file = path.join(mkdtempSync(path.join(tmpdir(), 'csa-cred-')), 'sub', 'credentials.json');
  const creds = createCredentialStore(file);
  creds.set('anthropic', { apiKey: 'sk-ant-fakefakefakefakefake', model: 'claude-opus-5-5' });
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.equal(createCredentialStore(file).get('anthropic').model, 'claude-opus-5-5');
});

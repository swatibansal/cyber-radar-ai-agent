// Runs the real service-worker controller (extension/core/controller.js) with
// a simulated chrome.* API: scheduler, delivery, persistence across worker
// restarts, demo/live separation, BYOK key handling and locked keys.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { createController, SCHEDULE_ALARM } from '../extension/core/controller.js';
import { memoryKv, memorySession } from '../extension/core/keystore.js';
import { EXT, loadScenario, wasmBinary } from './helpers.js';

function fakeChrome({ permission = 'granted', grantedOrigins = [] } = {}) {
  const alarms = new Map();
  const store = {};
  const log = { created: [], shown: [], badge: '' };
  const notifications = new Map();
  const origins = new Set(grantedOrigins);
  return {
    log, alarms, store, origins,
    runtime: { id: 'testext', getURL: (p) => `chrome-extension://testext/${p}`, getPlatformInfo: (cb) => cb?.({}) },
    alarms: {
      get: async (n) => alarms.get(n),
      create: async (n, info) => { const a = { name: n, periodInMinutes: info.periodInMinutes, scheduledTime: Date.now() + info.delayInMinutes * 60_000 }; alarms.set(n, a); log.created.push(a); },
      clear: async (n) => alarms.delete(n),
    },
    storage: { local: {
      get: async (keys) => { const ks = [].concat(keys); return Object.fromEntries(ks.filter((k) => k in store).map((k) => [k, structuredClone(store[k])])); },
      set: async (o) => { Object.assign(store, structuredClone(o)); },
    } },
    notifications: {
      getPermissionLevel: async () => permission,
      create: async (id, opts) => { notifications.set(id, opts); log.shown.push({ id, ...opts }); return id; },
      getAll: async () => Object.fromEntries(notifications),
    },
    action: { setBadgeText: async ({ text }) => { log.badge = text; }, setBadgeBackgroundColor: async () => {} },
    permissions: { contains: async ({ origins: o }) => o.every((x) => origins.has(x)) },
  };
}

async function boot({ chrome = fakeChrome(), kv = memoryKv(), session = memorySession(), fetchImpl } = {}) {
  const c = await createController({ chrome, kv, session, sqlOptions: { wasmBinary }, loadScenario: async (n) => loadScenario(n), fetchImpl });
  await c.start();
  const api = (method, p, body) => c.handleMessage({ type: 'api', method, path: p, body });
  return { c, chrome, kv, session, api };
}
const settle = async (c) => { const id = c.store.activeRun(); if (id) await c.runner.wait(id); await new Promise((r) => setTimeout(r, 10)); };

test('fresh install: demo mode, a single 4-hour alarm, no duplicate on restart', async () => {
  const { c, chrome, kv } = await boot();
  assert.equal(c.mode, 'demo');
  assert.equal(chrome.alarms.get(SCHEDULE_ALARM) && (await chrome.alarms.get(SCHEDULE_ALARM)).periodInMinutes, 240);
  await boot({ chrome, kv });
  assert.equal(chrome.log.created.length, 1);
});

test('alarm -> scheduled run -> demo notification shown once with a stable ID -> acknowledged', async () => {
  const { c, chrome, api } = await boot();
  await c.onAlarm({ name: SCHEDULE_ALARM });
  await settle(c);
  assert.deepEqual(chrome.log.shown.map((n) => n.id), ['csa-CVE-2099-12345-r1-alert']);
  assert.match(chrome.log.shown[0].title, /DEMO/);
  const { data } = await api('GET', '/api/alerts');
  assert.equal(data.alerts[0].deliveryStatus, 'accepted');
  assert.equal(chrome.log.badge, '1');
  const info = await c.handleMessage({ type: 'scheduleInfo' });
  assert.equal(info.log[0].source, 'alarm');
  await c.onAlarm({ name: SCHEDULE_ALARM });
  await settle(c);
  assert.equal(chrome.log.shown.length, 1, 'second scheduled run: no duplicate notification');
});

test('state persists across a service-worker restart (database reloaded from IndexedDB bytes)', async () => {
  const kv = memoryKv();
  const first = await boot({ kv });
  await first.c.handleMessage({ type: 'runNow' });
  await settle(first.c);
  assert.ok(kv.raw.get('db-demo') instanceof Uint8Array);
  const second = await boot({ kv, chrome: fakeChrome() });
  const { data } = await second.api('GET', '/api/alerts');
  assert.equal(data.alerts.length, 1);
  const runs = (await second.api('GET', '/api/runs')).data.runs;
  assert.equal(runs[0].status, 'completed');
  assert.equal(runs[0].llmCalls, 5);
});

test('interval change, pause and scheduler test mode drive the alarm', async () => {
  const { c, chrome, api } = await boot();
  await api('PATCH', '/api/settings', { scheduleMinutes: 60 });
  assert.equal((await chrome.alarms.get(SCHEDULE_ALARM)).periodInMinutes, 60);
  let info = await c.handleMessage({ type: 'startScheduleTest', minutes: 10 });
  assert.equal(info.periodInMinutes, 1);
  info = await c.handleMessage({ type: 'stopScheduleTest' });
  assert.equal(info.periodInMinutes, 60);
  await api('PATCH', '/api/settings', { monitoringEnabled: false });
  assert.equal(await chrome.alarms.get(SCHEDULE_ALARM), undefined);
  info = await c.handleMessage({ type: 'triggerScheduledNow' });
  assert.match(info.log[0].outcome, /not started: Monitoring is paused/);
});

test('blocked OS notifications are recorded as failed; stuck deliveries are reconciled, never re-shown', async () => {
  const kv = memoryKv();
  const { c, chrome } = await boot({ kv, chrome: fakeChrome({ permission: 'denied' }) });
  await c.handleMessage({ type: 'runNow' });
  await settle(c);
  assert.equal(chrome.log.shown.length, 0);
  assert.equal(c.store.listAlerts()[0].delivery_status, 'failed');
  // Simulate a crash mid-delivery, then a restart.
  const alertId = c.store.listAlerts()[0].id;
  c.store.db.prepare("UPDATE deliveries SET status = 'dispatching' WHERE alert_id = ?").run(alertId);
  await c.deliver();
  const restarted = await boot({ kv });
  assert.equal(restarted.c.store.getAlert(alertId).delivery_status, 'uncertain');
  assert.equal(restarted.chrome.log.shown.length, 0);
});

test('demo and live data are separate; live without a provider fails clearly instead of reporting all-clear', async () => {
  const { c, api } = await boot();
  await c.handleMessage({ type: 'runNow' });
  await settle(c);
  assert.equal((await api('POST', '/api/mode', { mode: 'live' })).data.mode, 'live');
  assert.equal((await api('GET', '/api/alerts')).data.alerts.length, 0, 'demo alerts do not leak into live');
  const { data } = await api('POST', '/api/runs', { trigger: 'manual' });
  await c.runner.wait(data.runId);
  const run = (await api('GET', `/api/runs/${data.runId}`)).data.run;
  assert.equal(run.status, 'failed');
  assert.match(run.error, /LLM_NOT_CONFIGURED/);
  await api('POST', '/api/mode', { mode: 'demo' });
  assert.equal((await api('GET', '/api/alerts')).data.alerts.length, 1);
});

test('BYOK: key requires host permission, is validated, stored encrypted, never returned; locked keys pause runs', async () => {
  const KEY = 'AIzaREALLOOKINGkey0123456789abcdWXYZ';
  const chrome = fakeChrome();
  const providerFetch = async (url) => {
    const u = new URL(url);
    assert.equal(u.origin, 'https://generativelanguage.googleapis.com');
    return new Response(JSON.stringify({ models: [{ name: 'models/gemini-3.5-flash-lite', supportedGenerationMethods: ['generateContent'] }] }), { status: 200 });
  };
  const { c, kv, api } = await boot({ chrome, fetchImpl: providerFetch });
  c.router; // eslint-disable-line no-unused-expressions
  // The router's listModels uses global fetch by default; route it through the fake for this test.
  const origFetch = globalThis.fetch;
  globalThis.fetch = providerFetch;
  try {
    const denied = await api('POST', '/api/credentials/google', { apiKey: KEY });
    assert.equal(denied.status, 403);
    assert.equal(denied.data.code, 'PERMISSION_REQUIRED');
    chrome.origins.add('https://generativelanguage.googleapis.com/*');
    const saved = await api('POST', '/api/credentials/google', { apiKey: KEY });
    assert.equal(saved.status, 200);
    assert.equal(saved.data.provider.keyHint, '…WXYZ');
    assert.equal(saved.data.provider.model, 'gemini-3.5-flash-lite', 'default model picked from the real list');
    assert.equal(saved.data.selected, 'google', 'first configured provider is selected automatically');
    assert.equal((await api('PATCH', '/api/credentials/google', { model: 'gemini-3.5-flash-lite' })).status, 200);
    assert.equal((await api('PATCH', '/api/settings', { llmProvider: 'google' })).status, 200);
    for (const p of ['/api/status', '/api/credentials', '/api/settings']) assert.ok(!JSON.stringify((await api('GET', p)).data).includes(KEY), p);
    const stored = JSON.stringify([...kv.raw.entries()].filter(([k]) => k !== 'keystore-device-key'), (k, v) => (v instanceof Uint8Array ? '[bytes]' : v));
    assert.ok(!stored.includes(KEY), 'key is not stored in plaintext');

    await api('POST', '/api/mode', { mode: 'live' });
    await api('PATCH', '/api/settings', { llmProvider: 'google' });
    await api('POST', '/api/keystore/passphrase', { passphrase: 'correct horse battery' });
    await api('POST', '/api/keystore/lock');
    const { data } = await api('POST', '/api/runs', { trigger: 'scheduled' });
    await c.runner.wait(data.runId);
    const run = (await api('GET', `/api/runs/${data.runId}`)).data.run;
    assert.equal(run.status, 'failed');
    assert.match(run.error, /KEYS_LOCKED/);
    assert.equal((await api('POST', '/api/keystore/unlock', { passphrase: 'nope nope nope' })).status, 400);
    assert.equal((await api('POST', '/api/keystore/unlock', { passphrase: 'correct horse battery' })).data.keystore.locked, false);
    assert.equal((await api('DELETE', '/api/credentials/google')).status, 200);
    assert.equal((await api('GET', '/api/settings')).data.settings.llmProvider, null);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('regression: key saved in demo mode is used after switching to live, with no extra provider/model step', async () => {
  const KEY = 'AIzaREALLOOKINGkey0123456789abcdWXYZ';
  const chrome = fakeChrome({ grantedOrigins: ['https://generativelanguage.googleapis.com/*'] });
  const llmCalls = [];
  const fetchImpl = async (url, init) => {
    const u = new URL(url);
    if (u.origin === 'https://generativelanguage.googleapis.com' && u.pathname === '/v1beta/models') {
      return new Response(JSON.stringify({ models: ['gemini-3.8-flash', 'gemini-3.5-flash-lite', 'gemini-3.8-flash-preview'].map((n) => ({ name: `models/${n}`, supportedGenerationMethods: ['generateContent'] })) }));
    }
    if (u.origin === 'https://generativelanguage.googleapis.com') {
      llmCalls.push({ path: u.pathname, key: init.headers['x-goog-api-key'] });
      const chunk = { candidates: [{ content: { role: 'model', parts: [{ text: 'Check incomplete: sources unavailable.' }] }, finishReason: 'STOP' }], usageMetadata: { totalTokenCount: 5 } };
      return new Response(`data: ${JSON.stringify(chunk)}\n\n`, { headers: { 'content-type': 'text/event-stream' } });
    }
    return new Response('busy', { status: 503 }); // official sources unreachable in this test
  };
  const { c, api } = await boot({ chrome, fetchImpl });
  assert.equal(c.mode, 'demo');
  const saved = await api('POST', '/api/credentials/google', { apiKey: KEY });
  assert.equal(saved.data.provider.model, 'gemini-3.5-flash-lite', 'flash-lite preferred over the (often overloaded) newest flash');
  assert.equal((await api('GET', '/api/settings')).data.settings.llmProvider, 'google');
  await api('POST', '/api/mode', { mode: 'live' });
  assert.equal((await api('GET', '/api/status')).data.settings.llmProvider, 'google', 'provider choice is global, not per mode');
  const { data } = await api('POST', '/api/runs', { trigger: 'manual' });
  await c.runner.wait(data.runId);
  const run = (await api('GET', `/api/runs/${data.runId}`)).data;
  assert.doesNotMatch(run.run.error ?? '', /LLM_NOT_CONFIGURED/);
  assert.equal(run.run.status, 'incomplete'); // sources down -> honest incomplete, not all-clear
  assert.equal(run.trace.find((e) => e.type === 'llm_request').data.provider, 'google');
  assert.deepEqual(llmCalls[0], { path: '/v1beta/models/gemini-3.5-flash-lite:streamGenerateContent', key: KEY });
  assert.ok(!JSON.stringify(run.trace).includes(KEY));
});

test('missing setup is explained precisely', async () => {
  const { c, api } = await boot();
  await api('POST', '/api/mode', { mode: 'live' });
  const { data } = await api('POST', '/api/runs', { trigger: 'manual' });
  await c.runner.wait(data.runId);
  assert.match((await api('GET', `/api/runs/${data.runId}`)).data.run.error, /Add an API key for Gemini, Claude or OpenAI/);
});

test('API rejects invalid settings, unknown routes and malformed review actions', async () => {
  const { api } = await boot();
  assert.equal((await api('PATCH', '/api/settings', { scheduleMinutes: 5 })).status, 400);
  assert.equal((await api('PATCH', '/api/settings', { recipient: 'x@y' })).status, 400);
  assert.equal((await api('PATCH', '/api/settings', { llmProvider: 'google' })).status, 400);
  assert.equal((await api('GET', '/api/nope')).status, 404);
  assert.equal((await api('POST', '/api/review/AA99-1', { action: 'approve' })).status, 400);
  assert.equal((await api('GET', '/api/sources')).data.sources.length, 15);
});

test('manifest: MV3 module worker, minimal permissions, providers optional, strict CSP, no remote code', () => {
  const m = JSON.parse(readFileSync(path.join(EXT, 'manifest.json'), 'utf8'));
  assert.equal(m.manifest_version, 3);
  assert.equal(m.background.type, 'module');
  assert.deepEqual([...m.permissions].sort(), ['alarms', 'notifications', 'storage']);
  assert.ok(m.host_permissions.every((h) => h.startsWith('https://') && !h.includes('*.') && h !== 'https://*/*'));
  assert.deepEqual(m.optional_host_permissions, ['https://api.openai.com/*', 'https://api.anthropic.com/*', 'https://generativelanguage.googleapis.com/*']);
  assert.equal(m.content_security_policy.extension_pages, "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
  assert.equal(m.content_scripts, undefined);
  assert.equal(m.externally_connectable, undefined);
  for (const f of ['background.js', 'options.js', 'popup.js', 'api.js', 'trace.js', 'alert.js']) {
    const src = readFileSync(path.join(EXT, f), 'utf8');
    assert.ok(!/storage\.sync|localStorage|sessionStorage/.test(src), `${f}: no sync/localStorage`);
    assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|eval\(|new Function/.test(src), `${f}: no HTML injection or eval`);
    assert.ok(!/console\.(log|info|debug)\([^)]*(apiKey|keyInput|passphrase)/i.test(src), `${f}: never logs secrets`);
    assert.ok(!/<script[^>]+src=["']https?:/i.test(src));
  }
});

// Every message type and route the popup, settings, trace and alerts pages send,
// in the order a user would click through them, with the response shapes the
// pages read. Demo mode: no network.
test('page flows: every popup/settings/trace/alerts call is answered with the fields the pages read', async () => {
  const { c, api } = await boot();
  const msg = (type, extra = {}) => c.handleMessage({ type, ...extra });
  const has = (obj, keys, where) => { for (const k of keys) assert.ok(k in obj, `${where} lacks ${k}`); };

  // popup: initial render
  let status = (await api('GET', '/api/status')).data;
  has(status, ['mode', 'settings', 'activeRunId', 'lastRun', 'latestAlert', 'unread', 'providers', 'keystore', 'lastScheduledRun', 'storageError'], 'status');
  has(status.settings, ['monitoringEnabled', 'notifications', 'audiences', 'llmProvider', 'scheduleMinutes'], 'settings');
  assert.equal(status.providers.length, 3);
  has(status.providers[0], ['id', 'label', 'configured', 'model', 'keyHint'], 'provider');
  let info = await msg('scheduleInfo');
  has(info, ['enabled', 'scheduledTime', 'periodInMinutes', 'scheduleMinutes', 'testUntil', 'log'], 'scheduleInfo');

  // popup: Run check now, then the result the popup polls for
  const started = await msg('runNow');
  assert.ok(started.runId && !started.error);
  assert.equal((await msg('runNow')).alreadyRunning, true, 'second click joins the active run');
  await settle(c);
  status = (await api('GET', '/api/status')).data;
  assert.equal(status.lastRun.status, 'completed');
  has(status.lastRun, ['id', 'trigger', 'summary', 'coverage', 'usage', 'llmCalls', 'finishedAt'], 'lastRun');
  assert.ok(Array.isArray(status.lastRun.coverage.sources));
  has(status.latestAlert, ['id', 'title', 'createdAt', 'deliveryStatus'], 'latestAlert');
  assert.equal(status.unread, 1);

  // popup: monitoring toggle
  assert.equal((await api('PATCH', '/api/settings', { monitoringEnabled: false })).status, 200);
  assert.equal((await msg('scheduleChanged')).enabled, false);
  assert.equal((await api('PATCH', '/api/settings', { monitoringEnabled: true })).status, 200);

  // trace page
  const runs = (await api('GET', '/api/runs')).data.runs;
  has(runs[0], ['id', 'status', 'trigger', 'startedAt'], 'runs[0]');
  const detail = (await api('GET', `/api/runs/${runs[0].id}`)).data;
  has(detail, ['run', 'trace'], 'run detail');
  for (const e of detail.trace) has(e, ['seq', 'type', 'elapsed_ms', 'data'], 'trace event');
  const kinds = new Set(detail.trace.map((e) => e.type));
  for (const k of ['ingest', 'llm_request', 'llm_response', 'tool_call', 'tool_result', 'decision_summary', 'run_summary']) assert.ok(kinds.has(k), k);
  assert.equal((await api('GET', '/api/runs/nope')).status, 404);

  // alerts page: detail, read, history, review queue
  const alerts = (await api('GET', '/api/alerts')).data.alerts;
  const a = (await api('GET', `/api/alerts/${alerts[0].id}`)).data.alert;
  has(a, ['id', 'incidentId', 'revision', 'title', 'message', 'details', 'deliveryStatus'], 'alert');
  has(a.details, ['policyPath', 'reasonCodes', 'mitigation', 'sourceUrls'], 'alert.details');
  assert.equal((await api('POST', `/api/alerts/${alerts[0].id}/read`)).status, 200);
  assert.equal((await api('GET', '/api/status')).data.unread, 0);
  assert.equal((await api('GET', '/api/alerts/missing')).status, 404);
  const review = (await api('GET', '/api/review')).data;
  assert.ok(Array.isArray(review.incidents));
  assert.equal((await api('POST', '/api/review/CVE-2099-12345', { action: 'dismiss' })).status, 409, 'not awaiting review');

  // settings page: scheduler test mode and the manual scheduled trigger
  info = await msg('startScheduleTest', { minutes: 10 });
  assert.ok(info.testUntil > Date.now() && info.periodInMinutes === 1);
  info = await msg('triggerScheduledNow');
  assert.equal(info.log[0].source, 'manual-test');
  await settle(c);
  info = await msg('stopScheduleTest');
  assert.equal(info.testUntil, null);
  assert.equal(info.periodInMinutes, 240);
  assert.equal((await msg('testNotification')).ok, true);

  // settings page: notifications, audiences, interval, mode
  assert.equal((await api('PATCH', '/api/settings', { notifications: 'off' })).status, 200);
  assert.equal((await api('PATCH', '/api/settings', { audiences: ['consumer', 'cloud'] })).status, 200);
  assert.equal((await api('PATCH', '/api/settings', { scheduleMinutes: 120 })).status, 200);
  assert.equal((await msg('scheduleChanged')).periodInMinutes, 120);
  assert.equal((await api('PATCH', '/api/settings', { scheduleMinutes: 45 })).status, 400);

  // settings page: provider cards without a key
  assert.equal((await api('GET', '/api/credentials/google/models')).status, 409);
  assert.equal((await api('PATCH', '/api/credentials/google', { model: 'x' })).status, 409);
  assert.equal((await api('DELETE', '/api/credentials/google')).status, 200);
  // key protection, with no keys yet
  assert.equal((await api('POST', '/api/keystore/passphrase', { passphrase: 'short' })).status, 400);
  assert.equal((await api('POST', '/api/keystore/passphrase', { passphrase: 'a long enough passphrase' })).status, 200);
  assert.equal((await api('POST', '/api/keystore/lock')).status, 200);
  assert.equal((await api('GET', '/api/status')).data.keystore.locked, true);
  assert.equal((await api('POST', '/api/keystore/unlock', { passphrase: 'wrong one entirely' })).status, 400);
  assert.equal((await api('POST', '/api/keystore/unlock', { passphrase: 'a long enough passphrase' })).status, 200);
  assert.equal((await api('DELETE', '/api/keystore/passphrase', { passphrase: 'a long enough passphrase' })).status, 200);
  // mode switch is refused while a check runs, allowed after
  const r = await msg('runNow');
  assert.ok(r.runId);
  assert.equal((await api('POST', '/api/mode', { mode: 'live' })).status, 409);
  await settle(c);
  assert.equal((await api('POST', '/api/mode', { mode: 'live' })).status, 200);
  assert.equal((await api('GET', '/api/status')).data.mode, 'live');
  assert.equal((await api('GET', '/api/alerts')).data.alerts.length, 0, 'live data is separate');
  assert.deepEqual(await msg('nonsense'), { error: 'Unknown message' });
});

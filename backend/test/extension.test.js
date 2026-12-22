// Runs the real extension service worker (extension/background.js) inside a
// VM with a simulated chrome.* API and a fake backend, to verify the
// scheduler, polling and notification delivery without a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const EXT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'extension');
const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };

function loadWorker({ settings = { monitoringEnabled: true, scheduleMinutes: 240 }, storage = {}, permission = 'granted', offline = false, outbox = [] } = {}) {
  const listeners = {};
  const on = (name) => ({ addListener: (fn) => { listeners[name] = fn; } });
  const alarms = new Map();
  const log = { created: [], cleared: [], requests: [], shown: [], acks: [] };
  const store = { pairingToken: 'x'.repeat(32), ...storage };
  const backend = { settings: { ...settings, audiences: ['consumer'] }, outbox: outbox.map((d) => ({ ...d })), runStatus: 'completed' };

  const json = (status, data) => ({ ok: status < 400, status, json: async () => data });
  async function fakeFetch(url, init = {}) {
    if (offline) throw new TypeError('fetch failed');
    const u = new URL(url);
    const body = init.body ? JSON.parse(init.body) : null;
    log.requests.push({ method: init.method ?? 'GET', path: u.pathname, body, auth: init.headers?.authorization });
    const p = u.pathname;
    if (p === '/api/settings') return json(200, { settings: backend.settings });
    if (p === '/api/runs' && init.method === 'POST') return backend.settings.monitoringEnabled || body.trigger === 'manual' ? json(202, { runId: 'run_1' }) : json(409, { error: 'Monitoring is paused' });
    if (p === '/api/runs/run_1') return json(200, { run: { id: 'run_1', status: backend.runStatus } });
    if (p === '/api/outbox') return json(200, { deliveries: backend.outbox.filter((d) => ['pending', 'dispatching'].includes(d.status)) });
    const claim = p.match(/^\/api\/outbox\/(.+)\/claim$/);
    if (claim) {
      const d = backend.outbox.find((x) => x.id === claim[1]);
      if (d.status !== 'pending') return json(409, { error: 'not pending' });
      d.status = 'dispatching';
      return json(200, { claimed: true, id: d.id, alertId: `alert_${d.id}`, notificationId: d.notificationId, title: d.title, message: d.message });
    }
    const ack = p.match(/^\/api\/outbox\/(.+)\/ack$/);
    if (ack) { const d = backend.outbox.find((x) => x.id === ack[1]); d.status = body.status; log.acks.push({ id: d.id, ...body }); return json(200, { ok: true }); }
    if (p === '/api/status') return json(200, { unread: 0 });
    return json(404, { error: 'not found' });
  }

  const notifications = new Map();
  const chrome = {
    runtime: { onInstalled: on('installed'), onStartup: on('startup'), onMessage: on('message'), id: 'testext', getURL: (p) => `chrome-extension://testext/${p}` },
    alarms: {
      onAlarm: on('alarm'),
      get: async (n) => alarms.get(n),
      create: async (n, info) => { const a = { name: n, periodInMinutes: info.periodInMinutes, scheduledTime: Date.now() + (info.delayInMinutes ?? info.periodInMinutes) * 60_000 }; alarms.set(n, a); log.created.push(a); },
      clear: async (n) => { log.cleared.push(n); return alarms.delete(n); },
    },
    storage: { local: {
      get: async (keys) => { const ks = keys == null ? Object.keys(store) : [].concat(keys); return Object.fromEntries(ks.filter((k) => k in store).map((k) => [k, structuredClone(store[k])])); },
      set: async (o) => { Object.assign(store, structuredClone(o)); },
    } },
    notifications: {
      onClicked: on('click'),
      getPermissionLevel: async () => permission,
      create: async (id, opts) => { notifications.set(id, opts); log.shown.push({ id, ...opts }); return id; },
      getAll: async () => Object.fromEntries(notifications),
      clear: async (id) => notifications.delete(id),
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    tabs: { create: async () => {} },
  };
  const context = vm.createContext({ chrome, fetch: fakeFetch, console: { log() {}, error() {} }, setTimeout: () => 0, URL, Date, JSON, Math, Promise, structuredClone });
  context.self = context;
  context.importScripts = (file) => vm.runInContext(readFileSync(path.join(EXT, file), 'utf8'), context);
  vm.runInContext(readFileSync(path.join(EXT, 'background.js'), 'utf8'), context);

  const send = (msg) => new Promise((resolve) => listeners.message(msg, {}, resolve));
  return { listeners, alarms, log, store, backend, send, fire: async (name) => { listeners.alarm({ name }); await flush(); } };
}

test('on install/wake the recurring 4-hour alarm exists exactly once', async () => {
  const w = loadWorker();
  await w.send({ type: 'scheduleInfo' });
  assert.equal(w.alarms.get('scheduled-check').periodInMinutes, 240);
  w.listeners.installed();
  w.listeners.startup();
  await flush();
  assert.equal(w.log.created.filter((a) => a.name === 'scheduled-check').length, 1, 'no duplicate alarm on repeated wake');
});

test('the alarm firing starts a scheduled run, records it, and starts polling', async () => {
  const w = loadWorker();
  await w.send({ type: 'scheduleInfo' });
  await w.fire('scheduled-check');
  const start = w.log.requests.find((r) => r.method === 'POST' && r.path === '/api/runs');
  assert.deepEqual(start.body, { trigger: 'scheduled' });
  assert.match(start.auth, /^Bearer /);
  assert.ok(w.alarms.has('poll-run'));
  assert.equal(w.store.activeRunId, 'run_1');
  const info = await w.send({ type: 'scheduleInfo' });
  assert.equal(info.log[0].source, 'alarm');
  assert.equal(info.log[0].outcome, 'started');
});

test('polling delivers pending alerts: claim, show with stable ID, acknowledge, then stop polling', async () => {
  const w = loadWorker({ outbox: [{ id: 'd1', status: 'pending', notificationId: 'csa-CVE-2099-1-r1-alert', title: '[DEMO] CRITICAL', message: 'Action: update' }] });
  await w.send({ type: 'scheduleInfo' });
  await w.fire('scheduled-check');
  await w.fire('poll-run');
  assert.deepEqual(w.log.shown.map((n) => n.id), ['csa-CVE-2099-1-r1-alert']);
  assert.deepEqual(w.log.acks, [{ id: 'd1', status: 'accepted' }]);
  assert.equal(w.store.activeRunId, null);
  assert.ok(!w.alarms.has('poll-run'), 'poll alarm cleared when idle');
  await w.fire('poll-run');
  assert.equal(w.log.shown.length, 1, 'never shown twice');
});

test('changing the interval re-creates the alarm; pausing clears it; scheduled triggers respect pause', async () => {
  const w = loadWorker();
  await w.send({ type: 'scheduleInfo' });
  w.backend.settings.scheduleMinutes = 60;
  let info = await w.send({ type: 'scheduleChanged' });
  assert.equal(info.periodInMinutes, 60);
  w.backend.settings.monitoringEnabled = false;
  info = await w.send({ type: 'scheduleChanged' });
  assert.equal(info.periodInMinutes, null);
  assert.ok(!w.alarms.has('scheduled-check'));
  info = await w.send({ type: 'triggerScheduledNow' });
  assert.match(info.log[0].outcome, /not started: Monitoring is paused/);
});

test('scheduler test mode fires every minute, then restores the normal interval', async () => {
  const w = loadWorker();
  await w.send({ type: 'scheduleInfo' });
  let info = await w.send({ type: 'startScheduleTest', minutes: 10 });
  assert.equal(info.periodInMinutes, 1);
  assert.ok(info.testUntil > Date.now());
  w.store.scheduleTestUntil = Date.now() - 1; // test window elapsed
  await w.fire('scheduled-check');
  info = await w.send({ type: 'scheduleInfo' });
  assert.equal(info.periodInMinutes, 240);
  assert.equal(info.testUntil, null);
});

test('backend offline: worker keeps the last known schedule and records the error, no crash', async () => {
  const w = loadWorker({ offline: true, storage: { monitoringEnabled: true, scheduleMinutes: 120 } });
  const info = await w.send({ type: 'scheduleInfo' });
  assert.equal(info.periodInMinutes, 120);
  await w.fire('scheduled-check');
  assert.match(w.store.backendError, /Backend offline/);
  assert.match((await w.send({ type: 'scheduleInfo' })).log[0].outcome, /not started/);
});

test('blocked OS notifications are acknowledged as failed, not silently dropped', async () => {
  const w = loadWorker({ permission: 'denied', outbox: [{ id: 'd2', status: 'pending', notificationId: 'n2', title: 't', message: 'm' }] });
  await w.send({ type: 'scheduleInfo' });
  await w.fire('poll-run');
  assert.equal(w.log.shown.length, 0);
  assert.equal(w.log.acks[0].status, 'failed');
});

test('a delivery stuck in dispatching after a worker restart is reconciled, never blindly re-shown', async () => {
  const w = loadWorker({ outbox: [{ id: 'd3', status: 'dispatching', notificationId: 'n3', title: 't', message: 'm' }] });
  await w.send({ type: 'scheduleInfo' });
  assert.equal(w.log.shown.length, 0);
  assert.deepEqual(w.log.acks.map((a) => a.status), ['uncertain']);
});

test('extension never persists or sends LLM API keys', () => {
  for (const f of ['background.js', 'options.js', 'popup.js', 'api.js']) {
    const src = readFileSync(path.join(EXT, f), 'utf8');
    assert.ok(!/storage\.(local|sync|session)\.set\([^)]*apiKey/i.test(src), `${f} must not store apiKey`);
    assert.ok(!/console\.(log|info|debug)\([^)]*(apiKey|keyInput)/i.test(src), `${f} must not log keys`);
  }
  const manifest = JSON.parse(readFileSync(path.join(EXT, 'manifest.json'), 'utf8'));
  assert.deepEqual(manifest.permissions.sort(), ['alarms', 'notifications', 'storage']);
  assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1:8787/*']);
  assert.match(manifest.content_security_policy.extension_pages, /script-src 'self'/);
});

// Service-worker controller: owns the database, runner, keystore, API router,
// alarms and notification delivery. Written against an injected `chrome`
// object so it can be tested in Node with a simulated browser.
import { loadSqlJs, openDatabase, createPersister } from './db.js';
import { openStore } from './store.js';
import { createConfig } from './config.js';
import { createRunner } from './runner.js';
import { createApiRouter } from './api.js';
import { createKeystore } from './keystore.js';
import { createLlmClient, createMockClient, LlmError, PROVIDER_ORIGINS, PROVIDER_LABELS, providerStatus, listModels, pickDefaultModel } from './llm.js';
import { scenarioFetcher, liveFetcher } from './sources/ingest.js';
import { createHttp } from './sources/http.js';
import { lookupCve } from './sources/adapters/nist-nvd.js';

export const SCHEDULE_ALARM = 'scheduled-check';
const TEST_PERIOD_MINUTES = 1;
const KEEPALIVE_MS = 20_000; // extension API calls reset Chrome's 30 s idle timer

export async function createController({ chrome, kv, session, sqlOptions = {}, fetchImpl = (...a) => fetch(...a), loadScenario, clock = () => new Date() }) {
  const SQL = await loadSqlJs(sqlOptions);
  const keystore = createKeystore({ kv, session });
  let current = null; // { mode, store, config, runner, persister }

  const hasHostPermission = (origin) => chrome.permissions.contains({ origins: [`${origin}/*`] });
  // The chosen AI provider is global: the same keys serve demo and live mode.
  const getProvider = async () => (await kv.get('llmProvider')) ?? null;
  const setProvider = (id) => kv.set('llmProvider', id ?? null);

  // Explain exactly which setup step is missing.
  async function missingProviderMessage() {
    const ks = await keystore.status();
    const withKey = Object.entries(ks.providers).filter(([, p]) => p.hasKey);
    if (!withKey.length) return 'Add an API key for Gemini, Claude or OpenAI in Settings.';
    const noModel = withKey.find(([, p]) => !p.model);
    if (noModel) return `Choose a model for ${PROVIDER_LABELS[noModel[0]]} in Settings.`;
    return 'Select which AI provider to use in Settings.';
  }

  async function open(mode) {
    if (current) { await current.persister.flush(); current.store.close(); }
    const key = `db-${mode}`; // demo and live data never mix
    const db = await openDatabase({ SQL, bytes: await kv.get(key) });
    const persister = createPersister({ db, save: (bytes) => kv.set(key, bytes) });
    const store = openStore(db, { onCommit: persister.schedule });
    store.recoverAfterRestart(clock());
    const config = createConfig({ mode, mockScenario: 'critical' });
    const scenario = mode === 'demo' ? await loadScenario(config.mockScenario) : null;
    const http = createHttp({ fetchImpl, redirectMode: 'follow', timeoutMs: config.limits.sourceTimeoutMs });
    const isKnownFor = (sourceId) => (recordId) => Boolean(store.db.prepare('SELECT 1 FROM source_records WHERE source_id = ? AND source_record_id = ? LIMIT 1').get(sourceId, recordId));
    const deps = mode === 'demo'
      ? { createClient: async () => ({ client: createMockClient(), secrets: [] }), fetcherFor: (now) => scenarioFetcher(scenario, now), enrich: null }
      : {
          resolveProvider: async () => {
            const chosen = await getProvider();
            const list = providerStatus((await keystore.status()).providers);
            if (list.find((p) => p.id === chosen)?.configured) return chosen;
            return list.find((p) => p.configured)?.id ?? null; // only one set up? use it
          },
          createClient: async (provider) => {
            if (!provider) throw new LlmError('NOT_CONFIGURED', await missingProviderMessage());
            if (!(await hasHostPermission(PROVIDER_ORIGINS[provider]))) throw new LlmError('NOT_CONFIGURED', `Allow access to ${PROVIDER_ORIGINS[provider]} in Settings.`);
            const apiKey = await keystore.getKey(provider); // throws LOCKED in passphrase mode
            const model = await keystore.getModel(provider);
            let fallbackModel = await keystore.getFallbackModel(provider);
            if (!fallbackModel) { // keys saved before fallbacks existed: fill in once from the live model list
              try { fallbackModel = pickDefaultModel(provider, await listModels(provider, apiKey, { fetchImpl })); await keystore.setFallbackModel(provider, fallbackModel); }
              catch { fallbackModel = null; }
            }
            const make = (m) => createLlmClient(provider, { apiKey, model: m, config, fetchImpl });
            return { client: make(model), secrets: apiKey ? [apiKey] : [],
              fallback: fallbackModel && fallbackModel !== model ? () => make(fallbackModel) : null };
          },
          fetcherFor: () => liveFetcher({ http, options: {}, isKnownFor }),
          enrich: (cveId) => lookupCve(cveId, { http }),
        };
    deps.onFinished = async () => {
      store.pruneRecords({ keepDays: config.limits.recordRetentionDays, now: clock() });
      await persister.flush();
      await deliver();
    };
    const runner = createRunner({ store, config, deps, clock });
    current = { mode, store, config, runner, persister };
    await kv.set('mode', mode);
  }

  await open((await kv.get('mode')) ?? 'demo');
  // One-time migration: the provider used to be a per-mode setting.
  if ((await kv.get('llmProvider')) === undefined) await setProvider(current.store.getSettings().llmProvider ?? null);

  const router = createApiRouter({
    store: () => current.store, config: () => current.config, runner: () => current.runner, keystore, hasHostPermission, getProvider, setProvider,
    storageError: () => current.persister.lastError,
    listModelsImpl: (provider, apiKey) => listModels(provider, apiKey, { fetchImpl }),
    setMode: async (mode) => { if (mode !== current.mode) { await open(mode); await ensureSchedule(); } },
  });

  // --- notifications ------------------------------------------------------------
  // Claim -> show -> acknowledge, in one process; claim prevents double display.
  async function deliver() {
    const { store } = current;
    for (const d of store.pendingDeliveries('chrome').filter((x) => x.status === 'pending')) {
      if (!store.claimDelivery(d.id, clock())) continue;
      // Make the claim durable before showing: a restart then reconciles it
      // instead of showing the same notification again.
      await current.persister.flush();
      try {
        const level = await chrome.notifications.getPermissionLevel();
        if (level !== 'granted') throw new Error('Notifications are blocked for this extension or by the OS');
        const { notificationMap = {} } = await chrome.storage.local.get('notificationMap');
        notificationMap[d.notification_id] = { alertId: d.alert_id, mode: current.mode, at: clock().toISOString() };
        // Keep the click map small: the newest 100 notifications.
        const trimmed = Object.fromEntries(Object.entries(notificationMap).sort((a, b) => String(b[1]?.at ?? '').localeCompare(String(a[1]?.at ?? ''))).slice(0, 100));
        await chrome.storage.local.set({ notificationMap: trimmed });
        await chrome.notifications.create(d.notification_id, { type: 'basic', iconUrl: 'icons/icon128.png', title: d.title, message: d.message, priority: 2 });
        store.ackDelivery(d.id, 'accepted', null, clock());
      } catch (e) {
        store.ackDelivery(d.id, 'failed', String(e.message).slice(0, 200), clock());
      }
    }
    await current.persister.flush();
    await updateBadge();
  }

  // A delivery stuck in 'dispatching' after the worker stopped: accepted if
  // Chrome still shows it, otherwise uncertain. Never re-shown blindly.
  async function reconcile() {
    const shown = await chrome.notifications.getAll();
    for (const d of current.store.pendingDeliveries('chrome').filter((x) => x.status === 'dispatching')) {
      const status = shown[d.notification_id] ? 'accepted' : 'uncertain';
      current.store.ackDelivery(d.id, status, status === 'uncertain' ? 'Worker stopped during delivery; not re-shown automatically' : null, clock());
    }
  }

  async function updateBadge() {
    const unread = current.store.unreadCount();
    await chrome.action.setBadgeBackgroundColor({ color: '#b01e2d' });
    await chrome.action.setBadgeText({ text: unread ? String(Math.min(unread, 99)) : '' });
  }

  // --- runs ---------------------------------------------------------------------
  let keepalive = null;
  async function startRun(trigger) {
    const res = await router({ method: 'POST', path: '/api/runs', body: { trigger } });
    if (res.status === 202) {
      // Keep the worker alive while the run is in progress.
      keepalive ??= setInterval(() => chrome.runtime.getPlatformInfo(() => {}), KEEPALIVE_MS);
      current.runner.wait(res.data.runId).finally(() => { if (!current.store.activeRun()) { clearInterval(keepalive); keepalive = null; } });
      return { runId: res.data.runId };
    }
    if (res.status === 409 && res.data.runId) return { runId: res.data.runId, alreadyRunning: true };
    return { error: res.data.error };
  }

  // --- schedule -----------------------------------------------------------------
  async function desiredPeriod() {
    const s = current.store.getSettings();
    if (!s.monitoringEnabled) return null;
    const { scheduleTestUntil = 0 } = await chrome.storage.local.get('scheduleTestUntil');
    return scheduleTestUntil > Date.now() ? TEST_PERIOD_MINUTES : s.scheduleMinutes ?? 240;
  }
  async function ensureSchedule() {
    const period = await desiredPeriod();
    const existing = await chrome.alarms.get(SCHEDULE_ALARM);
    if (!period) { if (existing) await chrome.alarms.clear(SCHEDULE_ALARM); return; }
    if (existing && existing.periodInMinutes === period) return;
    await chrome.alarms.create(SCHEDULE_ALARM, { delayInMinutes: period, periodInMinutes: period });
  }
  // The scheduled path: identical for a real alarm and the "run scheduled
  // check now" test button. Every firing is logged for verification.
  async function onScheduled(source) {
    const at = clock().toISOString();
    const result = await startRun('scheduled');
    const { scheduleLog = [] } = await chrome.storage.local.get('scheduleLog');
    scheduleLog.unshift({ at, source, runId: result.runId ?? null, outcome: result.error ? `not started: ${result.error}` : result.alreadyRunning ? 'joined active run' : 'started' });
    await chrome.storage.local.set({ scheduleLog: scheduleLog.slice(0, 20) });
    const { scheduleTestUntil = 0 } = await chrome.storage.local.get('scheduleTestUntil');
    if (scheduleTestUntil && scheduleTestUntil <= Date.now()) { await chrome.storage.local.set({ scheduleTestUntil: 0 }); await ensureSchedule(); }
    return result;
  }
  async function scheduleInfo() {
    const alarm = await chrome.alarms.get(SCHEDULE_ALARM);
    const { scheduleTestUntil = 0, scheduleLog = [] } = await chrome.storage.local.get(['scheduleTestUntil', 'scheduleLog']);
    const s = current.store.getSettings();
    return { enabled: s.monitoringEnabled, scheduledTime: alarm?.scheduledTime ?? null, periodInMinutes: alarm?.periodInMinutes ?? null,
      scheduleMinutes: s.scheduleMinutes ?? 240, testUntil: scheduleTestUntil > Date.now() ? scheduleTestUntil : null, log: scheduleLog };
  }

  async function handleMessage(msg) {
    switch (msg?.type) {
      case 'api': {
        const res = await router(msg);
        if (msg.method !== 'GET') {
          await current.persister.flush();
          if (msg.path === '/api/settings' || msg.path === '/api/mode') await ensureSchedule();
          if (/\/read$/.test(msg.path)) await updateBadge();
        }
        return res;
      }
      case 'runNow': return startRun('manual');
      case 'scheduleInfo': return scheduleInfo();
      case 'scheduleChanged': await ensureSchedule(); return scheduleInfo();
      case 'triggerScheduledNow': await onScheduled('manual-test'); return scheduleInfo();
      case 'startScheduleTest': await chrome.storage.local.set({ scheduleTestUntil: Date.now() + Math.min(Math.max(Number(msg.minutes) || 10, 2), 30) * 60_000 }); await ensureSchedule(); return scheduleInfo();
      case 'stopScheduleTest': await chrome.storage.local.set({ scheduleTestUntil: 0 }); await ensureSchedule(); return scheduleInfo();
      case 'testNotification': {
        if ((await chrome.notifications.getPermissionLevel()) !== 'granted') return { error: 'Notifications are blocked for Chrome or this extension in your OS settings.' };
        await chrome.notifications.create(`csa-test-${Date.now()}`, { type: 'basic', iconUrl: 'icons/icon128.png', title: 'TEST — Cyber Radar', message: 'This is a local test notification. No threat was detected.' });
        return { ok: true };
      }
      default: return { error: 'Unknown message' };
    }
  }

  async function start() {
    await reconcile();
    await deliver();
    await ensureSchedule();
  }

  return { handleMessage, onAlarm: (alarm) => (alarm.name === SCHEDULE_ALARM ? onScheduled('alarm') : undefined), start, deliver,
    get store() { return current.store; }, get mode() { return current.mode; }, get runner() { return current.runner; }, keystore, router };
}

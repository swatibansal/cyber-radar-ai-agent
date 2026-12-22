// MV3 service worker. Listeners are registered at top level so Chrome can
// wake the worker for alarms/notifications. All long work happens in the
// backend; the worker only triggers runs, polls, and delivers notifications.
importScripts('api.js');

const SCHEDULE_ALARM = 'scheduled-check';
const POLL_ALARM = 'poll-run';
const DEFAULT_MINUTES = 240;
const TEST_PERIOD_MINUTES = 1; // scheduler test mode: fire every minute

chrome.runtime.onInstalled.addListener(() => init('installed'));
chrome.runtime.onStartup.addListener(() => init('startup'));
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === SCHEDULE_ALARM) onScheduledAlarm('alarm');
  if (alarm.name === POLL_ALARM) poll();
});
chrome.notifications.onClicked.addListener(async (notificationId) => {
  const { notificationMap = {} } = await chrome.storage.local.get('notificationMap');
  const alertId = notificationMap[notificationId];
  // Open the local details page; never a model- or source-provided URL.
  chrome.tabs.create({ url: chrome.runtime.getURL(`alert.html${alertId ? `?id=${encodeURIComponent(alertId)}` : ''}`) });
  chrome.notifications.clear(notificationId);
});
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  handleMessage(msg).then(sendResponse, (err) => sendResponse({ error: err.message }));
  return true; // async response
});

const ready = init('wake');

async function setState(patch) { await chrome.storage.local.set(patch); }

async function init(reason) {
  await syncSettings();
  await ensureSchedule();
  await reconcileDispatching();
  const { activeRunId } = await chrome.storage.local.get('activeRunId');
  if (activeRunId) await ensurePollAlarm(); // resume a run started before the worker stopped
  await poll();
  console.log(`[csa] worker init (${reason})`);
}

// Mirror schedule settings locally so the alarm survives an offline backend.
async function syncSettings() {
  try {
    const { data } = await csaApi('/api/settings');
    await setState({ monitoringEnabled: data.settings.monitoringEnabled, scheduleMinutes: data.settings.scheduleMinutes ?? DEFAULT_MINUTES });
  } catch { /* offline: keep the last known values */ }
}

async function desiredPeriod() {
  const { monitoringEnabled = true, scheduleMinutes = DEFAULT_MINUTES, scheduleTestUntil = 0 } =
    await chrome.storage.local.get(['monitoringEnabled', 'scheduleMinutes', 'scheduleTestUntil']);
  if (!monitoringEnabled) return null;
  return scheduleTestUntil > Date.now() ? TEST_PERIOD_MINUTES : scheduleMinutes;
}

// Create, re-create (interval changed) or clear the recurring alarm.
async function ensureSchedule() {
  const period = await desiredPeriod();
  const existing = await chrome.alarms.get(SCHEDULE_ALARM);
  if (!period) { if (existing) await chrome.alarms.clear(SCHEDULE_ALARM); return; }
  if (existing && existing.periodInMinutes === period) return;
  await chrome.alarms.create(SCHEDULE_ALARM, { delayInMinutes: period, periodInMinutes: period });
}

async function ensurePollAlarm() {
  if (!(await chrome.alarms.get(POLL_ALARM))) await chrome.alarms.create(POLL_ALARM, { periodInMinutes: 1 });
}

// The scheduled path: identical for a real alarm and for the manual
// "run scheduled check now" test button. Each firing is recorded so the
// scheduler can be verified from the settings page.
async function onScheduledAlarm(source) {
  const at = new Date().toISOString();
  const result = await startRun('scheduled');
  const { scheduleLog = [] } = await chrome.storage.local.get('scheduleLog');
  scheduleLog.unshift({ at, source, runId: result.runId ?? null, outcome: result.error ? `not started: ${result.error}` : result.alreadyRunning ? 'joined active run' : 'started' });
  await setState({ scheduleLog: scheduleLog.slice(0, 20) });
  const { scheduleTestUntil = 0 } = await chrome.storage.local.get('scheduleTestUntil');
  if (scheduleTestUntil && scheduleTestUntil <= Date.now()) { await setState({ scheduleTestUntil: 0 }); await ensureSchedule(); }
  return result;
}

async function startRun(trigger) {
  try {
    const { status, data } = await csaApi('/api/runs', { method: 'POST', body: { trigger } });
    if (status === 409 && !data?.runId) return { error: data?.error || 'Run not started' }; // e.g. monitoring paused
    await setState({ activeRunId: data.runId, backendError: null });
    await ensurePollAlarm();
    setTimeout(poll, 3000);
    return { runId: data.runId, alreadyRunning: status === 409 };
  } catch (err) {
    await setState({ backendError: err.message });
    return { error: err.message };
  }
}

let polling = null;
function poll() {
  polling ??= (async () => {
    try {
      const { activeRunId } = await chrome.storage.local.get('activeRunId');
      if (activeRunId) {
        const { data } = await csaApi(`/api/runs/${encodeURIComponent(activeRunId)}`);
        if (data?.run && data.run.status !== 'running') await setState({ activeRunId: null, lastFinishedRun: data.run });
      }
      await drainOutbox();
      await updateBadge();
      await setState({ backendError: null });
      const { activeRunId: still } = await chrome.storage.local.get('activeRunId');
      if (!still) await chrome.alarms.clear(POLL_ALARM); // stop polling when idle
    } catch (err) {
      await setState({ backendError: err.message });
    } finally {
      polling = null;
    }
  })();
  return polling;
}

// Claim -> show -> acknowledge. Claiming first prevents two workers (or two
// polls) from showing the same alert.
async function drainOutbox() {
  const { data } = await csaApi('/api/outbox?channel=chrome');
  for (const d of data.deliveries.filter((x) => x.status === 'pending')) {
    const claim = await csaApi(`/api/outbox/${encodeURIComponent(d.id)}/claim`, { method: 'POST' });
    if (claim.status !== 200) continue;
    const c = claim.data;
    try {
      const level = await chrome.notifications.getPermissionLevel();
      if (level !== 'granted') throw new Error('Notifications are blocked for this extension or by the OS');
      const { notificationMap = {} } = await chrome.storage.local.get('notificationMap');
      notificationMap[c.notificationId] = c.alertId;
      await chrome.storage.local.set({ notificationMap });
      await chrome.notifications.create(c.notificationId, { type: 'basic', iconUrl: 'icons/icon128.png', title: c.title, message: c.message, priority: 2 });
      await csaApi(`/api/outbox/${encodeURIComponent(d.id)}/ack`, { method: 'POST', body: { status: 'accepted' } });
    } catch (err) {
      await csaApi(`/api/outbox/${encodeURIComponent(d.id)}/ack`, { method: 'POST', body: { status: 'failed', error: String(err.message).slice(0, 200) } });
    }
  }
}

// After a worker restart, a delivery may be stuck in 'dispatching'. If Chrome
// still shows it, it was accepted; otherwise the outcome is uncertain. We do
// not re-show it automatically (no blind retry).
async function reconcileDispatching() {
  try {
    const { data } = await csaApi('/api/outbox?channel=chrome');
    const shown = await chrome.notifications.getAll();
    for (const d of data.deliveries.filter((x) => x.status === 'dispatching')) {
      const status = shown[d.notificationId] ? 'accepted' : 'uncertain';
      await csaApi(`/api/outbox/${encodeURIComponent(d.id)}/ack`, { method: 'POST', body: { status, ...(status === 'uncertain' ? { error: 'Worker stopped during delivery; not re-shown automatically' } : {}) } });
    }
  } catch { /* backend offline: retry on next wake */ }
}

async function updateBadge() {
  const { data } = await csaApi('/api/status');
  const unread = data?.unread ?? 0;
  await chrome.action.setBadgeBackgroundColor({ color: '#b01e2d' });
  await chrome.action.setBadgeText({ text: unread ? String(Math.min(unread, 99)) : '' });
  await setState({ lastStatus: data });
}

async function scheduleInfo() {
  const alarm = await chrome.alarms.get(SCHEDULE_ALARM);
  const { scheduleTestUntil = 0, scheduleLog = [], scheduleMinutes = DEFAULT_MINUTES, monitoringEnabled = true } =
    await chrome.storage.local.get(['scheduleTestUntil', 'scheduleLog', 'scheduleMinutes', 'monitoringEnabled']);
  return { enabled: monitoringEnabled, scheduledTime: alarm?.scheduledTime ?? null, periodInMinutes: alarm?.periodInMinutes ?? null,
    scheduleMinutes, testUntil: scheduleTestUntil > Date.now() ? scheduleTestUntil : null, log: scheduleLog };
}

async function handleMessage(msg) {
  await ready;
  switch (msg?.type) {
    case 'runNow': return startRun('manual');
    case 'refresh': await poll(); return { ok: true };
    case 'scheduleChanged': await syncSettings(); await ensureSchedule(); return scheduleInfo();
    case 'scheduleInfo': return scheduleInfo();
    case 'triggerScheduledNow': await onScheduledAlarm('manual-test'); return scheduleInfo();
    case 'startScheduleTest': await setState({ scheduleTestUntil: Date.now() + Math.min(Math.max(Number(msg.minutes) || 10, 2), 30) * 60_000 }); await ensureSchedule(); return scheduleInfo();
    case 'stopScheduleTest': await setState({ scheduleTestUntil: 0 }); await ensureSchedule(); return scheduleInfo();
    case 'testNotification': {
      const level = await chrome.notifications.getPermissionLevel();
      if (level !== 'granted') return { error: 'Notifications are blocked for Chrome or this extension in your OS settings.' };
      await chrome.notifications.create(`csa-test-${Date.now()}`, { type: 'basic', iconUrl: 'icons/icon128.png', title: 'TEST — Cybersecurity Intelligence Agent', message: 'This is a local test notification. No threat was detected.' });
      return { ok: true };
    }
    default: return { error: 'Unknown message' };
  }
}

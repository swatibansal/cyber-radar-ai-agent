// MV3 service worker. Listeners are registered at top level so Chrome can
// wake the worker for alarms/notifications. All long work happens in the
// backend; the worker only triggers runs, polls, and delivers notifications.
importScripts('api.js');

const SCHEDULE_ALARM = 'scheduled-check';
const POLL_ALARM = 'poll-run';
const CHECK_MINUTES = 240;

chrome.runtime.onInstalled.addListener(() => init('installed'));
chrome.runtime.onStartup.addListener(() => init('startup'));
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === SCHEDULE_ALARM) startRun('scheduled');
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

init('wake');

async function setState(patch) { await chrome.storage.local.set(patch); }

async function init(reason) {
  await ensureSchedule();
  await reconcileDispatching();
  const { activeRunId } = await chrome.storage.local.get('activeRunId');
  if (activeRunId) await ensurePollAlarm(); // resume a run started before the worker stopped
  await poll();
  console.log(`[csa] worker init (${reason})`);
}

async function ensureSchedule() {
  const { monitoringEnabled = true } = await chrome.storage.local.get('monitoringEnabled');
  const existing = await chrome.alarms.get(SCHEDULE_ALARM);
  if (monitoringEnabled && !existing) await chrome.alarms.create(SCHEDULE_ALARM, { delayInMinutes: CHECK_MINUTES, periodInMinutes: CHECK_MINUTES });
  if (!monitoringEnabled && existing) await chrome.alarms.clear(SCHEDULE_ALARM);
}

async function ensurePollAlarm() {
  if (!(await chrome.alarms.get(POLL_ALARM))) await chrome.alarms.create(POLL_ALARM, { periodInMinutes: 1 });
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

let polling = false;
async function poll() {
  if (polling) return;
  polling = true;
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
    polling = false;
  }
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

async function handleMessage(msg) {
  if (msg?.type === 'runNow') return startRun('manual');
  if (msg?.type === 'refresh') { await poll(); return { ok: true }; }
  if (msg?.type === 'monitoringChanged') { await ensureSchedule(); return { ok: true }; }
  if (msg?.type === 'nextCheck') return { scheduledTime: (await chrome.alarms.get(SCHEDULE_ALARM))?.scheduledTime ?? null };
  return { error: 'Unknown message' };
}

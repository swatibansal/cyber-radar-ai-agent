// MV3 service worker (ES module). Everything runs inside the extension: the
// agent loop, source adapters, policy and the SQLite (WebAssembly) store.
// Listeners are registered synchronously at top level so Chrome can wake the
// worker for alarms, notifications and messages.
import { createController } from './core/controller.js';
import { openKv } from './core/db.js';

const kv = openKv();
const session = {
  get: (k) => chrome.storage.session.get(k),
  set: (o) => chrome.storage.session.set(o),
  remove: (k) => chrome.storage.session.remove(k),
};
const loadScenario = async (name) => (await fetch(chrome.runtime.getURL(`core/scenarios/${encodeURIComponent(name)}.json`))).json();
const wasmBinary = fetch(chrome.runtime.getURL('vendor/sql-wasm.wasm')).then((r) => r.arrayBuffer());

const ready = wasmBinary
  .then((bin) => createController({ chrome, kv, session, sqlOptions: { wasmBinary: bin }, loadScenario }))
  .then(async (c) => { await c.start(); return c; });
ready.catch((err) => console.error('[csa] failed to start', err?.message));

chrome.runtime.onInstalled.addListener(({ reason }) => {
  // First install: open the welcome/setup page once.
  if (reason === 'install') chrome.tabs.create({ url: chrome.runtime.getURL('options.html#welcome') });
  ready.then((c) => c.start());
});
chrome.runtime.onStartup.addListener(() => ready.then((c) => c.start()));
chrome.alarms.onAlarm.addListener((alarm) => { ready.then((c) => c.onAlarm(alarm)); });

chrome.notifications.onClicked.addListener(async (notificationId) => {
  const { notificationMap = {} } = await chrome.storage.local.get('notificationMap');
  const entry = notificationMap[notificationId];
  const alertId = typeof entry === 'string' ? entry : entry?.alertId;
  const query = alertId ? `?id=${encodeURIComponent(alertId)}${entry?.mode ? `&mode=${encodeURIComponent(entry.mode)}` : ''}` : '';
  // Open the local details page; never a model- or source-provided URL.
  chrome.tabs.create({ url: chrome.runtime.getURL(`alert.html${query}`) });
  chrome.notifications.clear(notificationId);
});

// Only this extension's own pages may talk to the worker (there are no
// content scripts and no externally_connectable).
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !String(sender.url ?? '').startsWith(chrome.runtime.getURL(''))) return false;
  ready.then((c) => c.handleMessage(msg)).then(sendResponse, (err) => sendResponse({ error: err?.message ?? 'Internal error' }));
  return true; // async response
});

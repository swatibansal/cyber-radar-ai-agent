const $ = (id) => document.getElementById(id);
let flashTimer;
function flash(text, cls = 'ok') {
  $('flash').textContent = text;
  $('flash').className = `flash ${cls}`;
  $('flash').hidden = false;
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => { $('flash').hidden = true; }, 6000);
}
const call = async (fn, okText) => { try { const r = await fn(); if (okText) flash(okText); return r; } catch (err) { flash(err.message, 'bad'); return null; } };

$('origin').textContent = `chrome-extension://${chrome.runtime.id}`;
$('copyOrigin').addEventListener('click', async () => { await navigator.clipboard.writeText($('origin').textContent); flash('Copied extension origin.'); });

$('saveToken').addEventListener('click', async () => {
  const v = $('token').value.trim();
  $('token').value = '';
  if (v.length < 24) return flash('That pairing token looks too short.', 'bad');
  await chrome.storage.local.set({ pairingToken: v });
  await chrome.runtime.sendMessage({ type: 'scheduleChanged' });
  flash('Pairing token saved.');
  load();
});

// --- providers -------------------------------------------------------------------
const PROVIDER_HELP = {
  google: 'Create a key in Google AI Studio.',
  anthropic: 'Create a key in the Claude Console.',
  openai: 'Create a key in the OpenAI dashboard.',
};

function providerCard(p, active, models) {
  const keyInput = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: p.keyHint ? `Replace key (current ${p.keyHint})` : 'Paste API key', 'aria-label': `${p.label} API key` });
  const modelSelect = el('select', { 'aria-label': `${p.label} model`, disabled: !models?.length },
    ...(models?.length ? models : p.model ? [p.model] : ['— add a key first —']).map((m) => el('option', { value: m, selected: m === p.model }, m)));
  const status = p.configured ? `Ready · ${p.model} · key ${p.keyHint} (${p.source === 'saved' ? 'saved here' : 'from backend .env'})`
    : p.keyHint ? `Key ${p.keyHint} saved — choose a model` : 'Not set up';

  const save = el('button', { class: 'primary', onclick: async () => {
    const apiKey = keyInput.value.trim();
    keyInput.value = ''; // never keep the key in the page
    if (!apiKey) return flash('Paste a key first.', 'bad');
    const r = await call(() => csaApi(`/api/credentials/${p.id}`, { method: 'POST', body: { apiKey } }), `${p.label} key verified and saved.`);
    if (r) load({ [p.id]: r.data.models });
  } }, 'Verify & save key');
  const useModel = el('button', { onclick: async () => {
    const r = await call(() => csaApi(`/api/credentials/${p.id}`, { method: 'PATCH', body: { model: modelSelect.value } }), `Model set to ${modelSelect.value}.`);
    if (r) load();
  } }, 'Use this model');
  const loadModels = el('button', { onclick: async () => {
    const r = await call(() => csaApi(`/api/credentials/${p.id}/models`));
    if (r) load({ [p.id]: r.data.models });
  } }, 'Load models');
  const remove = el('button', { class: 'danger', onclick: async () => {
    if (p.source !== 'saved') return flash('This key comes from backend/.env; remove it there.', 'warn');
    await call(() => csaApi(`/api/credentials/${p.id}`, { method: 'DELETE' }), `${p.label} key removed.`);
    load();
  } }, 'Remove key');
  const choose = el('input', { type: 'radio', name: 'provider', value: p.id, checked: active, disabled: !p.configured, onchange: async () => {
    await call(() => csaApi('/api/settings', { method: 'PATCH', body: { llmProvider: p.id } }), `${p.label} will be used for checks.`);
    load();
  } });

  return el('div', { class: `provider ${active ? 'active' : ''}` },
    el('div', { class: 'row' }, el('label', { class: 'provider-name' }, choose, ` ${p.label}`), el('span', { class: `small ${p.configured ? 'ok' : 'muted'}`, text: status })),
    el('p', { class: 'muted small', text: PROVIDER_HELP[p.id] }),
    el('div', { class: 'inline' }, keyInput, save),
    el('div', { class: 'inline' }, modelSelect, p.keyHint ? loadModels : null, p.keyHint ? useModel : null, p.source === 'saved' ? remove : null),
    p.problem ? el('p', { class: 'small warn', text: p.problem }) : null);
}

// --- schedule ----------------------------------------------------------------------
async function renderSchedule(settings, lastScheduledRun) {
  const info = await chrome.runtime.sendMessage({ type: 'scheduleInfo' });
  $('monitoring').checked = settings.monitoringEnabled;
  $('interval').value = String(settings.scheduleMinutes ?? 240);
  $('interval').disabled = !settings.monitoringEnabled;
  $('nextRun').textContent = !settings.monitoringEnabled ? 'Automatic checks are paused.'
    : `Next automatic check: ${info.scheduledTime ? fmtTime(new Date(info.scheduledTime).toISOString()) : '—'}${info.testUntil ? ` · test mode until ${fmtTime(new Date(info.testUntil).toISOString())}` : ''}`;
  $('lastScheduled').textContent = lastScheduledRun ? `Last automatic check: ${fmtTime(lastScheduledRun.startedAt)} — ${lastScheduledRun.status}` : 'No automatic check has run yet.';
  $('testStop').disabled = !info.testUntil;
  $('scheduleLog').replaceChildren(...(info.log.length ? info.log.map((l) => el('li', {},
    `${fmtTime(l.at)} · ${l.source === 'alarm' ? 'alarm fired' : 'manual test'} · ${l.outcome}`, l.runId ? el('a', { href: `trace.html?run=${encodeURIComponent(l.runId)}`, target: '_blank' }, ' trace') : null))
    : [el('li', { class: 'muted', text: 'No scheduled triggers recorded yet.' })]));
}

$('monitoring').addEventListener('change', async (e) => {
  await call(() => csaApi('/api/settings', { method: 'PATCH', body: { monitoringEnabled: e.target.checked } }), e.target.checked ? 'Automatic checks on.' : 'Automatic checks paused.');
  await chrome.runtime.sendMessage({ type: 'scheduleChanged' });
  load();
});
$('interval').addEventListener('change', async (e) => {
  await call(() => csaApi('/api/settings', { method: 'PATCH', body: { scheduleMinutes: Number(e.target.value) } }), 'Interval updated.');
  await chrome.runtime.sendMessage({ type: 'scheduleChanged' });
  load();
});
$('testStart').addEventListener('click', async () => { await chrome.runtime.sendMessage({ type: 'startScheduleTest', minutes: 10 }); flash('Test mode on: the alarm fires every minute for 10 minutes.'); load(); });
$('testStop').addEventListener('click', async () => { await chrome.runtime.sendMessage({ type: 'stopScheduleTest' }); flash('Test mode off.'); load(); });
$('fireNow').addEventListener('click', async () => { await chrome.runtime.sendMessage({ type: 'triggerScheduledNow' }); flash('Scheduled check triggered.'); load(); });

// --- notifications -------------------------------------------------------------------
$('notify').addEventListener('change', async (e) => {
  await call(() => csaApi('/api/settings', { method: 'PATCH', body: { notifications: e.target.checked ? 'critical' : 'off' } }), 'Saved.');
});
$('audiences').addEventListener('change', async () => {
  const picked = [...$('audiences').querySelectorAll('input:checked')].map((i) => i.value);
  if (!picked.length) { flash('Choose at least one.', 'bad'); return load(); }
  await call(() => csaApi('/api/settings', { method: 'PATCH', body: { audiences: picked } }), 'Saved.');
});
$('testNotification').addEventListener('click', async () => {
  const r = await chrome.runtime.sendMessage({ type: 'testNotification' });
  flash(r.error || 'Test notification sent. If you did not see it, check your OS notification settings for Chrome.', r.error ? 'bad' : 'ok');
});

async function load(models = {}) {
  let status;
  try { status = (await csaApi('/api/status')).data; }
  catch (err) {
    $('backendStatus').textContent = err.message;
    $('backendStatus').className = 'small bad';
    $('providers').replaceChildren(el('p', { class: 'muted', text: 'Connect to the backend first.' }));
    return;
  }
  $('backendStatus').textContent = 'Connected to the backend.';
  $('backendStatus').className = 'small ok';
  $('mode').textContent = status.mode === 'mock' ? 'DEMO DATA (MOCK_MODE=true)' : 'LIVE';
  $('mode').className = `pill ${status.mode === 'mock' ? 'warn' : 'ok'}`;
  const s = status.settings;
  const active = s.llmProvider || status.defaultLlmProvider;
  $('providers').replaceChildren(...status.providers.map((p) => providerCard(p, p.id === active, models[p.id])));
  $('notify').checked = s.notifications === 'critical';
  for (const box of $('audiences').querySelectorAll('input')) box.checked = s.audiences.includes(box.value);
  await renderSchedule(s, status.lastScheduledRun);
}

load();
setInterval(() => { if (!document.hidden) renderScheduleOnly(); }, 15_000);
async function renderScheduleOnly() {
  try { const { data } = await csaApi('/api/status'); await renderSchedule(data.settings, data.lastScheduledRun); } catch { /* ignore */ }
}

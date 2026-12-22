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

// --- mode -----------------------------------------------------------------------
for (const r of document.querySelectorAll('input[name=mode]')) {
  r.addEventListener('change', async (e) => {
    await call(() => csaApi('/api/mode', { method: 'POST', body: { mode: e.target.value } }), e.target.value === 'live' ? 'Live mode on.' : 'Demo mode on.');
    load();
  });
}

// --- key protection --------------------------------------------------------------
$('enablePass').addEventListener('click', async () => {
  const a = $('pass1').value, b = $('pass2').value;
  $('pass1').value = ''; $('pass2').value = '';
  if (a !== b) return flash('Passphrases do not match.', 'bad');
  await call(() => csaApi('/api/keystore/passphrase', { method: 'POST', body: { passphrase: a } }), 'Passphrase protection enabled.');
  load();
});
$('unlock').addEventListener('click', async () => {
  const p = $('passUnlock').value; $('passUnlock').value = '';
  await call(() => csaApi('/api/keystore/unlock', { method: 'POST', body: { passphrase: p } }), 'Unlocked until the browser closes.');
  load();
});
$('lock').addEventListener('click', async () => { await call(() => csaApi('/api/keystore/lock', { method: 'POST' }), 'Locked.'); load(); });
$('changePass').addEventListener('click', async () => {
  const cur = $('passUnlock').value, a = $('passNew1').value, b = $('passNew2').value;
  for (const id of ['passUnlock', 'passNew1', 'passNew2']) $(id).value = '';
  if (!cur) return flash('Enter your current passphrase first.', 'bad');
  if (a !== b) return flash('New passphrases do not match.', 'bad');
  await call(() => csaApi('/api/keystore/passphrase', { method: 'POST', body: { passphrase: a, currentPassphrase: cur } }), 'Passphrase changed.');
  load();
});
$('disablePass').addEventListener('click', async () => {
  const p = $('passUnlock').value; $('passUnlock').value = '';
  if (!p) return flash('Enter your current passphrase to remove it.', 'bad');
  await call(() => csaApi('/api/keystore/passphrase', { method: 'DELETE', body: { passphrase: p } }), 'Back to device protection.');
  load();
});

function renderKeystore(ks) {
  $('ksDevice').hidden = ks.mode !== 'device';
  $('ksPass').hidden = ks.mode !== 'passphrase';
  $('ksStatus').textContent = ks.mode === 'device' ? 'Keys are encrypted on this device.' : ks.locked ? 'Locked — enter your passphrase to use your keys. Automatic checks are paused.' : 'Unlocked for this browser session.';
  $('ksStatus').className = ks.mode === 'passphrase' && ks.locked ? 'warn' : 'ok';
  $('unlock').hidden = !ks.locked;
  $('lock').hidden = ks.locked;
}

// --- providers -------------------------------------------------------------------
const PROVIDER_ORIGINS = { openai: 'https://api.openai.com', anthropic: 'https://api.anthropic.com', google: 'https://generativelanguage.googleapis.com' };
const PROVIDER_HELP = {
  google: 'Create a key in Google AI Studio.',
  anthropic: 'Create a key in the Claude Console.',
  openai: 'Create a key in the OpenAI dashboard.',
};

function providerCard(p, active, models) {
  const keyInput = el('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: p.keyHint ? `Replace key (current ${p.keyHint})` : 'Paste API key', 'aria-label': `${p.label} API key` });
  const modelSelect = el('select', { 'aria-label': `${p.label} model`, disabled: !models?.length },
    ...(models?.length ? models : p.model ? [p.model] : ['— add a key first —']).map((m) => el('option', { value: m, selected: m === p.model }, m)));
  const status = p.configured ? `${active ? 'In use' : 'Ready'} · ${p.model} · key ${p.keyHint}` : p.keyHint ? `Key ${p.keyHint} saved — choose a model` : 'Not set up';

  const save = el('button', { class: 'primary', onclick: async () => {
    const apiKey = keyInput.value.trim();
    keyInput.value = ''; // never keep the key in the page
    if (!apiKey) return flash('Paste a key first.', 'bad');
    // Least privilege: access to the provider's API is granted only now, by you.
    const granted = await chrome.permissions.request({ origins: [`${PROVIDER_ORIGINS[p.id]}/*`] });
    if (!granted) return flash(`Access to ${PROVIDER_ORIGINS[p.id]} is needed to use ${p.label}.`, 'bad');
    const r = await call(() => csaApi(`/api/credentials/${p.id}`, { method: 'POST', body: { apiKey } }));
    if (!r) return;
    const m = r.data.provider.model;
    flash(m ? `${p.label} key verified. Using ${m}${r.data.selected === p.id ? ' — ready for live checks' : ''}. You can pick another model below.`
      : `${p.label} key verified. Choose a model below to finish.`, m ? 'ok' : 'warn');
    load({ [p.id]: r.data.models });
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
    const r = await call(() => csaApi(`/api/credentials/${p.id}`, { method: 'DELETE' }), `${p.label} key removed.`);
    if (!r) return; // keep the host permission while the key is still stored
    await chrome.permissions.remove({ origins: [`${PROVIDER_ORIGINS[p.id]}/*`] });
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
    el('div', { class: 'inline' }, modelSelect, p.keyHint ? loadModels : null, p.keyHint ? useModel : null, p.keyHint ? remove : null),
    p.problem ? el('p', { class: 'small warn', text: p.problem }) : null);
}

// --- schedule ----------------------------------------------------------------------
async function renderSchedule(settings, lastScheduledRun) {
  const info = (await chrome.runtime.sendMessage({ type: 'scheduleInfo' }).catch(() => null)) ?? { log: [] };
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
  const r = (await chrome.runtime.sendMessage({ type: 'testNotification' }).catch(() => null)) ?? { error: 'The extension is starting up. Try again in a moment.' };
  flash(r.error || 'Test notification sent. If you did not see it, check your OS notification settings for Chrome.', r.error ? 'bad' : 'ok');
});

async function load(models = {}) {
  let status;
  try { status = (await csaApi('/api/status')).data; }
  catch (err) { flash(err.message, 'bad'); return; }
  const demo = status.mode === 'mock';
  $('mode').textContent = demo ? 'DEMO DATA' : 'LIVE';
  $('mode').className = `pill ${demo ? 'warn' : 'ok'}`;
  for (const r of document.querySelectorAll('input[name=mode]')) r.checked = (r.value === 'demo') === demo;
  $('modeStatus').textContent = demo ? 'Demo mode: alerts are fictional and labelled [DEMO].' : 'Live mode: monitoring official sources with your AI provider.';
  renderKeystore(status.keystore);
  const s = status.settings;
  const active = s.llmProvider;
  $('providers').replaceChildren(...status.providers.map((p) => providerCard(p, p.id === active, models[p.id])));
  $('notify').checked = s.notifications === 'critical';
  for (const box of $('audiences').querySelectorAll('input')) box.checked = s.audiences.includes(box.value);
  await renderSchedule(s, status.lastScheduledRun);
}

// First install opens Settings with #welcome: show the getting-started card.
$('welcome').hidden = location.hash !== '#welcome';
$('dismissWelcome').addEventListener('click', () => { $('welcome').hidden = true; history.replaceState(null, '', 'options.html'); });

load();
setInterval(() => { if (!document.hidden) renderScheduleOnly(); }, 15_000);
async function renderScheduleOnly() {
  try { const { data } = await csaApi('/api/status'); await renderSchedule(data.settings, data.lastScheduledRun); } catch { /* ignore */ }
}

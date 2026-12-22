const $ = (id) => document.getElementById(id);

function describeRun(run) {
  if (!run) return { cls: 'muted', text: 'No checks have run yet.' };
  if (run.status === 'running') return { cls: 'info', text: 'Check in progress…' };
  if (run.status === 'failed') return { cls: 'bad', text: `Check failed: ${run.error ?? 'see trace'}` };
  if (run.status === 'incomplete') return { cls: 'warn', text: `Check incomplete — ${run.summary ?? ''}` };
  return { cls: 'ok', text: run.summary || 'No new verified critical alerts.' };
}

async function render() {
  $('extId').textContent = `chrome-extension://${chrome.runtime.id}`;
  const { pairingToken } = await chrome.storage.local.get('pairingToken');
  if (pairingToken) $('token').placeholder = 'Token saved (enter a new one to replace)';
  let status;
  try {
    status = (await csaApi('/api/status')).data;
  } catch (err) {
    $('status').textContent = 'Offline';
    $('status').className = 'status bad';
    $('result').replaceChildren(el('p', { class: 'bad', text: err.message }));
    $('runNow').disabled = true;
    return;
  }
  const s = status.settings;
  $('mode').textContent = status.mode === 'mock' ? 'MOCK / demo data' : 'LIVE';
  $('mode').className = `pill ${status.mode === 'mock' ? 'warn' : 'ok'}`;
  $('status').textContent = status.activeRunId ? 'Running' : s.monitoringEnabled ? 'Enabled' : 'Paused';
  $('status').className = `status ${s.monitoringEnabled ? 'ok' : 'warn'}`;
  $('runNow').disabled = Boolean(status.activeRunId);
  $('monitoring').checked = s.monitoringEnabled;
  $('notify').checked = s.notifications === 'critical';

  const r = describeRun(status.lastRun);
  $('result').replaceChildren(el('p', { class: r.cls, text: r.text }));
  $('lastChecked').textContent = fmtTime(status.lastRun?.finishedAt ?? status.lastRun?.startedAt);
  const next = await chrome.runtime.sendMessage({ type: 'nextCheck' });
  $('nextCheck').textContent = s.monitoringEnabled ? fmtTime(next?.scheduledTime && new Date(next.scheduledTime).toISOString()) : 'Paused';

  // Provider choice: only providers with keys configured on the backend.
  const current = s.llmProvider || status.defaultLlmProvider;
  $('provider').replaceChildren(...status.providers.map((p) => el('option', { value: p.id, disabled: !p.configured && status.mode !== 'mock', selected: p.id === current },
    `${p.label}${p.model ? ` (${p.model})` : ''}${p.configured ? '' : ' — not configured'}`)));
  $('provider').disabled = status.mode === 'mock';
  if (status.mode === 'mock') $('provider').title = 'Mock mode uses the deterministic mock LLM';

  const a = status.latestAlert;
  $('latestAlert').replaceChildren(a
    ? el('a', { href: `alert.html?id=${encodeURIComponent(a.id)}`, target: '_blank' }, `${a.title} — ${fmtTime(a.createdAt)} (${a.deliveryStatus ?? 'unknown'})`)
    : el('span', { class: 'muted', text: 'None yet.' }));

  const cov = status.lastRun?.coverage;
  if (cov) {
    const enabled = cov.sources.filter((x) => x.status !== 'disabled');
    const bad = enabled.filter((x) => x.status !== 'healthy');
    const off = cov.sources.filter((x) => x.status === 'disabled');
    $('coverage').replaceChildren(el('span', { class: bad.length ? 'warn' : 'ok', text: `${enabled.length - bad.length}/${enabled.length} enabled sources healthy` }),
      ...off.map((x) => el('div', { class: 'small muted', text: `${x.sourceId}: disabled (not monitored)` })),
      ...bad.map((x) => el('div', { class: 'small', text: `${x.sourceId}: ${x.status}${x.error ? ` — ${x.error}` : ''}` })));
  }
}

$('runNow').addEventListener('click', async () => {
  $('runNow').disabled = true;
  const res = await chrome.runtime.sendMessage({ type: 'runNow' });
  $('result').replaceChildren(el('p', { class: res.error ? 'bad' : 'info', text: res.error || (res.alreadyRunning ? 'A check is already running.' : 'Check started. You can close this popup.') }));
  setTimeout(render, 1500);
});
$('saveToken').addEventListener('click', async () => {
  const v = $('token').value.trim();
  if (v.length < 24) { $('result').replaceChildren(el('p', { class: 'bad', text: 'Token looks too short.' })); return; }
  await chrome.storage.local.set({ pairingToken: v });
  $('token').value = '';
  await chrome.runtime.sendMessage({ type: 'refresh' });
  render();
});
$('monitoring').addEventListener('change', async (e) => {
  await csaApi('/api/settings', { method: 'PATCH', body: { monitoringEnabled: e.target.checked } });
  await chrome.storage.local.set({ monitoringEnabled: e.target.checked });
  await chrome.runtime.sendMessage({ type: 'monitoringChanged' });
  render();
});
$('notify').addEventListener('change', async (e) => {
  await csaApi('/api/settings', { method: 'PATCH', body: { notifications: e.target.checked ? 'critical' : 'off' } });
  render();
});
$('provider').addEventListener('change', async (e) => {
  try { await csaApi('/api/settings', { method: 'PATCH', body: { llmProvider: e.target.value } }); }
  catch (err) { $('result').replaceChildren(el('p', { class: 'bad', text: err.message })); }
  render();
});

render();

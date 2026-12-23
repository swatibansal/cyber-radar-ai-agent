const $ = (id) => document.getElementById(id);
const openSettings = (e) => { e?.preventDefault(); chrome.runtime.openOptionsPage(); };
$('openSettings').addEventListener('click', openSettings);
$('openSetup').addEventListener('click', openSettings);

const every = (m) => (m % 60 === 0 ? `${m / 60} hour${m === 60 ? '' : 's'}` : `${m} minutes`);

function describeRun(run) {
  if (!run) return { cls: 'muted', text: 'No checks have run yet.' };
  if (run.status === 'running') return { cls: 'info', text: 'Check in progress…' };
  if (run.status === 'failed') return { cls: 'bad', text: run.summary ?? `Check failed — ${run.error ?? 'see the execution trace'}` };
  if (run.status === 'incomplete') return { cls: 'warn', text: run.summary ?? 'Check incomplete — see the execution trace.' };
  return { cls: 'ok', text: run.summary || 'No new verified critical alerts.' };
}

let poll = null;
async function render() {
  let status;
  try {
    status = (await csaApi('/api/status')).data;
  } catch (err) {
    $('sub').textContent = err.message;
    $('runNow').disabled = true;
    return;
  }
  const s = status.settings;
  const provider = status.providers.find((p) => p.id === s.llmProvider);
  const locked = status.mode !== 'mock' && status.keystore.locked;
  const needsProvider = status.mode !== 'mock' && (!provider?.configured || locked);
  $('setup').hidden = !needsProvider && status.mode !== 'mock';
  $('setupText').textContent = status.mode === 'mock' ? 'Demo mode: fictional advisories and a simulated AI. Switch to Live in Settings and add your own Gemini, Claude or OpenAI key.'
    : locked ? 'Your keys are locked. Unlock them in Settings to resume checks.'
    : 'Add an API key for Gemini, Claude or OpenAI and choose a model to start live checks.';

  $('mode').textContent = status.mode === 'mock' ? 'DEMO' : 'LIVE';
  $('mode').className = `pill ${status.mode === 'mock' ? 'warn' : 'ok'}`;
  $('sub').textContent = status.activeRunId ? 'A check is running…' : s.monitoringEnabled ? 'Monitoring on' : 'Monitoring paused';
  $('runNow').disabled = Boolean(status.activeRunId) || needsProvider;
  $('runNow').textContent = status.activeRunId ? 'Running…' : 'Run check now';
  // While a check runs, refresh every 3 s so the result appears without reopening.
  if (status.activeRunId && !poll) poll = setInterval(render, 3000);
  if (!status.activeRunId && poll) { clearInterval(poll); poll = null; }
  $('storageError').hidden = !status.storageError;
  $('storageError').textContent = status.storageError ? `Saving data failed: ${status.storageError}. Recent results may be lost if Chrome closes.` : '';

  const r = describeRun(status.lastRun);
  $('result').textContent = r.text;
  $('result').className = `result-text ${r.cls}`;
  $('lastChecked').textContent = status.lastRun ? `${status.lastRun.trigger === 'scheduled' ? 'Automatic' : 'Manual'} check · ${fmtTime(status.lastRun.finishedAt ?? status.lastRun.startedAt)}` : '';

  const info = (await chrome.runtime.sendMessage({ type: 'scheduleInfo' }).catch(() => null)) ?? {};
  $('monitoring').checked = s.monitoringEnabled;
  $('scheduleText').textContent = !s.monitoringEnabled ? 'Paused — no automatic checks.'
    : `Every ${every(info.testUntil ? 1 : s.scheduleMinutes ?? 240)}${info.testUntil ? ' (scheduler test mode)' : ''}. Next: ${info.scheduledTime ? fmtTime(new Date(info.scheduledTime).toISOString()) : '—'}`;

  $('providerText').textContent = status.mode === 'mock' ? 'Mock LLM (demo mode)' : provider?.configured ? `${provider.label} · ${provider.model}` : 'Not configured';
  $('unread').hidden = !status.unread;
  $('unread').textContent = `${status.unread} unread`;
  const a = status.latestAlert;
  $('latestAlert').replaceChildren(a
    ? el('a', { href: `alert.html?id=${encodeURIComponent(a.id)}`, target: '_blank', class: 'alert-link' }, a.title, el('div', { class: 'muted small', text: `${fmtTime(a.createdAt)} · delivery ${a.deliveryStatus ?? 'unknown'}` }))
    : el('span', { class: 'muted', text: 'None yet.' }));

  const cov = status.lastRun?.coverage;
  if (cov) {
    const enabled = cov.sources.filter((x) => x.status !== 'disabled');
    const bad = enabled.filter((x) => x.status !== 'healthy');
    $('coverage').replaceChildren(el('span', { class: bad.length ? 'warn' : 'ok', text: `${enabled.length - bad.length}/${enabled.length} enabled sources healthy` }),
      ...bad.map((x) => el('div', { class: 'small warn', text: `${x.sourceId}: ${x.status}` })));
  }
}

$('runNow').addEventListener('click', async () => {
  $('runNow').disabled = true;
  const res = (await chrome.runtime.sendMessage({ type: 'runNow' }).catch(() => null)) ?? { error: 'The extension is starting up. Try again in a moment.' };
  $('result').textContent = res.error || (res.alreadyRunning ? 'A check is already running.' : 'Check started — you can close this window.');
  $('result').className = `result-text ${res.error ? 'bad' : 'info'}`;
  setTimeout(render, 1000);
});
$('monitoring').addEventListener('change', async (e) => {
  try {
    await csaApi('/api/settings', { method: 'PATCH', body: { monitoringEnabled: e.target.checked } });
    await chrome.runtime.sendMessage({ type: 'scheduleChanged' });
  } catch (err) {
    $('scheduleText').textContent = err.message;
  }
  render();
});

render();

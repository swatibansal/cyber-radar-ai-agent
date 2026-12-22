const $ = (id) => document.getElementById(id);
// Only official https links produced by registered adapters are shown, as plain links.
const safeLink = (u) => { try { const x = new URL(u); return x.protocol === 'https:' ? el('a', { href: x.href, target: '_blank', rel: 'noopener noreferrer' }, x.href) : null; } catch { return null; } };

function renderDetail(a) {
  const d = a.details || {};
  const rows = [
    ['Incident', `${a.incidentId} (revision ${a.revision})`],
    ['Policy path', d.policyPath], ['Reason codes', (d.reasonCodes || []).join(', ')], ['Policy version', d.policyVersion],
    ['CVSS', d.cvss ? `${d.cvss.score} (${d.cvss.source})` : 'not applicable / not available'],
    ['Exploitation', d.exploitationStatus], ['Affected', (d.affectedProducts || []).join('; ') || (d.affectedAudience || []).join(', ')],
    ['Recommended action', d.mitigation], ['Delivery', `${a.deliveryStatus ?? 'unknown'}${a.deliveryError ? ` — ${a.deliveryError}` : ''}`],
    ['Created', fmtTime(a.createdAt)],
  ];
  $('detail').replaceChildren(
    el('h2', { text: a.title }),
    a.correctedAt ? el('p', { class: 'warn', text: `Corrected ${fmtTime(a.correctedAt)}: the source withdrew or corrected this advisory.` }) : null,
    el('pre', { class: 'message', text: a.message }),
    el('dl', { class: 'facts' }, ...rows.filter(([, v]) => v).flatMap(([k, v]) => [el('dt', { text: k }), el('dd', { text: String(v) })])),
    d.agentSummary ? el('p', { class: 'muted' }, el('strong', { text: 'Agent summary (model wording, supplementary): ' }), d.agentSummary) : null,
    el('h3', { text: 'Official sources' }),
    el('ul', {}, ...(d.sourceUrls || []).map(safeLink).filter(Boolean).map((l) => el('li', {}, l))),
  );
}

async function renderReview() {
  const { data } = await csaApi('/api/review');
  const act = (id, action) => async () => {
    await csaApi(`/api/review/${encodeURIComponent(id)}`, { method: 'POST', body: { action, note: `${action} from extension` } });
    renderReview();
  };
  $('review').replaceChildren(...(data.incidents.length ? data.incidents.map((i) => el('li', {},
    el('strong', { text: i.id }), ` — ${i.title ?? ''} `, el('span', { class: 'small muted', text: `(${i.reasonCodes.join(', ')})` }), ' ',
    ...i.sourceUrls.map(safeLink).filter(Boolean).slice(0, 1), ' ',
    el('button', { onclick: act(i.id, 'requeue') }, 'Requeue'), ' ', el('button', { onclick: act(i.id, 'dismiss') }, 'Dismiss'))) : [el('li', { class: 'muted', text: 'Nothing awaiting review.' })]));
}

async function init() {
  try {
    const id = new URLSearchParams(location.search).get('id');
    if (id) {
      const { data } = await csaApi(`/api/alerts/${encodeURIComponent(id)}`);
      renderDetail(data.alert);
      await csaApi(`/api/alerts/${encodeURIComponent(id)}/read`, { method: 'POST' });
      chrome.runtime.sendMessage({ type: 'refresh' });
    }
    const { data } = await csaApi('/api/alerts');
    $('history').replaceChildren(...data.alerts.map((a) => el('li', { class: a.readAt ? '' : 'unread' },
      el('a', { href: `alert.html?id=${encodeURIComponent(a.id)}` }, a.title), ` — ${fmtTime(a.createdAt)} · ${a.deliveryStatus ?? ''}${a.correctedAt ? ' · corrected' : ''}`)));
    if (!data.alerts.length) $('history').replaceChildren(el('li', { class: 'muted', text: 'No alerts yet.' }));
    await renderReview();
  } catch (err) {
    $('detail').replaceChildren(el('p', { class: 'bad', text: err.message }));
  }
}
init();

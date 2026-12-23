const $ = (id) => document.getElementById(id);
const pretty = (v) => el('pre', { text: typeof v === 'string' ? v : JSON.stringify(v, null, 2) });
const LABEL = { ingest: 'Source prefetch', session_start: 'Agent session start', llm_request: 'LLM request', llm_response: 'LLM response', llm_error: 'LLM error', llm_fallback: 'Switched to fallback model',
  tool_call: 'Tool call', tool_result: 'Tool result', decision_summary: 'Decision summary', run_summary: 'Run result' };

function headline(e) {
  const d = e.data;
  switch (e.type) {
    case 'llm_request': return `step ${d.step} · ${d.provider}${d.model ? `/${d.model}` : ''} · sending ${d.messageCount} messages [${d.messages.map((m) => m.role).join(', ')}]`;
    case 'llm_response': return `step ${d.step} · finish=${d.finishReason} · ${d.message.tool_calls ? d.message.tool_calls.map((c) => `${c.function.name} (${c.id})`).join(', ') : 'final answer'} · tokens so far ${d.cumulativeUsage?.total_tokens ?? '?'}`;
    case 'tool_call': return `step ${d.step} · ${d.name} (${d.id}) ${d.arguments}`;
    case 'tool_result': return `step ${d.step} · ${d.name} (${d.id}) → ${d.result.ok ? 'ok' : d.result.error?.code}`;
    case 'ingest': return `${d.coverage.sources.filter((s) => s.status === 'healthy').length}/${d.coverage.sources.length} sources healthy · inbox ${d.inbox}`;
    case 'decision_summary': return `${d.status}${d.reason ? ` · ${d.reason}` : ''}${d.reasons?.length ? ` · ${d.reasons.join(', ')}` : ''}`;
    case 'run_summary': return `${d.status} · ${d.summary ?? ''}`;
    default: return '';
  }
}

function renderEvent(e) {
  const d = e.data;
  const body = [];
  if (e.type === 'llm_request') {
    body.push(el('details', {}, el('summary', { text: `Full redacted messages array (${d.messageCount})` }), pretty(d.messages)));
  } else if (e.type === 'llm_response') {
    if (d.message.content) body.push(el('p', { class: 'assistant', text: d.message.content }));
    body.push(pretty({ tool_calls: d.message.tool_calls ?? [], usage: d.usage, cumulativeUsage: d.cumulativeUsage }));
  } else if (e.type === 'tool_result') {
    body.push(pretty(d.result));
  } else if (e.type === 'run_summary' || e.type === 'decision_summary') {
    if (d.finalText) body.push(el('p', { class: 'assistant', text: d.finalText }));
    body.push(pretty(d));
  } else {
    body.push(pretty(d));
  }
  return el('li', { class: `ev ${e.type}` },
    el('details', { open: ['run_summary', 'decision_summary'].includes(e.type) },
      el('summary', {}, el('span', { class: 'seq', text: `#${e.seq}` }), el('span', { class: 'tag', text: LABEL[e.type] ?? e.type }),
        el('span', { class: 'elapsed', text: `+${e.elapsed_ms} ms` }), el('span', { class: 'head', text: headline(e) })),
      ...body));
}

async function load(runId) {
  const { data } = await csaApi(`/api/runs/${encodeURIComponent(runId)}`);
  const r = data.run;
  const links = (r.coverage?.sources ?? []).filter((s) => !['healthy', 'disabled'].includes(s.status));
  $('summary').replaceChildren(el('p', { class: r.status === 'completed' ? 'ok' : r.status === 'running' ? 'info' : 'warn', text: `${r.status.toUpperCase()} · ${r.trigger} · ${r.mode} · ${fmtTime(r.startedAt)} · LLM calls ${r.llmCalls} · tokens ${r.usage?.total_tokens ?? 0}` }),
    el('p', { text: r.summary ?? r.error ?? '' }),
    ...links.map((s) => el('p', { class: 'small warn', text: `Degraded: ${s.sourceId} (${s.status}) ${s.error ?? ''}` })));
  $('timeline').replaceChildren(...data.trace.map(renderEvent));
}

async function init() {
  try {
    const { data } = await csaApi('/api/runs');
    const wanted = new URLSearchParams(location.search).get('run') || data.runs[0]?.id;
    $('runs').replaceChildren(...data.runs.map((r) => el('option', { value: r.id, selected: r.id === wanted }, `${fmtTime(r.startedAt)} — ${r.status} (${r.trigger})`)));
    if (wanted) await load(wanted);
    else $('summary').replaceChildren(el('p', { class: 'muted', text: 'No runs yet.' }));
  } catch (err) {
    $('summary').replaceChildren(el('p', { class: 'bad', text: err.message }));
  }
}
$('runs').addEventListener('change', (e) => load(e.target.value).catch((err) => $('summary').replaceChildren(el('p', { class: 'bad', text: err.message }))));
$('reload').addEventListener('click', init);
init();

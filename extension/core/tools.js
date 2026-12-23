// Tool registry: native Chat Completions function definitions + independent
// JavaScript handlers. dispatch() parses JSON, validates against the schema, enforces
// session rules, and converts every failure into a structured error result.
// Schema validation is not authorization: handlers re-check server state.
import { validate } from './schema.js';
import { evaluate, POLICY_VERSION } from './policy.js';
import { upsertRecord } from './sources/ingest.js';
import { isCveId } from './evidence.js';

const candidateId = { type: 'string', minLength: 1, maxLength: 160, description: 'Opaque candidate ID returned by fetch_security_advisories in this session.' };

export const TOOL_DEFINITIONS = [
  {
    type: 'function',
    function: {
      name: 'fetch_security_advisories',
      description: 'Return a bounded batch of pending advisories/incidents from the official source inbox (already refreshed by the scheduler), plus per-source coverage status. Call verify_threat for every candidate in the batch before fetching again; when hasMore is true, fetch the next batch only after that. Coverage that is not complete means the run cannot be reported as all-clear.',
      parameters: {
        type: 'object',
        properties: { lookbackDays: { type: 'integer', minimum: 1, maximum: 7, description: 'Hint only. The server controls the window and never drops pending work.' } },
        required: ['lookbackDays'], additionalProperties: false,
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'verify_threat',
      description: 'Verify a fetched vulnerability or incident against official evidence, and return severity, affected audience, urgency, defensive mitigation and the server policy decision with reason codes.',
      parameters: { type: 'object', properties: { candidateId }, required: ['candidateId'], additionalProperties: false },
    },
  },
  {
    type: 'function',
    function: {
      name: 'check_alert_history',
      description: 'Check whether this verified incident (canonical ID, including aliases from other sources, and material revision) was already alerted or queued.',
      parameters: { type: 'object', properties: { candidateId }, required: ['candidateId'], additionalProperties: false },
    },
  },
  {
    type: 'function',
    function: {
      name: 'send_notification',
      description: 'Request a native Chrome notification for a verified, policy-eligible, non-duplicate critical incident. The server re-checks policy and history, builds the notification text from trusted evidence, and queues it; Chrome delivers it later.',
      parameters: {
        type: 'object',
        properties: { candidateId, summary: { type: 'string', minLength: 1, maxLength: 400, description: 'One or two evidence-based sentences explaining why the alert matters. Supplementary; shown on the alert details page.' } },
        required: ['candidateId', 'summary'], additionalProperties: false,
      },
    },
  },
];

export const toolError = (code, message, retryable = false, extra = {}) => ({ ok: false, error: { code, message, retryable }, ...extra });

const schemas = Object.fromEntries(TOOL_DEFINITIONS.map((d) => [d.function.name, d.function.parameters]));

// Session context: what this agent session has fetched, verified and checked.
export function createSessionContext({ store, runId, session, mode, now, settings, limits, coverage, enrich, offeredInRun }) {
  return { store, runId, session, mode, now, settings, limits, coverage, enrich, offeredInRun,
    offered: new Map(), verified: new Map(), history: new Map(), queued: [], decisions: [] };
}

function requireOffered(ctx, id, tool) {
  if (!ctx.offered.has(id)) return toolError('INVALID_ARGUMENTS', `${tool} requires a candidate ID returned by this session's advisory fetch.`);
  return null;
}

// --- handlers ----------------------------------------------------------------

async function fetchSecurityAdvisories(args, ctx) {
  const { store, limits, coverage } = ctx;
  const healthy = coverage.sources.filter((s) => s.status === 'healthy').length;
  // Progress before paging: the previous batch must be verified first, so a
  // session can't spend its whole step budget fetching without deciding.
  const unverified = [...ctx.offered.keys()].filter((id) => !ctx.verified.has(id));
  if (unverified.length) {
    return toolError('INVALID_ARGUMENTS', `Verify the candidates you already have before fetching more: call verify_threat for ${unverified.join(', ')}.`, false, { pendingCandidateIds: unverified });
  }
  // Never re-offer a candidate already handed to an earlier session of this run.
  const exclude = [...new Set([...ctx.offered.keys(), ...ctx.offeredInRun])];
  const batch = store.inbox({ exclude, limit: limits.candidateBatchSize });
  if (!healthy && !batch.length) {
    return toolError('SOURCE_UNAVAILABLE', 'No authoritative source could be refreshed; check source status and retry later. Do not report an all-clear.', true, { coverage: compactCoverage(coverage) });
  }
  for (const inc of batch) { ctx.offered.set(inc.id, inc); ctx.offeredInRun.add(inc.id); }
  const remaining = store.inbox({ exclude: [...exclude, ...batch.map((b) => b.id)], limit: 1 }).length > 0;
  return {
    ok: true,
    lookbackDaysHint: args.lookbackDays,
    candidates: batch.map((inc) => {
      const recs = store.incidentRecords(inc.id);
      const dates = recs.map((r) => r.publishedAt).filter(Boolean).sort();
      return {
        candidateId: inc.id, type: inc.type,
        // Source text is untrusted data, bounded in size.
        title: String(inc.title ?? '').slice(0, 160),
        sourceIds: [...new Set(recs.map((r) => r.sourceId))],
        publishedAt: dates[0] ?? null, updatedAt: inc.latest_source_at,
      };
    }),
    hasMore: remaining,
    coverage: compactCoverage(coverage),
  };
}

function compactCoverage(coverage) {
  return {
    complete: coverage.complete,
    healthy: coverage.sources.filter((s) => s.status === 'healthy').map((s) => s.sourceId),
    degraded: coverage.sources.filter((s) => !['healthy', 'disabled'].includes(s.status)).map((s) => ({ sourceId: s.sourceId, status: s.status, error: s.error ?? null })),
    disabled: coverage.sources.filter((s) => s.status === 'disabled').map((s) => s.sourceId),
  };
}

async function verifyThreat({ candidateId: id }, ctx) {
  const bad = requireOffered(ctx, id, 'verify_threat');
  if (bad) return bad;
  const { store, now, settings, limits } = ctx;
  // CVE enrichment through the registered NVD adapter only (no arbitrary URLs).
  if (isCveId(id) && ctx.enrich && !store.incidentRecords(id).some((r) => r.sourceId === 'nist-nvd')) {
    try {
      const rec = await ctx.enrich(id);
      if (rec) store.tx(() => upsertRecord(store, rec, { authority: 'enrichment', now, audiences: settings.audiences, freshnessDays: limits.freshnessDays, mode: ctx.mode }));
    } catch { /* enrichment is optional; missing CVSS is handled by policy */ }
  }
  const inc = store.getIncident(id);
  const records = store.incidentRecords(id);
  const verdict = evaluate(records, { now, audiences: settings.audiences, freshnessDays: limits.freshnessDays });
  const evidenceId = store.insertEvidence({ incidentId: id, revision: inc.material_revision, runId: ctx.runId, policyVersion: POLICY_VERSION,
    recordPks: records.map((r) => r.pk), verdict, now: now.toISOString() });
  // With notifications off an eligible incident is recorded, not left in the
  // inbox to be re-verified every run; a new material revision reopens it.
  const notificationsOff = verdict.decision === 'eligible' && settings.notifications === 'off';
  const state = notificationsOff ? 'high' : { eligible: 'eligible', needs_review: 'needs_review', high: 'high', informational: 'informational', withdrawn: 'withdrawn' }[verdict.decision];
  if (inc.state !== 'queued') store.updateIncident(id, { state, verdict, updated_at: now.toISOString() });
  ctx.verified.set(id, { verdict, revision: inc.material_revision, evidenceId, notificationsOff });
  ctx.decisions.push({ candidateId: id, decision: verdict.decision, reasonCodes: verdict.reasonCodes });

  const body = {
    candidateId: id, type: inc.type, materialRevision: inc.material_revision, evidenceIds: [evidenceId],
    sourceUrls: verdict.sourceUrls ?? [], sourceIds: verdict.sourceIds ?? [],
    cvss: verdict.cvss ?? null, exploitationStatus: verdict.exploitationStatus ?? 'unknown',
    affectedAudience: verdict.affectedAudience ?? [], affectedProducts: verdict.affectedProducts ?? [],
    mitigation: verdict.mitigation ?? null, policyPath: verdict.path, policyDecision: verdict.decision, reasonCodes: verdict.reasonCodes, policyVersion: POLICY_VERSION,
    ...(notificationsOff ? { note: 'Notifications are turned off in settings; this incident is recorded without an alert.' } : {}),
  };
  if (verdict.decision === 'needs_review') {
    return toolError('EVIDENCE_INCOMPLETE', 'Official evidence is missing, stale or conflicting. Retain the candidate for review; do not send a verified critical notification.', false, body);
  }
  return { ok: true, ...body };
}

async function checkAlertHistory({ candidateId: id }, ctx) {
  const bad = requireOffered(ctx, id, 'check_alert_history');
  if (bad) return bad;
  const v = ctx.verified.get(id);
  if (!v) return toolError('INVALID_ARGUMENTS', 'check_alert_history requires verify_threat to succeed for this candidate first.');
  let alerts;
  try { alerts = ctx.store.alertsForIncident(id).filter((a) => a.kind === 'alert'); }
  catch { return toolError('HISTORY_UNAVAILABLE', 'Alert history could not be read. Do not send until duplicate protection is available.', true); }
  const same = alerts.find((a) => a.material_revision === v.revision);
  const result = same
    ? { ok: true, duplicate: true, status: 'already_alerted', alertedAt: same.created_at, materialRevision: v.revision }
    : { ok: true, duplicate: false, status: alerts.length ? 'new_material_revision' : 'not_found', previousAlerts: alerts.length, materialRevision: v.revision };
  ctx.history.set(id, { duplicate: result.duplicate, revision: v.revision });
  if (result.duplicate) ctx.store.updateIncident(id, { state: 'queued', updated_at: ctx.now.toISOString() });
  return result;
}

const SEVERITY_LINE = (v) => [v.affectedProducts?.[0], v.cvss ? `CVSS ${v.cvss.score}` : null, v.reasonCodes.includes('KEV_LISTED') ? 'CISA KEV' : (v.sourceIds ?? []).join(', ')].filter(Boolean).join(' | ');
const cleanSummary = (s) => String(s).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/https?:\/\/\S+/gi, '[link removed]').slice(0, 400);

async function sendNotification({ candidateId: id, summary }, ctx) {
  const bad = requireOffered(ctx, id, 'send_notification');
  if (bad) return bad;
  const blocked = (why) => toolError('POLICY_BLOCKED', `Evidence, urgency, relevance, mitigation, duplicate check or notification settings do not permit this alert. No notification was created. (${why})`);
  const v = ctx.verified.get(id);
  if (!v) return blocked('verify_threat has not succeeded for this candidate in this session');
  const h = ctx.history.get(id);
  if (!h || h.revision !== v.revision) return blocked('check_alert_history has not been run for the current revision');
  if (h.duplicate) return blocked('already alerted for this material revision');

  const { store, now } = ctx;
  const nowIso = now.toISOString();
  try {
    const result = store.tx(() => {
      // Re-check everything from durable state inside the transaction.
      const settings = store.getSettings();
      if (settings.notifications === 'off') return blocked('notifications are disabled in settings');
      const inc = store.getIncident(id);
      if (inc.material_revision !== v.revision) return blocked('evidence changed since verification; verify again');
      const verdict = evaluate(store.incidentRecords(id), { now, audiences: settings.audiences, freshnessDays: ctx.limits.freshnessDays });
      if (verdict.decision !== 'eligible') return blocked(`policy decision is ${verdict.decision}`);
      if (store.alertsForIncident(id).some((a) => a.kind === 'alert' && a.material_revision === inc.material_revision)) return blocked('duplicate alert');

      const demo = ctx.mode === 'mock';
      const title = `${demo ? '[DEMO] ' : ''}CRITICAL — ${id}${demo ? ' (demo only)' : ''}`.slice(0, 120);
      const message = [SEVERITY_LINE(verdict), `Action: ${String(verdict.mitigation).slice(0, 140)}`, 'Open alert for evidence and source links.'].filter(Boolean).join('\n');
      const { alertId, notificationId } = store.insertAlertWithDelivery({
        alert: {
          incidentId: id, revision: inc.material_revision, mode: ctx.mode, runId: ctx.runId, evidenceId: v.evidenceId, title, message,
          details: { policyPath: verdict.path, reasonCodes: verdict.reasonCodes, policyVersion: verdict.policyVersion, cvss: verdict.cvss,
            exploitationStatus: verdict.exploitationStatus, affectedProducts: verdict.affectedProducts, affectedAudience: verdict.affectedAudience,
            mitigation: verdict.mitigation, sourceUrls: verdict.sourceUrls, sourceIds: verdict.sourceIds, agentSummary: cleanSummary(summary) },
        },
        channel: 'chrome', subscriptionId: 'local-installation', now: nowIso,
      });
      store.updateIncident(id, { state: 'queued', updated_at: nowIso });
      return { ok: true, queued: true, alertId, channel: 'chrome', status: 'pending', notificationId };
    });
    if (result.queued) ctx.queued.push({ candidateId: id, alertId: result.alertId }); // only after COMMIT
    return result;
  } catch (err) {
    if (/UNIQUE/.test(String(err.message))) return blocked('duplicate delivery key');
    return toolError('PERSISTENCE_ERROR', 'The alert could not be stored; nothing was queued. Retry in a later run.', true);
  }
}

const HANDLERS = {
  fetch_security_advisories: fetchSecurityAdvisories,
  verify_threat: verifyThreat,
  check_alert_history: checkAlertHistory,
  send_notification: sendNotification,
};

function boundResult(result, maxChars) {
  const s = JSON.stringify(result);
  if (s.length <= maxChars) return result;
  // Shrink candidate lists rather than cutting JSON mid-way.
  if (Array.isArray(result.candidates) && result.candidates.length > 1) {
    return boundResult({ ...result, candidates: result.candidates.slice(0, -1), hasMore: true }, maxChars);
  }
  return toolError('INVALID_ARGUMENTS', 'Tool result exceeded the size limit and was withheld.');
}

// One structured result per tool call ID, even on failure.
export function createToolRegistry() {
  return {
    definitions: TOOL_DEFINITIONS,
    async dispatch(call, ctx) {
      if (call?.type !== 'function' || !call.function) return toolError('UNKNOWN_TOOL', `Unsupported tool call type "${call?.type}". Only function tools are registered.`);
      const name = call.function.name;
      const handler = HANDLERS[name];
      if (!handler) return toolError('UNKNOWN_TOOL', `No tool named "${String(name).slice(0, 60)}". Available: ${Object.keys(HANDLERS).join(', ')}.`);
      let args;
      try { args = JSON.parse(call.function.arguments || '{}'); }
      catch { return toolError('INVALID_JSON', `${name} arguments were not valid JSON. Send a JSON object matching the schema.`); }
      const problems = validate(schemas[name], args);
      if (problems.length) {
        const detail = problems.join('; ');
        return toolError('INVALID_ARGUMENTS', `${name} arguments failed schema validation: ${detail}.`);
      }
      try {
        return boundResult(await handler(args, ctx), ctx.limits.maxToolResultChars);
      } catch (err) {
        if (err?.name === 'TimeoutError') return toolError('TIMEOUT', `${name} timed out. Pending work is retained.`, true);
        return toolError('PERSISTENCE_ERROR', `${name} failed unexpectedly; no state was changed by this call.`, true);
      }
    },
  };
}

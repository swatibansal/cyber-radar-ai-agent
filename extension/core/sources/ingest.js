// Deterministic prefetch: refresh every enabled, due source, persist records
// and cursors in one transaction per source, resolve aliases into canonical
// incidents, and track material revisions. The LLM never chooses sources.
import { makeRecord } from './record.js';
import { SourceError } from './http.js';
import { SOURCES, isEnabled } from './registry.js';
import { evaluate, isScreenedOut, materialFingerprint, POLICY_VERSION } from '../policy.js';
import { isCveId } from '../evidence.js';

const HOUR = 3600_000;
const DAY = 24 * HOUR;

const STATUS_FOR_CODE = { RATE_LIMITED: 'rate_limited' };

function sanitizeError(err) {
  if (err instanceof SourceError) return { code: err.code, message: err.message.slice(0, 200), retryAfterSeconds: err.retryAfterSeconds };
  if (err?.name === 'TimeoutError' || err?.name === 'AbortError') return { code: 'TIMEOUT', message: 'The source did not respond in time.' };
  console.warn('[source] unexpected adapter failure:', err?.message);
  return { code: 'ADAPTER_ERROR', message: 'Unexpected adapter failure; see the extension service-worker console.' };
}

// Persist one normalized record; returns { inserted, incidentId, changed }.
export function upsertRecord(store, input, { authority, now, audiences, freshnessDays, mode }) {
  const nowIso = now.toISOString();
  const rec = makeRecord(input, { authority, retrievedAt: nowIso });
  store.ensureSource(rec.sourceId);
  const aliases = rec.aliases.length ? rec.aliases : [`${rec.sourceId}:${rec.sourceRecordId}`.toUpperCase()];
  let incidentId = store.findIncidentByAliases(aliases);
  const isNew = !incidentId;
  if (isNew) {
    incidentId = aliases.find(isCveId) || aliases[0];
    store.createIncident({ id: incidentId, type: rec.type, title: rec.title, state: 'pending', fingerprint: null, latestSourceAt: rec.updatedAt || rec.publishedAt || nowIso, now: nowIso });
  }
  // Conservative aliasing: only authority-issued IDs, never titles.
  store.addAliases(incidentId, aliases);
  if (!store.insertRecord(rec, incidentId)) return { inserted: false, incidentId, changed: false };

  const records = store.incidentRecords(incidentId);
  const verdict = evaluate(records, { now, audiences, freshnessDays });
  const fingerprint = materialFingerprint(records);
  const inc = store.getIncident(incidentId);
  const latest = [inc.latest_source_at, rec.updatedAt, rec.publishedAt].filter(Boolean).sort().at(-1);

  if (!isNew && fingerprint === inc.material_fingerprint) {
    store.updateIncident(incidentId, { latest_source_at: latest, updated_at: nowIso }); // cosmetic change only
    return { inserted: true, incidentId, changed: false };
  }

  // A new material revision only matters once the incident was processed;
  // evidence arriving before then just refines the pending revision.
  const revision = isNew || inc.state === 'pending' ? inc.material_revision : inc.material_revision + 1;
  const state = verdict.decision === 'withdrawn' ? 'withdrawn' : isScreenedOut(verdict) ? verdict.decision : 'pending';
  store.updateIncident(incidentId, {
    material_revision: revision, material_fingerprint: fingerprint, state, latest_source_at: latest, updated_at: nowIso,
    verdict: isScreenedOut(verdict) || state === 'withdrawn' ? { ...verdict, screened: true } : null,
  });

  if (state === 'withdrawn') handleWithdrawal(store, incidentId, revision, { now: nowIso, mode, verdict });
  return { inserted: true, incidentId, changed: true, state, revision };
}

// Correction/withdrawal: cancel undelivered alerts, mark history corrected,
// and queue one clearly labelled correction if the user was already notified.
function handleWithdrawal(store, incidentId, revision, { now, mode, verdict }) {
  store.cancelPendingDeliveries(incidentId, now);
  const prior = store.alertsForIncident(incidentId).filter((a) => a.kind === 'alert');
  if (!prior.length) return;
  store.markAlertsCorrected(incidentId, now);
  try {
    store.insertAlertWithDelivery({
      alert: {
        incidentId, revision, kind: 'correction', mode,
        title: `${mode === 'mock' ? '[DEMO] ' : ''}CORRECTION — ${incidentId}`,
        message: 'The official source withdrew or corrected this advisory. The earlier alert no longer applies.',
        details: { reasonCodes: verdict.reasonCodes, policyVersion: POLICY_VERSION, sourceUrls: verdict.sourceUrls ?? [] },
      },
      channel: 'chrome', subscriptionId: 'local-installation', now,
    });
  } catch (err) {
    if (!/UNIQUE/.test(String(err.message))) throw err; // correction already queued
  }
}

// Resolve "now-2h"-style relative timestamps in mock scenarios.
export function resolveRelative(value, now) {
  if (typeof value === 'string') {
    const m = value.match(/^now(?:-(\d+)([hd]))?$/);
    if (m) return new Date(now.getTime() - (m[1] ? Number(m[1]) * (m[2] === 'h' ? HOUR : DAY) : 0)).toISOString();
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => resolveRelative(v, now));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, resolveRelative(v, now)]));
  return value;
}

// Mock mode: serve normalized records from a scenario instead of the network.
export function scenarioFetcher(scenario, now) {
  return async (source) => {
    const s = scenario.sources?.[source.id] ?? { status: scenario.defaultStatus ?? 'healthy', records: [] };
    if (s.status === 'failed') throw new SourceError(s.errorCode || 'SOURCE_UNAVAILABLE', s.error || 'Fixture source failure');
    if (s.status === 'rate_limited') throw new SourceError('RATE_LIMITED', 'Fixture rate limit', { retryAfterSeconds: 600 });
    return { records: resolveRelative(s.records || [], now).map((r) => ({ sourceId: source.id, ...r })), nextCursor: { watermark: now.toISOString() }, complete: s.complete ?? true };
  };
}

export function liveFetcher({ http, options, isKnownFor }) {
  return (source, { cursor, since, until, signal, state }) =>
    source.adapter.fetchUpdates({ cursor, since, until, signal, http, state, options, isKnown: isKnownFor(source.id) });
}

export async function refreshSources({ store, fetcher, now = new Date(), signal, force = true, sources = SOURCES, limits, settings, mode }) {
  const coverage = [];
  await Promise.all(sources.map(async (source) => {
    store.ensureSource(source.id);
    if (!isEnabled(source)) {
      store.updateSource(source.id, { status: 'disabled' });
      coverage.push({ sourceId: source.id, status: 'disabled', newRecords: 0, note: source.knownGaps ?? 'disabled in registry' });
      return;
    }
    const row = store.getSource(source.id);
    if (!force && row.next_due_at && row.next_due_at > now.toISOString() && row.status === 'healthy') {
      coverage.push({ sourceId: source.id, status: 'healthy', newRecords: 0, note: 'not due', lastSuccessAt: row.last_success_at });
      return;
    }
    const baseline = new Date(now.getTime() - limits.baselineDays * DAY).toISOString();
    // Resume from the watermark, but never further back than 30 days; when that
    // clamp applies the skipped span is reported as a gap, not hidden.
    const resumeFrom = row.cursor?.watermark ? Date.parse(row.cursor.watermark) - limits.overlapHours * HOUR : null;
    const clamped = resumeFrom != null && resumeFrom < now.getTime() - 30 * DAY;
    const since = resumeFrom == null ? baseline : new Date(clamped ? now.getTime() - 30 * DAY : resumeFrom).toISOString();
    const until = now.toISOString();
    const sourceSignal = AbortSignal.any([signal ?? new AbortController().signal, AbortSignal.timeout(limits.sourceTimeoutMs * 3)]);
    store.updateSource(source.id, { last_attempt_at: until, adapter_version: source.adapter?.version ?? 'mock' });
    try {
      const result = await fetcher(source, { cursor: row.cursor, since, until, signal: sourceSignal, state: { etag: row.etag, lastModified: row.last_modified } });
      let newRecords = 0;
      const changed = [];
      // Records and cursor commit together: a crash never skips unpersisted work.
      store.tx(() => {
        for (const r of result.records) {
          const out = upsertRecord(store, r, { authority: source.authority, now, audiences: settings.audiences, freshnessDays: limits.freshnessDays, mode });
          if (out.inserted) newRecords++;
          if (out.changed) changed.push(out.incidentId);
        }
        const status = result.complete ? 'healthy' : 'stale';
        store.updateSource(source.id, {
          status, cursor: result.nextCursor ?? row.cursor, etag: result.etag ?? row.etag, last_modified: result.lastModified ?? row.last_modified,
          last_success_at: until, last_error: result.complete ? null : 'PARTIAL: more records pending; resumes next run',
          record_count: row.record_count + newRecords, gap_detected: result.gap || clamped ? 1 : 0,
          lag_seconds: result.nextCursor?.watermark ? Math.round((now - new Date(result.nextCursor.watermark)) / 1000) : null,
          next_due_at: new Date(now.getTime() + source.cadenceMinutes * 60_000).toISOString(),
        });
        coverage.push({ sourceId: source.id, status, newRecords, changedIncidents: changed.length, gap: Boolean(result.gap || clamped), ...(clamped ? { note: `not checked since ${row.cursor.watermark.slice(0, 10)}; items older than 30 days were skipped` } : {}), notModified: Boolean(result.notModified), lastSuccessAt: until });
      });
    } catch (err) {
      const e = sanitizeError(err);
      const status = STATUS_FOR_CODE[e.code] || 'failed';
      const retryMs = (e.retryAfterSeconds ?? 0) * 1000;
      store.updateSource(source.id, { status, last_error: `${e.code}: ${e.message}`, next_due_at: new Date(now.getTime() + Math.max(retryMs, 15 * 60_000)).toISOString() });
      coverage.push({ sourceId: source.id, status, newRecords: 0, error: `${e.code}: ${e.message}`, lastSuccessAt: row.last_success_at });
    }
  }));
  coverage.sort((a, b) => a.sourceId.localeCompare(b.sourceId));
  const enabled = coverage.filter((c) => c.status !== 'disabled');
  return { complete: enabled.length > 0 && enabled.every((c) => c.status === 'healthy'), sources: coverage, policyVersion: POLICY_VERSION };
}

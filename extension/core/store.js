// Durable state in SQLite (sql.js in the extension; see db.js). Synchronous
// helper functions, explicit transactions, unique constraints for
// deduplication, and a lease table so only one run can execute at a time.
const randomUUID = () => globalThis.crypto.randomUUID();

const MIGRATIONS = [
  // 1: initial schema
  `
  CREATE TABLE sources (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'not_run',
    cursor TEXT,
    etag TEXT,
    last_modified TEXT,
    last_attempt_at TEXT,
    last_success_at TEXT,
    last_error TEXT,
    record_count INTEGER NOT NULL DEFAULT 0,
    lag_seconds INTEGER,
    gap_detected INTEGER NOT NULL DEFAULT 0,
    adapter_version TEXT,
    next_due_at TEXT
  );
  CREATE TABLE incidents (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    title TEXT,
    state TEXT NOT NULL CHECK (state IN
      ('pending','needs_review','informational','high','eligible','queued','withdrawn')),
    material_revision INTEGER NOT NULL DEFAULT 1,
    material_fingerprint TEXT,
    verdict TEXT,
    first_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    latest_source_at TEXT
  );
  CREATE TABLE incident_aliases (
    alias TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id)
  );
  CREATE TABLE source_records (
    pk INTEGER PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES sources(id),
    source_record_id TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    incident_id TEXT REFERENCES incidents(id),
    canonical_url TEXT,
    title TEXT,
    published_at TEXT,
    updated_at TEXT,
    retrieved_at TEXT NOT NULL,
    type TEXT NOT NULL,
    withdrawn INTEGER NOT NULL DEFAULT 0,
    data TEXT NOT NULL,
    UNIQUE (source_id, source_record_id, evidence_hash)
  );
  CREATE INDEX source_records_incident ON source_records(incident_id);
  CREATE TABLE evidence (
    id INTEGER PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    material_revision INTEGER NOT NULL,
    run_id TEXT,
    policy_version TEXT NOT NULL,
    record_pks TEXT NOT NULL,
    verdict TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    trigger TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running','completed','incomplete','failed')),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    summary TEXT,
    coverage TEXT,
    usage TEXT,
    error TEXT,
    sessions INTEGER NOT NULL DEFAULT 0,
    llm_calls INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE trace_events (
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    session INTEGER,
    type TEXT NOT NULL,
    at TEXT NOT NULL,
    elapsed_ms INTEGER NOT NULL,
    data TEXT NOT NULL,
    UNIQUE (run_id, seq)
  );
  CREATE TABLE alerts (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    material_revision INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'alert' CHECK (kind IN ('alert','correction')),
    mode TEXT NOT NULL,
    run_id TEXT,
    evidence_id INTEGER REFERENCES evidence(id),
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL,
    read_at TEXT,
    corrected_at TEXT,
    UNIQUE (incident_id, material_revision, kind)
  );
  CREATE TABLE deliveries (
    id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL REFERENCES alerts(id),
    incident_id TEXT NOT NULL,
    material_revision INTEGER NOT NULL,
    channel TEXT NOT NULL,
    subscription_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN
      ('pending','dispatching','accepted','failed','uncertain','cancelled')),
    notification_id TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (incident_id, material_revision, channel, subscription_id)
  );
  CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE leases (name TEXT PRIMARY KEY, owner TEXT NOT NULL, expires_at TEXT NOT NULL);
  `,
  // 2: operator review audit trail
  `
  CREATE TABLE review_actions (
    id INTEGER PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    action TEXT NOT NULL CHECK (action IN ('dismiss','requeue')),
    previous_state TEXT NOT NULL,
    new_state TEXT NOT NULL,
    material_revision INTEGER NOT NULL,
    note TEXT,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  `,
];

export const DEFAULT_SETTINGS = {
  monitoringEnabled: true,
  notifications: 'critical', // 'critical' | 'off'
  audiences: ['consumer'], // add 'enterprise', 'developer', 'cloud' to widen relevance
  llmProvider: null, // 'openai' | 'anthropic' | 'google'; null = LLM_PROVIDER from .env
  scheduleMinutes: 240, // automatic check interval (extension alarm)
};

const json = (v) => (v == null ? null : JSON.stringify(v));
const parse = (v) => (v == null ? null : JSON.parse(v));

// `db` is a wrapped database (db.js). `onCommit` lets the caller persist the
// database after every committed transaction.
export function openStore(db, { onCommit = () => {} } = {}) {
  db.exec('PRAGMA foreign_keys = ON;');

  // Fail closed on corruption rather than silently resetting state.
  const check = db.prepare('PRAGMA quick_check').get();
  if (!check || Object.values(check)[0] !== 'ok') {
    db.close();
    throw new Error('Database integrity check failed; restore from a backup or reset demo data.');
  }

  let depth = 0;
  function tx(fn) {
    if (depth > 0) return fn(); // already inside a transaction
    db.exec('BEGIN IMMEDIATE');
    depth++;
    try {
      const result = fn();
      db.exec('COMMIT');
      depth--;
      onCommit();
      return result;
    } catch (err) {
      depth--;
      try { db.exec('ROLLBACK'); } catch { /* keep the original error */ }
      throw err;
    }
  }

  // --- migrations ---------------------------------------------------------
  db.exec('CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)');
  const applied = new Set(db.prepare('SELECT version FROM schema_migrations').all().map((r) => r.version));
  MIGRATIONS.forEach((sql, i) => {
    const version = i + 1;
    if (applied.has(version)) return;
    tx(() => {
      db.exec(sql);
      db.prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)').run(version, new Date().toISOString());
    });
  });

  // Single statements outside tx() also count as commits for persistence.
  const q = (sql) => {
    const st = db.prepare(sql);
    return { get: st.get, all: st.all, run: (...p) => { const r = st.run(...p); if (depth === 0) onCommit(); return r; } };
  };

  const store = {
    db,
    tx,
    close: () => db.close(),
    exportBytes: () => db.export(), // consistent snapshot for backup / persistence
    schemaVersion: () => q('SELECT MAX(version) v FROM schema_migrations').get().v,

    // --- settings ---------------------------------------------------------
    getSettings() {
      const out = { ...DEFAULT_SETTINGS };
      for (const row of q('SELECT key, value FROM settings').all()) out[row.key] = parse(row.value);
      return out;
    },
    patchSettings(patch) {
      tx(() => {
        for (const [k, v] of Object.entries(patch)) {
          q('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(k, JSON.stringify(v ?? null)); // null is a valid setting
        }
      });
      return store.getSettings();
    },

    // --- leases (single-run lock) ----------------------------------------
    acquireLease(name, owner, ttlMs, now = new Date()) {
      return tx(() => {
        const row = q('SELECT owner, expires_at FROM leases WHERE name = ?').get(name);
        if (row && row.owner !== owner && new Date(row.expires_at) > now) return false;
        q('INSERT INTO leases (name, owner, expires_at) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET owner = excluded.owner, expires_at = excluded.expires_at')
          .run(name, owner, new Date(now.getTime() + ttlMs).toISOString());
        return true;
      });
    },
    leaseHolder(name, now = new Date()) {
      const row = q('SELECT owner, expires_at FROM leases WHERE name = ?').get(name);
      return row && new Date(row.expires_at) > now ? row.owner : null;
    },
    transferLease(name, from, to) {
      return q('UPDATE leases SET owner = ? WHERE name = ? AND owner = ?').run(to, name, from).changes === 1;
    },
    // A freshly started process owns no runs: fail every 'running' run and
    // clear the run lease. Pending candidates stay in the inbox.
    recoverAfterRestart(now = new Date()) {
      q("DELETE FROM leases WHERE name = 'run'").run();
      return store.recoverAbandonedRuns(now);
    },
    releaseLease(name, owner) {
      q('DELETE FROM leases WHERE name = ? AND owner = ?').run(name, owner);
    },

    // --- runs and trace ----------------------------------------------------
    createRun({ trigger, mode, now = new Date() }) {
      const id = `run_${now.toISOString().replace(/[-:.TZ]/g, '').slice(0, 14)}_${randomUUID().slice(0, 8)}`;
      q("INSERT INTO runs (id, trigger, mode, status, started_at) VALUES (?, ?, ?, 'running', ?)").run(id, trigger, mode, now.toISOString());
      return id;
    },
    updateRun(id, fields) {
      const cols = Object.keys(fields);
      const values = cols.map((c) => (typeof fields[c] === 'object' && fields[c] !== null ? json(fields[c]) : fields[c]));
      q(`UPDATE runs SET ${cols.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`).run(...values, id);
    },
    getRun(id) {
      const row = q('SELECT * FROM runs WHERE id = ?').get(id);
      return row && { ...row, coverage: parse(row.coverage), usage: parse(row.usage) };
    },
    listRuns(limit = 20) {
      return q('SELECT * FROM runs ORDER BY started_at DESC LIMIT ?').all(limit)
        .map((r) => ({ ...r, coverage: parse(r.coverage), usage: parse(r.usage) }));
    },
    lastRunByTrigger(trigger) {
      const r = q('SELECT * FROM runs WHERE trigger = ? ORDER BY started_at DESC LIMIT 1').get(trigger);
      return r && { ...r, coverage: parse(r.coverage), usage: parse(r.usage) };
    },
    activeRun() {
      return q("SELECT id FROM runs WHERE status = 'running' ORDER BY started_at DESC LIMIT 1").get()?.id ?? null;
    },
    // Runs left 'running' by a crashed process become 'failed'; their pending
    // candidates stay in the inbox for the next run.
    recoverAbandonedRuns(now = new Date()) {
      const holder = store.leaseHolder('run', now);
      const rows = q("SELECT id FROM runs WHERE status = 'running'").all().filter((r) => r.id !== holder);
      for (const r of rows) {
        store.updateRun(r.id, { status: 'failed', finished_at: now.toISOString(), error: 'ABANDONED: the extension stopped before the run finished; pending candidates were retained.' });
      }
      return rows.map((r) => r.id);
    },
    appendTrace(runId, session, type, data, elapsedMs, now = new Date()) {
      const seq = (q('SELECT COALESCE(MAX(seq), 0) + 1 AS s FROM trace_events WHERE run_id = ?').get(runId).s);
      q('INSERT INTO trace_events (run_id, seq, session, type, at, elapsed_ms, data) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(runId, seq, session, type, now.toISOString(), elapsedMs, json(data));
      return seq;
    },
    getTrace(runId) {
      return q('SELECT seq, session, type, at, elapsed_ms, data FROM trace_events WHERE run_id = ? ORDER BY seq').all(runId)
        .map((r) => ({ ...r, data: parse(r.data) }));
    },
    // Bound database size: drop raw source records of settled, non-alerted
    // incidents after N days. Incidents, aliases (dedup keys), evidence
    // verdicts and alerts are kept.
    pruneRecords({ keepDays, now = new Date() }) {
      const cutoff = new Date(now.getTime() - keepDays * 86400_000).toISOString();
      // The newest record per (incident, source) is kept so a later update is
      // still evaluated against the earlier official statements.
      return q(`DELETE FROM source_records WHERE retrieved_at < ? AND incident_id IN (
        SELECT id FROM incidents WHERE state IN ('informational','high','withdrawn')
        AND id NOT IN (SELECT incident_id FROM alerts))
        AND pk NOT IN (SELECT MAX(pk) FROM source_records GROUP BY incident_id, source_id)`).run(cutoff).changes;
    },
    // Trace retention is independent of dedup keys and pending work.
    pruneTraces({ keepRuns, keepDays, now = new Date() }) {
      const cutoff = new Date(now.getTime() - keepDays * 86400_000).toISOString();
      // A trace goes when it is older than keepDays OR outside the newest keepRuns.
      q(`DELETE FROM trace_events WHERE run_id IN (
           SELECT id FROM runs WHERE status != 'running' AND (started_at < ?
           OR id NOT IN (SELECT id FROM runs ORDER BY started_at DESC LIMIT ?)))`).run(cutoff, keepRuns);
      // Run summaries and evidence snapshots not backing an alert are kept 3x longer.
      const old = new Date(now.getTime() - 3 * keepDays * 86400_000).toISOString();
      q(`DELETE FROM evidence WHERE created_at < ? AND id NOT IN (SELECT evidence_id FROM alerts WHERE evidence_id IS NOT NULL)`).run(old);
      q(`DELETE FROM runs WHERE status != 'running' AND started_at < ? AND id NOT IN (SELECT run_id FROM alerts WHERE run_id IS NOT NULL)`).run(old);
    },

    // --- sources -----------------------------------------------------------
    getSource(id) {
      const row = q('SELECT * FROM sources WHERE id = ?').get(id);
      return row && { ...row, cursor: parse(row.cursor) };
    },
    ensureSource(id) {
      q('INSERT OR IGNORE INTO sources (id) VALUES (?)').run(id);
    },
    updateSource(id, fields) {
      store.ensureSource(id);
      const cols = Object.keys(fields);
      const values = cols.map((c) => (c === 'cursor' ? json(fields[c]) : fields[c]));
      q(`UPDATE sources SET ${cols.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`).run(...values, id);
    },
    listSources() {
      return q('SELECT * FROM sources ORDER BY id').all().map((r) => ({ ...r, cursor: parse(r.cursor) }));
    },

    // --- records and incidents --------------------------------------------
    insertRecord(rec, incidentId) {
      const res = q(`INSERT OR IGNORE INTO source_records
        (source_id, source_record_id, evidence_hash, incident_id, canonical_url, title, published_at, updated_at, retrieved_at, type, withdrawn, data)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(rec.sourceId, rec.sourceRecordId, rec.evidenceHash, incidentId, rec.canonicalUrl, rec.title,
          rec.publishedAt, rec.updatedAt, rec.retrievedAt, rec.type, rec.withdrawn ? 1 : 0, json(rec));
      return res.changes === 1;
    },
    findIncidentByAliases(aliases) {
      for (const a of aliases) {
        const row = q('SELECT incident_id FROM incident_aliases WHERE alias = ?').get(a);
        if (row) return row.incident_id;
      }
      return null;
    },
    addAliases(incidentId, aliases) {
      for (const a of aliases) q('INSERT OR IGNORE INTO incident_aliases (alias, incident_id) VALUES (?, ?)').run(a, incidentId);
    },
    getIncident(id) {
      const row = q('SELECT * FROM incidents WHERE id = ?').get(id);
      return row && { ...row, verdict: parse(row.verdict) };
    },
    createIncident({ id, type, title, state, fingerprint, latestSourceAt, now }) {
      q(`INSERT INTO incidents (id, type, title, state, material_revision, material_fingerprint, first_seen_at, updated_at, latest_source_at)
         VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)`).run(id, type, title, state, fingerprint, now, now, latestSourceAt);
    },
    updateIncident(id, fields) {
      const cols = Object.keys(fields);
      const values = cols.map((c) => (c === 'verdict' ? json(fields[c]) : fields[c]));
      q(`UPDATE incidents SET ${cols.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`).run(...values, id);
    },
    // Latest record per (source, sourceRecordId) for an incident.
    incidentRecords(incidentId) {
      const rows = q('SELECT pk, data FROM source_records WHERE incident_id = ? ORDER BY pk').all(incidentId);
      const latest = new Map();
      for (const r of rows) {
        const d = parse(r.data);
        latest.set(`${d.sourceId}|${d.sourceRecordId}`, { ...d, pk: r.pk });
      }
      return [...latest.values()];
    },
    inbox({ exclude = [], limit }) {
      const rows = q(`SELECT * FROM incidents WHERE state IN ('pending','eligible')
                      ORDER BY latest_source_at ASC, id ASC`).all();
      const ex = new Set(exclude);
      return rows.filter((r) => !ex.has(r.id)).slice(0, limit).map((r) => ({ ...r, verdict: parse(r.verdict) }));
    },
    inboxCount({ exclude = [] } = {}) {
      const ex = new Set(exclude);
      return q("SELECT id FROM incidents WHERE state IN ('pending','eligible')").all().filter((r) => !ex.has(r.id)).length;
    },
    countIncidentsByState() {
      return Object.fromEntries(q('SELECT state, COUNT(*) n FROM incidents GROUP BY state').all().map((r) => [r.state, r.n]));
    },
    insertEvidence({ incidentId, revision, runId, policyVersion, recordPks, verdict, now }) {
      return Number(q(`INSERT INTO evidence (incident_id, material_revision, run_id, policy_version, record_pks, verdict, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`).run(incidentId, revision, runId, policyVersion, json(recordPks), json(verdict), now).lastInsertRowid);
    },

    // --- alerts and outbox --------------------------------------------------
    alertsForIncident(incidentId) {
      return q('SELECT id, material_revision, kind, created_at FROM alerts WHERE incident_id = ? ORDER BY created_at').all(incidentId);
    },
    // Atomically persist alert + outbox delivery. Unique keys make duplicates impossible.
    insertAlertWithDelivery({ alert, channel, subscriptionId, now }) {
      const alertId = alert.id ?? `alert_${randomUUID()}`;
      q(`INSERT INTO alerts (id, incident_id, material_revision, kind, mode, run_id, evidence_id, title, message, details, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(alertId, alert.incidentId, alert.revision, alert.kind ?? 'alert', alert.mode, alert.runId ?? null,
          alert.evidenceId ?? null, alert.title, alert.message, json(alert.details), now);
      const deliveryId = `dlv_${randomUUID()}`;
      // Stable browser notification ID: same incident revision => same OS notification.
      const notificationId = `csa-${alert.incidentId}-r${alert.revision}-${alert.kind ?? 'alert'}`.replace(/[^A-Za-z0-9._-]/g, '_');
      q(`INSERT INTO deliveries (id, alert_id, incident_id, material_revision, channel, subscription_id, status, notification_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`)
        .run(deliveryId, alertId, alert.incidentId, alert.revision, channel, subscriptionId, notificationId, now, now);
      return { alertId, deliveryId, notificationId };
    },
    listAlerts(limit = 50) {
      return q(`SELECT a.*, d.status AS delivery_status, d.id AS delivery_id FROM alerts a
                LEFT JOIN deliveries d ON d.alert_id = a.id ORDER BY a.created_at DESC LIMIT ?`).all(limit)
        .map((r) => ({ ...r, details: parse(r.details) }));
    },
    getAlert(id) {
      const r = q(`SELECT a.*, d.status AS delivery_status, d.last_error AS delivery_error FROM alerts a
                   LEFT JOIN deliveries d ON d.alert_id = a.id WHERE a.id = ?`).get(id);
      return r && { ...r, details: parse(r.details) };
    },
    markAlertRead(id, now = new Date()) {
      return q('UPDATE alerts SET read_at = COALESCE(read_at, ?) WHERE id = ?').run(now.toISOString(), id).changes === 1;
    },
    unreadCount() {
      return q('SELECT COUNT(*) n FROM alerts WHERE read_at IS NULL').get().n;
    },
    pendingDeliveries(channel) {
      return q(`SELECT d.id, d.alert_id, d.status, d.notification_id, a.title, a.message FROM deliveries d
                JOIN alerts a ON a.id = d.alert_id
                WHERE d.channel = ? AND d.status IN ('pending','dispatching') ORDER BY d.created_at`).all(channel);
    },
    // Compare-and-set: only one caller can move pending -> dispatching.
    claimDelivery(id, now = new Date()) {
      const res = q(`UPDATE deliveries SET status = 'dispatching', attempts = attempts + 1, updated_at = ?
                     WHERE id = ? AND status = 'pending'`).run(now.toISOString(), id);
      return res.changes === 1;
    },
    ackDelivery(id, status, error, now = new Date()) {
      const res = q(`UPDATE deliveries SET status = ?, last_error = ?, updated_at = ?
                     WHERE id = ? AND status = 'dispatching'`).run(status, error ?? null, now.toISOString(), id);
      return res.changes === 1;
    },
    getDelivery(id) {
      return q('SELECT * FROM deliveries WHERE id = ?').get(id);
    },
    cancelPendingDeliveries(incidentId, now) {
      return q(`UPDATE deliveries SET status = 'cancelled', last_error = 'Incident withdrawn or corrected before delivery', updated_at = ?
                WHERE incident_id = ? AND status = 'pending'`).run(now, incidentId).changes;
    },
    // --- operator review (needs_review queue) --------------------------------
    reviewQueue() {
      return q("SELECT id, type, title, material_revision, verdict, updated_at FROM incidents WHERE state = 'needs_review' ORDER BY updated_at DESC LIMIT 100").all()
        .map((r) => ({ ...r, verdict: parse(r.verdict) }));
    },
    // dismiss -> informational; requeue -> pending (re-verified by the agent and policy next run).
    // Neither action can create an alert: eligibility always comes from policy.
    reviewIncident(id, action, { note = null, actor = 'local-operator', now = new Date() } = {}) {
      return tx(() => {
        const inc = q('SELECT state, material_revision FROM incidents WHERE id = ?').get(id);
        if (!inc || inc.state !== 'needs_review') return null;
        const next = action === 'dismiss' ? 'informational' : 'pending';
        q('UPDATE incidents SET state = ?, updated_at = ? WHERE id = ?').run(next, now.toISOString(), id);
        q(`INSERT INTO review_actions (incident_id, action, previous_state, new_state, material_revision, note, actor, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(id, action, inc.state, next, inc.material_revision, note, actor, now.toISOString());
        return { id, state: next };
      });
    },
    reviewHistory(id) {
      return q('SELECT action, previous_state, new_state, material_revision, note, actor, created_at FROM review_actions WHERE incident_id = ? ORDER BY id').all(id);
    },
    markAlertsCorrected(incidentId, now) {
      q("UPDATE alerts SET corrected_at = ? WHERE incident_id = ? AND kind = 'alert' AND corrected_at IS NULL").run(now, incidentId);
    },
  };
  return store;
}

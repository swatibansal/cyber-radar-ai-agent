// Local-only HTTP API (127.0.0.1). Pairing-token auth on every /api route,
// exact extension-origin CORS, JSON only. Runs return 202 immediately; the
// extension polls for progress and drains the Chrome outbox.
import express from 'express';
import Ajv from 'ajv';
import { timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './config.js';
import { openStore } from './store.js';
import { createRunner, defaultDeps } from './runner.js';
import { SOURCES } from './sources/registry.js';
import { providerStatus, PROVIDERS } from './llm.js';

const ajv = new Ajv({ allErrors: true });
const validateSettings = ajv.compile({
  type: 'object', additionalProperties: false, minProperties: 1,
  properties: {
    monitoringEnabled: { type: 'boolean' },
    notifications: { enum: ['critical', 'off'] },
    audiences: { type: 'array', uniqueItems: true, minItems: 1, items: { enum: ['consumer', 'enterprise', 'developer', 'cloud'] } },
    llmProvider: { enum: [...PROVIDERS, null] },
  },
});
const validateAck = ajv.compile({
  type: 'object', additionalProperties: false, required: ['status'],
  properties: { status: { enum: ['accepted', 'failed', 'uncertain'] }, error: { type: 'string', maxLength: 300 } },
});
const ID = /^[A-Za-z0-9_.:-]{1,200}$/;

function tokenMatches(given, expected) {
  const a = Buffer.from(String(given));
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function createApp({ store, config, runner }) {
  const app = express();
  app.disable('x-powered-by');

  // Reject requests addressed to other hostnames (DNS-rebinding defense).
  app.use((req, res, next) => {
    const host = String(req.headers.host || '');
    if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(host)) return res.status(421).json({ error: 'Misdirected request' });
    next();
  });

  // Exact-origin CORS. Requests without Origin (CLI, curl) are allowed with the token.
  app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin) {
      if (!config.extensionOrigin || origin !== config.extensionOrigin) {
        return res.status(403).json({ error: 'Origin not allowed. Set EXTENSION_ORIGIN in backend/.env to chrome-extension://<your extension id>.' });
      }
      res.set({ 'Access-Control-Allow-Origin': origin, Vary: 'Origin', 'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Allow-Methods': 'GET, POST, PATCH' });
      if (req.method === 'OPTIONS') return res.status(204).end();
    }
    next();
  });

  app.get('/health', (req, res) => res.json({ ok: true, mode: config.mode }));

  app.use('/api', (req, res, next) => {
    const auth = String(req.headers.authorization || '');
    if (!auth.startsWith('Bearer ') || !tokenMatches(auth.slice(7), config.pairingToken)) return res.status(401).json({ error: 'Missing or invalid pairing token' });
    if (['POST', 'PATCH'].includes(req.method) && req.headers['content-length'] !== '0' && req.headers['content-length'] && !req.is('application/json')) {
      return res.status(415).json({ error: 'Content-Type must be application/json' });
    }
    next();
  });
  app.use(express.json({ limit: '16kb' }));

  const runView = (r) => r && { id: r.id, trigger: r.trigger, mode: r.mode, status: r.status, startedAt: r.started_at, finishedAt: r.finished_at,
    summary: r.summary, error: r.error, sessions: r.sessions, llmCalls: r.llm_calls, usage: r.usage, coverage: r.coverage };
  const alertView = (a) => a && { id: a.id, incidentId: a.incident_id, revision: a.material_revision, kind: a.kind, mode: a.mode, title: a.title, message: a.message,
    details: a.details, createdAt: a.created_at, readAt: a.read_at, correctedAt: a.corrected_at, deliveryStatus: a.delivery_status, deliveryError: a.delivery_error ?? null };

  app.post('/api/runs', (req, res) => {
    const trigger = req.body?.trigger === 'scheduled' ? 'scheduled' : 'manual';
    if (trigger === 'scheduled' && !store.getSettings().monitoringEnabled) return res.status(409).json({ error: 'Monitoring is paused' });
    const { conflict, runId } = runner.startRun({ trigger });
    if (conflict) return res.status(409).json({ error: 'A run is already active', runId });
    res.status(202).json({ runId });
  });
  app.get('/api/runs', (req, res) => res.json({ runs: store.listRuns(20).map(runView) }));
  app.get('/api/runs/:id', (req, res) => {
    if (!ID.test(req.params.id)) return res.status(400).json({ error: 'Invalid run id' });
    const run = store.getRun(req.params.id);
    if (!run) return res.status(404).json({ error: 'Run not found' });
    res.json({ run: runView(run), trace: store.getTrace(run.id) });
  });

  app.get('/api/status', (req, res) => {
    const runs = store.listRuns(1);
    const alerts = store.listAlerts(1);
    res.json({
      mode: config.mode, settings: store.getSettings(), activeRunId: store.activeRun(), lastRun: runView(runs[0]),
      latestAlert: alertView(alerts[0]), unread: store.unreadCount(), providers: providerStatus(config),
      defaultLlmProvider: config.defaultLlmProvider, checkIntervalMinutes: config.checkIntervalMinutes,
    });
  });
  app.get('/api/sources', (req, res) => {
    const rows = Object.fromEntries(store.listSources().map((s) => [s.id, s]));
    res.json({ sources: SOURCES.map((s) => ({ id: s.id, enabled: s.enabled !== false, owner: s.owner, scope: s.scope, mode: s.mode, entry: s.entry, endpointVerified: s.endpointVerified,
      knownGaps: s.knownGaps ?? null, status: rows[s.id]?.status ?? 'not_run', lastSuccessAt: rows[s.id]?.last_success_at ?? null,
      lastError: rows[s.id]?.last_error ?? null, records: rows[s.id]?.record_count ?? 0, lagSeconds: rows[s.id]?.lag_seconds ?? null, gap: Boolean(rows[s.id]?.gap_detected) })) });
  });

  app.get('/api/alerts', (req, res) => res.json({ alerts: store.listAlerts(50).map(alertView), unread: store.unreadCount() }));
  app.get('/api/alerts/:id', (req, res) => {
    if (!ID.test(req.params.id)) return res.status(400).json({ error: 'Invalid alert id' });
    const a = store.getAlert(req.params.id);
    if (!a) return res.status(404).json({ error: 'Alert not found' });
    res.json({ alert: alertView(a) });
  });
  app.post('/api/alerts/:id/read', (req, res) => {
    if (!ID.test(req.params.id) || !store.markAlertRead(req.params.id)) return res.status(404).json({ error: 'Alert not found' });
    res.json({ ok: true, unread: store.unreadCount() });
  });

  app.get('/api/outbox', (req, res) => {
    if (req.query.channel !== 'chrome') return res.status(400).json({ error: 'channel must be chrome' });
    res.json({ deliveries: store.pendingDeliveries('chrome').map((d) => ({ id: d.id, alertId: d.alert_id, status: d.status, notificationId: d.notification_id, title: d.title, message: d.message })) });
  });
  app.post('/api/outbox/:id/claim', (req, res) => {
    if (!ID.test(req.params.id)) return res.status(400).json({ error: 'Invalid delivery id' });
    if (!store.claimDelivery(req.params.id)) return res.status(409).json({ error: 'Delivery is not pending (already claimed or finished)' });
    const d = store.getDelivery(req.params.id);
    const a = store.getAlert(d.alert_id);
    res.json({ claimed: true, id: d.id, alertId: a.id, notificationId: d.notification_id, title: a.title, message: a.message });
  });
  app.post('/api/outbox/:id/ack', (req, res) => {
    if (!ID.test(req.params.id)) return res.status(400).json({ error: 'Invalid delivery id' });
    if (!validateAck(req.body ?? {})) return res.status(400).json({ error: 'status must be accepted, failed or uncertain' });
    if (!store.ackDelivery(req.params.id, req.body.status, req.body.error)) return res.status(409).json({ error: 'Delivery is not in dispatching state' });
    res.json({ ok: true });
  });

  const validateReview = ajv.compile({ type: 'object', additionalProperties: false, required: ['action'],
    properties: { action: { enum: ['dismiss', 'requeue'] }, note: { type: 'string', maxLength: 500 } } });
  app.get('/api/review', (req, res) => res.json({ incidents: store.reviewQueue().map((i) => ({ id: i.id, type: i.type, title: i.title, revision: i.material_revision,
    reasonCodes: i.verdict?.reasonCodes ?? [], sourceUrls: i.verdict?.sourceUrls ?? [], updatedAt: i.updated_at })) }));
  app.post('/api/review/:id', (req, res) => {
    if (!ID.test(req.params.id)) return res.status(400).json({ error: 'Invalid incident id' });
    if (!validateReview(req.body ?? {})) return res.status(400).json({ error: 'action must be dismiss or requeue; note up to 500 characters' });
    const out = store.reviewIncident(req.params.id, req.body.action, { note: req.body.note });
    if (!out) return res.status(409).json({ error: 'Incident is not awaiting review' });
    res.json({ ...out, history: store.reviewHistory(req.params.id) });
  });

  app.get('/api/settings', (req, res) => res.json({ settings: store.getSettings(), providers: providerStatus(config), defaultLlmProvider: config.defaultLlmProvider }));
  app.patch('/api/settings', (req, res) => {
    const patch = req.body ?? {};
    if (!validateSettings(patch)) return res.status(400).json({ error: `Invalid settings: ${ajv.errorsText(validateSettings.errors)}` });
    if (patch.llmProvider && !config.mockMode && !providerStatus(config).find((p) => p.id === patch.llmProvider)?.configured) {
      return res.status(400).json({ error: `Provider ${patch.llmProvider} has no API key/model configured in backend/.env` });
    }
    res.json({ settings: store.patchSettings(patch) });
  });

  app.use((req, res) => res.status(404).json({ error: 'Not found' }));
  // Never leak stack traces or provider exceptions.
  app.use((err, req, res, _next) => res.status(err?.status === 400 || err?.type === 'entity.parse.failed' ? 400 : 500).json({ error: err?.type === 'entity.parse.failed' ? 'Malformed JSON body' : 'Internal error' }));
  return app;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const config = loadConfig();
  if (config.pairingToken.length < 24) {
    console.error('LOCAL_PAIRING_TOKEN is missing or shorter than 24 characters. Generate one with `npm run token` and put it in backend/.env.');
    process.exit(1);
  }
  const store = openStore(config.dbPath);
  const recovered = store.recoverAfterRestart();
  if (recovered.length) console.log(`Recovered ${recovered.length} abandoned run(s); pending candidates retained.`);
  const runner = createRunner({ store, config, deps: defaultDeps(config, store) });
  createApp({ store, config, runner }).listen(config.port, config.host, () => {
    console.log(`Cybersecurity agent backend (${config.mode} mode) on http://${config.host}:${config.port}`);
    if (!config.extensionOrigin) console.log('EXTENSION_ORIGIN is not set: the Chrome extension will be rejected until you configure it.');
  });
}

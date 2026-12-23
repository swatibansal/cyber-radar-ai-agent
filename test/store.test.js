import { test } from 'node:test';
import assert from 'node:assert/strict';
import { upsertRecord } from '../extension/core/sources/ingest.js';
import { NOW, makeEnv, memStore, openDb } from './helpers.js';
import { openStore } from '../extension/core/store.js';

const alert = (incidentId, revision = 1) => ({ incidentId, revision, mode: 'mock', title: 't', message: 'm', details: {} });
const opts = { authority: 'government', now: NOW, audiences: ['consumer'], freshnessDays: 7, mode: 'mock' };
const kevRec = (extra = {}) => ({ sourceId: 'cisa-kev', sourceRecordId: 'CVE-2099-7001', title: 'X', publishedAt: '2026-12-20T00:00:00Z', type: 'vulnerability',
  aliases: ['CVE-2099-7001'], affected: { products: ['Browser'], audience: ['consumer'] },
  facts: { exploitation: { status: 'confirmed' }, consequence: { severe: true }, mitigation: { text: 'Update.' } }, ...extra });

test('state survives a restart via exported bytes, and migrations are idempotent', async () => {
  const s1 = await memStore();
  s1.patchSettings({ notifications: 'off' });
  const v = s1.schemaVersion();
  const bytes = s1.exportBytes();
  s1.close();
  const s2 = await memStore(bytes);
  assert.equal(s2.schemaVersion(), v);
  assert.equal(s2.getSettings().notifications, 'off');
});

test('every committed transaction triggers persistence', async () => {
  let commits = 0;
  const s = await memStore(null, { onCommit: () => commits++ });
  const before = commits;
  s.patchSettings({ notifications: 'off' });
  assert.ok(commits > before);
  const mid = commits;
  assert.throws(() => s.tx(() => { s.db.prepare("INSERT INTO settings (key, value) VALUES ('x', '1')").run(); throw new Error('boom'); }));
  assert.equal(commits, mid, 'rolled-back transaction does not persist');
});

test('a schema-1 database is upgraded in place without losing state', async () => {
  const s1 = await memStore();
  s1.patchSettings({ notifications: 'off' });
  s1.db.exec('DROP TABLE review_actions; DELETE FROM schema_migrations WHERE version = 2;'); // simulate an older install
  const bytes = s1.exportBytes();
  const s2 = await memStore(bytes);
  assert.equal(s2.schemaVersion(), 2);
  assert.equal(s2.getSettings().notifications, 'off');
  assert.deepEqual(s2.reviewQueue(), []);
});

test('corrupted database fails closed', async () => {
  const garbage = new TextEncoder().encode('this is not a sqlite database at all, just garbage bytes'.repeat(100));
  await assert.rejects(async () => openStore(await openDb(garbage)));
});

test('transactions roll back on error', async () => {
  const s = await memStore();
  assert.throws(() => s.tx(() => { s.patchSettingsRaw?.(); s.db.prepare("INSERT INTO settings (key, value) VALUES ('k', '1')").run(); throw new Error('boom'); }));
  assert.equal(s.db.prepare("SELECT COUNT(*) n FROM settings WHERE key = 'k'").get().n, 0);
});

test('leases expire and can then be taken over', async () => {
  const s = await memStore();
  assert.ok(s.acquireLease('run', 'a', 1000, NOW));
  assert.equal(s.acquireLease('run', 'b', 1000, NOW), false);
  assert.ok(s.acquireLease('run', 'b', 1000, new Date(NOW.getTime() + 2000)));
});

test('outbox: unique delivery key and atomic claim', async () => {
  const s = await memStore();
  s.createIncident({ id: 'CVE-2099-1', type: 'vulnerability', title: 't', state: 'eligible', fingerprint: 'f', latestSourceAt: null, now: NOW.toISOString() });
  const { deliveryId } = s.insertAlertWithDelivery({ alert: alert('CVE-2099-1'), channel: 'chrome', subscriptionId: 'local', now: NOW.toISOString() });
  assert.throws(() => s.insertAlertWithDelivery({ alert: alert('CVE-2099-1'), channel: 'chrome', subscriptionId: 'local', now: NOW.toISOString() }), /UNIQUE/);
  assert.equal(s.claimDelivery(deliveryId), true);
  assert.equal(s.claimDelivery(deliveryId), false);
  assert.equal(s.ackDelivery(deliveryId, 'uncertain', 'worker restarted'), true);
  assert.equal(s.ackDelivery(deliveryId, 'accepted'), false);
  assert.equal(s.getAlert(s.listAlerts()[0].id).delivery_status, 'uncertain');
});

test('restart recovery fails abandoned runs and keeps pending candidates', async () => {
  const env = await makeEnv({ scenario: 'critical' });
  env.store.createRun({ trigger: 'manual', mode: 'mock', now: NOW });
  env.store.acquireLease('run', 'dead-process', 60_000, NOW);
  const recovered = env.store.recoverAfterRestart(NOW);
  assert.equal(recovered.length, 1);
  assert.equal(env.store.activeRun(), null);
  const { run } = await env.run();
  assert.equal(run.status, 'completed');
});

test('backup and restore produce an equivalent database', async () => {
  const s = await memStore();
  s.patchSettings({ audiences: ['consumer', 'cloud'] });
  const restored = await memStore(s.exportBytes());
  assert.deepEqual(restored.getSettings().audiences, ['consumer', 'cloud']);
});

test('cross-source aliases merge into one incident; joint releases are not new incidents', async () => {
  const s = await memStore();
  s.tx(() => upsertRecord(s, kevRec(), opts));
  s.tx(() => upsertRecord(s, { sourceId: 'github', sourceRecordId: 'GHSA-x', title: 'G', publishedAt: '2026-12-20T00:00:00Z', type: 'vulnerability', aliases: ['GHSA-X', 'CVE-2099-7001'] }, { ...opts, authority: 'vendor' }));
  assert.equal(s.db.prepare('SELECT COUNT(*) n FROM incidents').get().n, 1);
  assert.equal(s.findIncidentByAliases(['GHSA-X']), 'CVE-2099-7001');
  const again = s.tx(() => upsertRecord(s, kevRec(), opts));
  assert.equal(again.inserted, false);
});

test('material escalation creates a new revision; cosmetic edits do not', async () => {
  const s = await memStore();
  s.tx(() => upsertRecord(s, kevRec(), opts));
  s.updateIncident('CVE-2099-7001', { state: 'queued' });
  const cosmetic = s.tx(() => upsertRecord(s, kevRec({ title: 'Reworded' }), opts));
  assert.equal(cosmetic.changed, false);
  assert.equal(s.getIncident('CVE-2099-7001').material_revision, 1);
  const escalated = s.tx(() => upsertRecord(s, kevRec({ affected: { products: ['Browser', 'Phone'], audience: ['consumer'] } }), opts));
  assert.equal(escalated.revision, 2);
  assert.equal(s.getIncident('CVE-2099-7001').state, 'pending');
});

test('withdrawal cancels undelivered alerts and queues a labelled correction for delivered ones', async () => {
  const s = await memStore();
  s.tx(() => upsertRecord(s, kevRec(), opts));
  const { deliveryId } = s.insertAlertWithDelivery({ alert: alert('CVE-2099-7001'), channel: 'chrome', subscriptionId: 'local-installation', now: NOW.toISOString() });
  s.claimDelivery(deliveryId); s.ackDelivery(deliveryId, 'accepted');
  s.updateIncident('CVE-2099-7001', { state: 'queued' });
  s.tx(() => upsertRecord(s, kevRec({ withdrawn: true }), opts));
  const alerts = s.listAlerts();
  assert.equal(s.getIncident('CVE-2099-7001').state, 'withdrawn');
  assert.ok(alerts.find((a) => a.kind === 'alert').corrected_at);
  const correction = alerts.find((a) => a.kind === 'correction');
  assert.match(correction.title, /CORRECTION/);
  assert.equal(correction.delivery_status, 'pending');
});

test('trace pruning never removes alerts or dedup keys', async () => {
  const env = await makeEnv({ scenario: 'critical' });
  await env.run();
  env.store.pruneTraces({ keepRuns: 0, keepDays: 0, now: new Date(NOW.getTime() + 86400_000) });
  assert.equal(env.store.db.prepare('SELECT COUNT(*) n FROM trace_events').get().n, 0);
  assert.equal(env.store.listAlerts().length, 1);
  await env.run();
  assert.equal(env.store.listAlerts().length, 1);
});

test('settings can be reset to null', async () => {
  const s = await memStore();
  s.patchSettings({ llmProvider: 'google' });
  s.patchSettings({ llmProvider: null });
  assert.equal(s.getSettings().llmProvider, null);
});

test('record retention drops old raw records of settled incidents but keeps the newest per source, dedup keys and alerted evidence', async () => {
  const s = await memStore();
  s.tx(() => upsertRecord(s, kevRec(), opts));
  s.tx(() => upsertRecord(s, { ...kevRec(), title: 'Updated statement' }, opts)); // a later revision of the same record
  s.tx(() => upsertRecord(s, { ...kevRec(), sourceRecordId: 'CVE-2099-7002', aliases: ['CVE-2099-7002'] }, opts));
  s.updateIncident('CVE-2099-7001', { state: 'informational' });
  s.updateIncident('CVE-2099-7002', { state: 'queued' });
  const removed = s.pruneRecords({ keepDays: 1, now: new Date(NOW.getTime() + 3 * 86400_000) });
  assert.equal(removed, 1);
  assert.equal(s.db.prepare("SELECT COUNT(*) n FROM source_records WHERE incident_id = 'CVE-2099-7001'").get().n, 1);
  assert.equal(s.findIncidentByAliases(['CVE-2099-7001']), 'CVE-2099-7001');
  assert.equal(s.incidentRecords('CVE-2099-7002').length, 1);
});

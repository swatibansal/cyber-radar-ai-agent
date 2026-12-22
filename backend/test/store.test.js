import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { openStore } from '../src/store.js';
import { upsertRecord } from '../src/sources/ingest.js';
import { NOW, makeEnv } from './helpers.js';

const tmp = () => mkdtempSync(path.join(tmpdir(), 'csa-store-'));
const alert = (incidentId, revision = 1) => ({ incidentId, revision, mode: 'mock', title: 't', message: 'm', details: {} });
const opts = { authority: 'government', now: NOW, audiences: ['consumer'], freshnessDays: 7, mode: 'mock' };
const kevRec = (extra = {}) => ({ sourceId: 'cisa-kev', sourceRecordId: 'CVE-2099-7001', title: 'X', publishedAt: '2026-12-20T00:00:00Z', type: 'vulnerability',
  aliases: ['CVE-2099-7001'], affected: { products: ['Browser'], audience: ['consumer'] },
  facts: { exploitation: { status: 'confirmed' }, consequence: { severe: true }, mitigation: { text: 'Update.' } }, ...extra });

test('migrations are idempotent across restarts and state persists', () => {
  const file = path.join(tmp(), 'a.db');
  const s1 = openStore(file);
  s1.patchSettings({ notifications: 'off' });
  const v = s1.schemaVersion();
  s1.close();
  const s2 = openStore(file);
  assert.equal(s2.schemaVersion(), v);
  assert.equal(s2.getSettings().notifications, 'off');
  s2.close();
});

test('a schema-1 database is upgraded in place without losing state', () => {
  const file = path.join(tmp(), 'v1.db');
  const s1 = openStore(file);
  s1.patchSettings({ notifications: 'off' });
  s1.db.exec('DROP TABLE review_actions; DELETE FROM schema_migrations WHERE version = 2;'); // simulate an older install
  s1.close();
  const s2 = openStore(file);
  assert.equal(s2.schemaVersion(), 2);
  assert.equal(s2.getSettings().notifications, 'off');
  assert.deepEqual(s2.reviewQueue(), []);
  s2.close();
});

test('corrupted database fails closed', () => {
  const file = path.join(tmp(), 'bad.db');
  writeFileSync(file, 'this is not a sqlite database at all, just garbage bytes'.repeat(100));
  assert.throws(() => openStore(file));
});

test('transactions roll back on error', () => {
  const s = openStore(':memory:');
  assert.throws(() => s.tx(() => { s.patchSettingsRaw?.(); s.db.prepare("INSERT INTO settings (key, value) VALUES ('k', '1')").run(); throw new Error('boom'); }));
  assert.equal(s.db.prepare("SELECT COUNT(*) n FROM settings WHERE key = 'k'").get().n, 0);
});

test('leases expire and can then be taken over', () => {
  const s = openStore(':memory:');
  assert.ok(s.acquireLease('run', 'a', 1000, NOW));
  assert.equal(s.acquireLease('run', 'b', 1000, NOW), false);
  assert.ok(s.acquireLease('run', 'b', 1000, new Date(NOW.getTime() + 2000)));
});

test('outbox: unique delivery key and atomic claim', () => {
  const s = openStore(':memory:');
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
  const env = makeEnv({ scenario: 'critical' });
  env.store.createRun({ trigger: 'manual', mode: 'mock', now: NOW });
  env.store.acquireLease('run', 'dead-process', 60_000, NOW);
  const recovered = env.store.recoverAfterRestart(NOW);
  assert.equal(recovered.length, 1);
  assert.equal(env.store.activeRun(), null);
  const { run } = await env.run();
  assert.equal(run.status, 'completed');
});

test('backup and restore produce an equivalent database', () => {
  const dir = tmp();
  const s = openStore(path.join(dir, 'live.db'));
  s.patchSettings({ audiences: ['consumer', 'cloud'] });
  s.backup(path.join(dir, 'backup.db'));
  s.close();
  const restored = openStore(path.join(dir, 'backup.db'));
  assert.deepEqual(restored.getSettings().audiences, ['consumer', 'cloud']);
});

test('cross-source aliases merge into one incident; joint releases are not new incidents', () => {
  const s = openStore(':memory:');
  s.tx(() => upsertRecord(s, kevRec(), opts));
  s.tx(() => upsertRecord(s, { sourceId: 'github', sourceRecordId: 'GHSA-x', title: 'G', publishedAt: '2026-12-20T00:00:00Z', type: 'vulnerability', aliases: ['GHSA-X', 'CVE-2099-7001'] }, { ...opts, authority: 'vendor' }));
  assert.equal(s.db.prepare('SELECT COUNT(*) n FROM incidents').get().n, 1);
  assert.equal(s.findIncidentByAliases(['GHSA-X']), 'CVE-2099-7001');
  const again = s.tx(() => upsertRecord(s, kevRec(), opts));
  assert.equal(again.inserted, false);
});

test('material escalation creates a new revision; cosmetic edits do not', () => {
  const s = openStore(':memory:');
  s.tx(() => upsertRecord(s, kevRec(), opts));
  s.updateIncident('CVE-2099-7001', { state: 'queued' });
  const cosmetic = s.tx(() => upsertRecord(s, kevRec({ title: 'Reworded' }), opts));
  assert.equal(cosmetic.changed, false);
  assert.equal(s.getIncident('CVE-2099-7001').material_revision, 1);
  const escalated = s.tx(() => upsertRecord(s, kevRec({ affected: { products: ['Browser', 'Phone'], audience: ['consumer'] } }), opts));
  assert.equal(escalated.revision, 2);
  assert.equal(s.getIncident('CVE-2099-7001').state, 'pending');
});

test('withdrawal cancels undelivered alerts and queues a labelled correction for delivered ones', () => {
  const s = openStore(':memory:');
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
  const env = makeEnv({ scenario: 'critical' });
  await env.run();
  env.store.pruneTraces({ keepRuns: 0, keepDays: 0, now: new Date(NOW.getTime() + 86400_000) });
  assert.equal(env.store.db.prepare('SELECT COUNT(*) n FROM trace_events').get().n, 0);
  assert.equal(env.store.listAlerts().length, 1);
  await env.run();
  assert.equal(env.store.listAlerts().length, 1);
});

test('settings can be reset to null', () => {
  const s = openStore(':memory:');
  s.patchSettings({ llmProvider: 'google' });
  s.patchSettings({ llmProvider: null });
  assert.equal(s.getSettings().llmProvider, null);
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, materialFingerprint, isScreenedOut } from '../extension/core/policy.js';
import { makeRecord } from '../extension/core/sources/record.js';
import { extractFacts, exploitedCves, classifyCategories } from '../extension/core/evidence.js';
import { NOW } from './helpers.js';

const rec = (r, authority = 'government') => makeRecord({ sourceId: 'cisa-kev', sourceRecordId: 'x', title: 't', publishedAt: '2026-12-20T00:00:00Z', ...r }, { authority, retrievedAt: NOW });
const kev = ({ facts = {}, ...extra } = {}) => rec({ type: 'vulnerability', affected: { products: ['Browser'], audience: ['consumer'] }, ...extra,
  facts: { exploitation: { status: 'confirmed' }, urgency: { urgent: true }, mitigation: { text: 'Update now.' }, ...facts } });
const opts = { now: NOW };

test('ACTIVE_EXPLOIT needs exploitation plus CVSS>=9 or documented severe consequences', () => {
  const nvd = rec({ sourceId: 'nist-nvd', type: 'vulnerability', severity: { cvss: 9.8 } }, 'enrichment');
  assert.equal(evaluate([kev(), nvd], opts).path, 'ACTIVE_EXPLOIT');
  assert.equal(evaluate([kev({ facts: { consequence: { severe: true } } })], opts).decision, 'eligible');
  const noSeverity = evaluate([kev()], opts);
  assert.equal(noSeverity.decision, 'high');
  assert.ok(noSeverity.reasonCodes.includes('SEVERITY_NOT_ESTABLISHED'));
});

test('NVD alone is enrichment, never exploitation evidence', () => {
  const v = evaluate([rec({ sourceId: 'nist-nvd', type: 'vulnerability', severity: { cvss: 10 } }, 'enrichment')], opts);
  assert.equal(v.decision, 'informational');
  assert.ok(isScreenedOut(v));
});

test('missing mitigation or audience leads to needs_review; unselected audience to high', () => {
  assert.ok(evaluate([kev({ facts: { consequence: { severe: true }, mitigation: null } })], opts).reasonCodes.includes('MITIGATION_MISSING'));
  assert.equal(evaluate([kev({ affected: { products: [], audience: [] }, facts: { consequence: { severe: true } } })], opts).decision, 'needs_review');
  const ent = evaluate([kev({ affected: { products: ['Server'], audience: ['enterprise'] }, facts: { consequence: { severe: true } } })], opts);
  assert.equal(ent.decision, 'high');
  assert.equal(evaluate([kev({ affected: { products: ['Server'], audience: ['enterprise'] }, facts: { consequence: { severe: true } } })], { ...opts, audiences: ['consumer', 'enterprise'] }).decision, 'eligible');
});

test('stale evidence is informational; withdrawal wins; conflicting exploitation claims need review', () => {
  assert.ok(evaluate([kev({ publishedAt: '2026-11-01T00:00:00Z', facts: { consequence: { severe: true } } })], opts).reasonCodes.includes('STALE'));
  assert.equal(evaluate([kev({ withdrawn: true })], opts).decision, 'withdrawn');
  const denied = rec({ sourceId: 'apple', sourceRecordId: 'y', type: 'vulnerability', facts: { exploitation: { status: 'denied' } } }, 'vendor');
  assert.equal(evaluate([kev({ facts: { consequence: { severe: true } } }), denied], opts).decision, 'needs_review');
});

test('URGENT_VENDOR_PATCH requires vendor critical AND explicit urgency', () => {
  const base = { sourceId: 'google-chrome', type: 'vulnerability', severity: { vendorLabel: 'critical' }, affected: { products: ['Chrome'], audience: ['consumer'] }, facts: { mitigation: { text: 'Update Chrome.' } } };
  const routine = evaluate([rec(base, 'vendor')], opts);
  assert.equal(routine.decision, 'high');
  assert.ok(isScreenedOut(routine));
  assert.equal(evaluate([rec({ ...base, facts: { ...base.facts, urgency: { urgent: true } } }, 'vendor')], opts).path, 'URGENT_VENDOR_PATCH');
});

test('campaign, crypto and cryptography paths', () => {
  const campaign = { sourceId: 'fbi-ic3', type: 'campaign', categories: ['sim-swap'], affected: { audience: ['consumer'] },
    facts: { campaign: { confirmed: true }, consequence: { severe: true }, mitigation: { text: 'Add a carrier PIN.' } } };
  assert.equal(evaluate([rec(campaign)], opts).path, 'CONFIRMED_CAMPAIGN');
  assert.equal(evaluate([rec({ ...campaign, categories: ['crypto'] })], opts).path, 'CRYPTO_CRITICAL');
  assert.equal(evaluate([rec({ ...campaign, categories: ['sanctions'] })], opts).decision, 'informational');
  assert.equal(evaluate([rec({ ...campaign, facts: { ...campaign.facts, consequence: { severe: false } } })], opts).decision, 'high');
  const pqc = { sourceId: 'nist-pqc', type: 'cryptography', categories: ['cryptography'], affected: { audience: ['consumer'] } };
  assert.equal(evaluate([rec(pqc)], opts).decision, 'informational');
  assert.equal(evaluate([rec({ ...pqc, facts: { cryptoCompromise: { confirmed: true }, mitigation: { text: 'Rotate keys.' } } })], opts).path, 'CRYPTOGRAPHY_CRITICAL');
});

test('material fingerprint ignores cosmetic edits but tracks escalation', () => {
  const a = kev();
  assert.equal(materialFingerprint([a]), materialFingerprint([kev({ title: 'Reworded title', excerpt: 'new words' })]));
  assert.notEqual(materialFingerprint([a]), materialFingerprint([kev({ affected: { products: ['Browser', 'Mobile app'], audience: ['consumer'] } })]));
});

test('evidence extraction handles negation and vendor-specific phrases', () => {
  assert.equal(extractFacts('CISA is not aware of active exploitation of this issue.', 'cisa-advisories').exploitation.status, 'denied');
  assert.equal(extractFacts('This flaw is being actively exploited.', 'cisa-advisories').exploitation.status, 'confirmed');
  assert.equal(extractFacts('Apple is aware of a report that this issue may have been exploited.', 'cisa-advisories').exploitation.status, 'unknown');
  assert.equal(extractFacts('Apple is aware of a report that this issue may have been exploited.', 'apple').exploitation.status, 'confirmed');
  assert.deepEqual(exploitedCves('Fixes CVE-2099-0001. Google is aware that an exploit for CVE-2099-0002 exists in the wild.', 'google-chrome'), ['CVE-2099-0002']);
  assert.ok(extractFacts('The FBI recommends the public verify callers.', 'fbi-ic3').mitigation);
  assert.ok(classifyCategories('SIM swap and deepfake voice').includes('sim-swap'));
});

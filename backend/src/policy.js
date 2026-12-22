// Independent, versioned critical-alert policy (CLAUDE.md §7.3).
// Pure functions over normalized evidence records: no I/O, no LLM input.
// The model can *ask* for a notification; only this code decides eligibility.
import { createHash } from 'node:crypto';

export const POLICY_VERSION = 'policy-2026-12-21.1';

const SUPPORTED_CAMPAIGN_CATEGORIES = new Set(['phishing', 'ai-impersonation', 'impersonation', 'account-takeover', 'fraud', 'identity-theft',
  'sim-swap', 'mobile', 'ransomware', 'malware', 'breach', 'supply-chain', 'crypto', 'ai-security']);

const DAY = 86400_000;
const latest = (r) => Math.max(Date.parse(r.updatedAt || 0) || 0, Date.parse(r.publishedAt || 0) || 0);

function verdict(decision, reasonCodes, extra = {}) {
  return { decision, path: null, reasonCodes, policyVersion: POLICY_VERSION, ...extra };
}

// Summarize what the evidence says, with provenance, independent of decision.
export function summarizeEvidence(records) {
  const authoritative = records.filter((r) => r.authority !== 'enrichment');
  const cvssRec = records.filter((r) => r.severity.cvss != null).sort((a, b) => b.severity.cvss - a.severity.cvss)[0];
  const exploited = authoritative.find((r) => r.exploitation.status === 'confirmed');
  return {
    authoritative,
    cvss: cvssRec ? { score: cvssRec.severity.cvss, vector: cvssRec.severity.vector, source: cvssRec.sourceId } : null,
    exploited,
    exploitationStatus: exploited ? 'confirmed' : authoritative.some((r) => r.exploitation.status === 'reported') ? 'reported' : 'unknown',
    denied: authoritative.find((r) => r.exploitation.status === 'denied'),
    campaign: authoritative.find((r) => r.campaign.confirmed),
    urgent: authoritative.find((r) => r.urgency.urgent),
    severe: records.find((r) => r.consequence.severe),
    vendorCritical: authoritative.find((r) => r.severity.vendorLabel === 'critical'),
    mitigation: authoritative.find((r) => r.mitigation?.text)?.mitigation ?? null,
    products: [...new Set(records.flatMap((r) => r.affected.products))].slice(0, 6),
    audience: [...new Set(records.flatMap((r) => r.affected.audience))],
    categories: [...new Set(records.flatMap((r) => r.categories))],
    cryptoCompromise: authoritative.find((r) => r.cryptoCompromise.confirmed),
    sourceUrls: [...new Set(records.map((r) => r.canonicalUrl).filter(Boolean))].slice(0, 6),
    sourceIds: [...new Set(records.map((r) => r.sourceId))],
    freshestMs: authoritative.length ? Math.max(...authoritative.map(latest)) : 0,
  };
}

export function evaluate(records, { now = new Date(), audiences = ['consumer'], freshnessDays = 7 } = {}) {
  if (!records.length) return verdict('needs_review', ['NO_EVIDENCE']);
  const e = summarizeEvidence(records);
  const base = {
    cvss: e.cvss, exploitationStatus: e.exploitationStatus, affectedAudience: e.audience, affectedProducts: e.products,
    mitigation: e.mitigation?.text ?? null, sourceUrls: e.sourceUrls, sourceIds: e.sourceIds, categories: e.categories,
  };
  const v = (decision, codes, path = null) => ({ ...verdict(decision, codes), path, ...base });

  if (e.authoritative.some((r) => r.withdrawn)) return v('withdrawn', ['WITHDRAWN_BY_SOURCE']);
  if (!e.authoritative.length) return v('informational', ['ENRICHMENT_ONLY']);
  if (e.authoritative.every((r) => r.informationalOnly)) return v('informational', ['NOTICE_COVERED_BY_PRIMARY_SOURCE']);
  if (now.getTime() - e.freshestMs > freshnessDays * DAY) return v('informational', ['STALE']);
  if (e.exploited && e.denied) return v('needs_review', ['CONFLICTING_EXPLOITATION_CLAIMS']);

  const type = records[0].type;
  const codes = [];
  let path = null;

  if (type === 'cryptography') {
    if (e.cryptoCompromise) { path = 'CRYPTOGRAPHY_CRITICAL'; codes.push('CRYPTOGRAPHIC_COMPROMISE_CONFIRMED'); }
    else return v('informational', ['ROUTINE_CRYPTOGRAPHY_UPDATE']);
  } else if (e.exploited) {
    codes.push(e.exploited.sourceId === 'cisa-kev' ? 'KEV_LISTED' : 'OFFICIAL_EXPLOITATION_CONFIRMED');
    const severe = (e.cvss && e.cvss.score >= 9) || e.severe;
    if (!severe) return v('high', [...codes, 'SEVERITY_NOT_ESTABLISHED']);
    codes.push(e.cvss?.score >= 9 ? 'CVSS_GE_9' : 'SEVERE_CONSEQUENCE_DOCUMENTED');
    path = 'ACTIVE_EXPLOIT';
  } else if (e.campaign) {
    const supported = e.categories.some((c) => SUPPORTED_CAMPAIGN_CATEGORIES.has(c));
    if (!supported) return v('informational', ['CAMPAIGN_CATEGORY_NOT_SUPPORTED']);
    if (!e.severe && !e.urgent) return v('high', ['CAMPAIGN_CONFIRMED', 'SEVERITY_NOT_ESTABLISHED']);
    const crypto = e.categories.includes('crypto');
    path = crypto ? 'CRYPTO_CRITICAL' : 'CONFIRMED_CAMPAIGN';
    codes.push('OFFICIAL_CAMPAIGN_CONFIRMED');
  } else if (e.authoritative.some((r) => r.authority === 'vendor') && ((e.cvss && e.cvss.score >= 9) || e.vendorCritical)) {
    if (!e.urgent) return v('high', ['VENDOR_CRITICAL_NOT_URGENT']);
    path = 'URGENT_VENDOR_PATCH';
    codes.push('VENDOR_CRITICAL', 'VENDOR_URGENT_ACTION');
  } else {
    const high = (e.cvss && e.cvss.score >= 7) || e.exploitationStatus === 'reported';
    return v(high ? 'high' : 'informational', ['NO_CRITICAL_PATH']);
  }

  // Requirements shared by every path.
  if (!e.products.length && !e.audience.length) return v('needs_review', [...codes, 'AUDIENCE_UNKNOWN'], path);
  if (!e.mitigation) return v('needs_review', [...codes, 'MITIGATION_MISSING'], path);
  if (!e.audience.some((a) => audiences.includes(a))) return v('high', [...codes, 'AUDIENCE_NOT_SELECTED'], path);
  return v('eligible', [path, ...codes, 'MITIGATION_AVAILABLE', 'AUDIENCE_RELEVANT'], path);
}

// Decisions that the deterministic pre-screen may settle without the LLM.
// Only clearly non-actionable records are screened; anything that could be
// critical, needs review, or is a borderline 'high' goes to the agent.
const SCREENABLE = new Set(['ENRICHMENT_ONLY', 'NOTICE_COVERED_BY_PRIMARY_SOURCE', 'STALE', 'NO_CRITICAL_PATH',
  'ROUTINE_CRYPTOGRAPHY_UPDATE', 'CAMPAIGN_CATEGORY_NOT_SUPPORTED', 'VENDOR_CRITICAL_NOT_URGENT']);
export function isScreenedOut(v) {
  return ['informational', 'high'].includes(v.decision) && v.reasonCodes.some((c) => SCREENABLE.has(c));
}

// Material revision fingerprint: changes only for escalations that matter
// (exploitation, urgency, affected products, mitigation, withdrawal), never
// for cosmetic edits to titles or text.
export function materialFingerprint(records) {
  const e = summarizeEvidence(records);
  const material = {
    exploited: Boolean(e.exploited), campaign: Boolean(e.campaign), urgent: Boolean(e.urgent),
    critical: Boolean((e.cvss && e.cvss.score >= 9) || e.vendorCritical), mitigation: Boolean(e.mitigation),
    products: [...e.products].sort(), withdrawn: records.some((r) => r.withdrawn && r.authority !== 'enrichment'),
    cryptoCompromise: Boolean(e.cryptoCompromise),
  };
  return createHash('sha256').update(JSON.stringify(material)).digest('hex').slice(0, 16);
}

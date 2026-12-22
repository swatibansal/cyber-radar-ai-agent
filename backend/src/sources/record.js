// The normalized ingestion contract. Every adapter emits records through
// makeRecord so the policy sees one shape regardless of source format.
import { createHash } from 'node:crypto';

const TYPES = new Set(['vulnerability', 'campaign', 'breach', 'crypto', 'cryptography']);
const cut = (s, n) => (s == null ? null : String(s).replace(/\s+/g, ' ').trim().slice(0, n) || null);
const iso = (d) => {
  if (!d) return null;
  const t = new Date(d);
  return Number.isNaN(t.getTime()) ? null : t.toISOString();
};

export function makeRecord(r, { authority, retrievedAt }) {
  if (!r.sourceId || !r.sourceRecordId || !r.title) throw new Error('record requires sourceId, sourceRecordId and title');
  const type = TYPES.has(r.type) ? r.type : 'campaign';
  const facts = r.facts || {};
  const rec = {
    sourceId: r.sourceId,
    sourceRecordId: cut(r.sourceRecordId, 200),
    canonicalUrl: r.canonicalUrl || null,
    title: cut(r.title, 300),
    publishedAt: iso(r.publishedAt),
    updatedAt: iso(r.updatedAt) || iso(r.publishedAt),
    eventAt: iso(r.eventAt),
    retrievedAt: iso(retrievedAt) || new Date().toISOString(),
    type,
    authority, // 'government' | 'vendor' | 'enrichment'
    categories: [...new Set(r.categories || [])].slice(0, 12),
    aliases: [...new Set((r.aliases || []).map((a) => String(a).toUpperCase()))].slice(0, 20),
    affected: {
      products: (r.affected?.products || []).map((p) => cut(p, 120)).filter(Boolean).slice(0, 10),
      audience: [...new Set(r.affected?.audience || [])],
    },
    severity: {
      cvss: Number.isFinite(r.severity?.cvss) ? r.severity.cvss : null,
      vector: r.severity?.vector || null,
      vendorLabel: r.severity?.vendorLabel ? String(r.severity.vendorLabel).toLowerCase() : null,
      provenance: r.severity?.provenance || null,
    },
    exploitation: facts.exploitation || { status: 'unknown', phrase: null },
    urgency: facts.urgency || { urgent: false, phrase: null },
    consequence: facts.consequence || { severe: false, phrase: null },
    campaign: facts.campaign || { confirmed: false, phrase: null },
    mitigation: facts.mitigation ? { text: cut(facts.mitigation.text, 300), provenance: facts.mitigation.provenance || r.sourceId } : null,
    cryptoCompromise: facts.cryptoCompromise || { confirmed: false, phrase: null },
    informationalOnly: Boolean(r.informationalOnly),
    withdrawn: Boolean(r.withdrawn),
    excerpt: cut(r.excerpt, 500),
  };
  const { retrievedAt: _r, ...material } = rec;
  rec.evidenceHash = createHash('sha256').update(JSON.stringify(material)).digest('hex').slice(0, 32);
  return rec;
}

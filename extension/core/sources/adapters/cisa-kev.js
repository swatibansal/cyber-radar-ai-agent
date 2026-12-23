// CISA Known Exploited Vulnerabilities catalog (official JSON feed).
// Each KEV entry is government confirmation of active exploitation.
import { parseJson, parseDate, inWindow } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark } from '../common.js';
import { extractFacts, classifyAudience, classifyCategories, isCveId } from '../../evidence.js';

const URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const HOSTS = ['www.cisa.gov'];

export default {
  id: 'cisa-kev',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http, state = {} }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 8_000_000, signal, accept: 'application/json',
      etag: cursor ? state.etag : null, lastModified: cursor ? state.lastModified : null });
    if (res.notModified) {
      // A 304 is only meaningful against state we already stored.
      if (!cursor) throw new SourceError('SOURCE_UNAVAILABLE', 'cisa-kev: 304 without a cached snapshot');
      return { records: [], nextCursor: cursor, complete: true, notModified: true };
    }
    const data = parseJson(res.text, 'cisa-kev');
    if (!Array.isArray(data.vulnerabilities)) throw new SourceError('PARSER_CHANGED', 'cisa-kev: missing vulnerabilities array');

    const records = [];
    for (const v of data.vulnerabilities) {
      const cve = String(v.cveID || '').trim();
      if (!isCveId(cve)) continue;
      const publishedAt = parseDate(v.dateAdded);
      if (!inWindow(publishedAt, since)) continue;
      const product = `${v.vendorProject ?? ''} ${v.product ?? ''}`.trim();
      const text = `${v.vulnerabilityName ?? ''}. ${v.shortDescription ?? ''}`;
      const facts = extractFacts(text, 'cisa-kev');
      const ransomware = String(v.knownRansomwareCampaignUse).toLowerCase() === 'known';
      records.push({
        sourceId: 'cisa-kev',
        sourceRecordId: cve,
        canonicalUrl: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${cve}`,
        title: `${product}: ${v.vulnerabilityName ?? cve}`,
        publishedAt,
        type: 'vulnerability',
        aliases: [cve],
        categories: [...new Set([...classifyCategories(text), ...(ransomware ? ['ransomware'] : [])])],
        affected: { products: [product], audience: classifyAudience(product, []).length ? classifyAudience(product, []) : ['enterprise'] },
        facts: {
          ...facts,
          // KEV listing itself is the exploitation confirmation.
          exploitation: { status: 'confirmed', phrase: `Listed in CISA KEV on ${v.dateAdded}` },
          urgency: { urgent: true, phrase: v.dueDate ? `CISA remediation due date ${v.dueDate}` : 'Listed in CISA KEV' },
          consequence: ransomware ? { severe: true, phrase: 'Known ransomware campaign use (CISA KEV)' } : facts.consequence,
          mitigation: v.requiredAction ? { text: v.requiredAction, provenance: 'cisa-kev' } : null,
        },
        excerpt: v.shortDescription,
      });
    }
    return { records, nextCursor: nextWatermark(cursor, records.map((r) => r.publishedAt)), complete: true,
      etag: res.headers.get('etag'), lastModified: res.headers.get('last-modified') };
  },
};

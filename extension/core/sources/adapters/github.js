// GitHub Advisory Database REST API: reviewed, critical advisories updated
// in the window, paginated via Link rel="next". GHSA and CVE aliases;
// withdrawn advisories are recorded as withdrawals.
import { parseJson, parseDate } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark } from '../common.js';
import { extractFacts, classifyCategories, isCveId } from '../../evidence.js';

const BASE = 'https://api.github.com/advisories';
const HOSTS = ['api.github.com'];
const MAX_PAGES = 3;

export function githubToRecord(a) {
  if (!/^GHSA-[\w-]+$/.test(a.ghsa_id || '')) return null;
  const pkgs = (a.vulnerabilities || []).map((v) => v.package && `${v.package.ecosystem}:${v.package.name}`).filter(Boolean);
  const patched = (a.vulnerabilities || []).find((v) => v.first_patched_version)?.first_patched_version;
  const pkg = a.vulnerabilities?.[0]?.package?.name;
  const score = a.cvss_severities?.cvss_v4?.score || a.cvss_severities?.cvss_v3?.score || a.cvss?.score || null;
  const text = `${a.summary ?? ''}. ${String(a.description ?? '').slice(0, 4000)}`;
  return {
    sourceId: 'github',
    sourceRecordId: a.ghsa_id,
    canonicalUrl: a.html_url?.startsWith('https://github.com/advisories/') ? a.html_url : `https://github.com/advisories/${a.ghsa_id}`,
    title: `${a.ghsa_id}: ${a.summary ?? ''}`,
    publishedAt: parseDate(a.published_at),
    updatedAt: parseDate(a.updated_at),
    type: 'vulnerability',
    aliases: [a.ghsa_id, ...(isCveId(a.cve_id || '') ? [a.cve_id] : [])],
    categories: [...new Set(['supply-chain', ...classifyCategories(text)])],
    affected: { products: pkgs, audience: ['developer'] },
    severity: { cvss: score ? Number(score) : null, vendorLabel: a.severity || null, provenance: 'GitHub reviewed advisory' },
    facts: { ...extractFacts(text, 'github'), mitigation: patched && pkg ? { text: `Upgrade ${pkg} to ${patched} or later.`, provenance: 'github' } : null },
    withdrawn: Boolean(a.withdrawn_at),
    excerpt: a.summary,
  };
}

export default {
  id: 'github',
  version: '1',
  async fetchUpdates({ cursor, since, until, signal, http }) {
    const day = (iso) => iso.slice(0, 10);
    let url = `${BASE}?type=reviewed&severity=critical&sort=updated&direction=asc&per_page=100&updated=${day(since)}..${day(until)}`;
    const records = [];
    let pages = 0;
    while (url && pages < MAX_PAGES) {
      const res = await http(url, { allowHosts: HOSTS, allowPaths: ['/advisories'], maxBytes: 8_000_000, signal,
        accept: 'application/vnd.github+json', headers: { 'x-github-api-version': '2022-11-28' } });
      const list = parseJson(res.text, 'github');
      if (!Array.isArray(list)) throw new SourceError('PARSER_CHANGED', 'github: expected an array of advisories');
      for (const a of list) { const r = githubToRecord(a); if (r) records.push(r); }
      url = res.headers.get('link')?.match(/<([^>]+)>;\s*rel="next"/)?.[1] ?? null;
      pages++;
    }
    const complete = !url;
    // Results are sorted by update time ascending, so the watermark can advance
    // even when the page cap is hit; the next run continues from there.
    return { records, nextCursor: nextWatermark(cursor, records.map((r) => r.updatedAt)), complete };
  },
};

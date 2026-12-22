// NIST NVD CVE API 2.0. Enrichment only: CVSS and descriptions. NVD is NOT
// independent exploitation evidence (its KEV fields copy CISA), so records
// are tagged authority 'enrichment' by the registry.
import { parseJson } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark, sleep as realSleep } from '../common.js';
import { classifyCategories, isCveId } from '../../evidence.js';

const BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const HOSTS = ['services.nvd.nist.gov'];
const PAGE = 200;
const MAX_PAGES = 5;

// NVD expects ISO-8601 with an explicit offset.
const nvdDate = (iso) => iso.replace(/Z$/, '').replace(/(\.\d{3})?$/, '.000') + '+00:00';

function bestCvss(metrics = {}) {
  for (const key of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30']) {
    const list = metrics[key] || [];
    const m = list.find((x) => x.type === 'Primary') || list[0];
    if (m?.cvssData?.baseScore != null) return { cvss: Number(m.cvssData.baseScore), vector: m.cvssData.vectorString, provenance: `NVD ${key} (${m.source})` };
  }
  return null;
}

export function nvdToRecord(cve) {
  if (!isCveId(cve?.id)) return null;
  const desc = (cve.descriptions || []).find((d) => d.lang === 'en')?.value || '';
  return {
    sourceId: 'nist-nvd',
    sourceRecordId: cve.id,
    canonicalUrl: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
    title: `${cve.id}: ${desc.slice(0, 160)}`,
    publishedAt: cve.published ? `${cve.published}Z`.replace(/ZZ$/, 'Z') : null,
    updatedAt: cve.lastModified ? `${cve.lastModified}Z`.replace(/ZZ$/, 'Z') : null,
    type: 'vulnerability',
    aliases: [cve.id],
    categories: classifyCategories(desc),
    affected: { products: [], audience: [] },
    severity: bestCvss(cve.metrics) || {},
    withdrawn: cve.vulnStatus === 'Rejected',
    excerpt: desc,
  };
}

function headers(apiKey) {
  return apiKey ? { apiKey } : {};
}

export async function lookupCve(cveId, { http, apiKey, signal }) {
  if (!isCveId(cveId)) throw new SourceError('BLOCKED_URL', 'Invalid CVE identifier');
  const res = await http(`${BASE}?cveId=${cveId}`, { allowHosts: HOSTS, signal, secretHeaders: headers(apiKey), accept: 'application/json' });
  const data = parseJson(res.text, 'nist-nvd');
  const cve = data.vulnerabilities?.[0]?.cve;
  return cve ? nvdToRecord(cve) : null;
}

export default {
  id: 'nist-nvd',
  version: '1',
  // Discovery: CRITICAL CVEs modified inside the window, paginated and bounded.
  async fetchUpdates({ cursor, since, until, signal, http, options = {} }) {
    const sleep = options.sleep || realSleep;
    const pause = options.nvdApiKey ? 700 : 6500; // documented rolling-window rate limits
    const records = [];
    // Resuming a partially paginated window must reuse that exact window.
    const resuming = cursor?.startIndex > 0 && cursor.windowStart;
    const winStart = resuming ? cursor.windowStart : since;
    const winEnd = resuming ? cursor.windowEnd : until;
    let startIndex = resuming ? cursor.startIndex : 0;
    let total = Infinity;
    let pages = 0;
    while (startIndex < total && pages < MAX_PAGES) {
      if (pages > 0) await sleep(pause);
      const params = new URLSearchParams({ lastModStartDate: nvdDate(winStart), lastModEndDate: nvdDate(winEnd), cvssV3Severity: 'CRITICAL',
        resultsPerPage: String(PAGE), startIndex: String(startIndex) });
      const res = await http(`${BASE}?${params}`, { allowHosts: HOSTS, signal, maxBytes: 12_000_000, secretHeaders: headers(options.nvdApiKey), accept: 'application/json' });
      const data = parseJson(res.text, 'nist-nvd');
      if (!Array.isArray(data.vulnerabilities)) throw new SourceError('PARSER_CHANGED', 'nist-nvd: missing vulnerabilities array');
      total = Number(data.totalResults ?? 0);
      for (const v of data.vulnerabilities) {
        const r = nvdToRecord(v.cve);
        if (r) records.push(r);
      }
      startIndex += data.vulnerabilities.length || PAGE;
      pages++;
      if (!data.vulnerabilities.length) break;
    }
    const complete = startIndex >= total;
    // Incomplete pagination keeps the old watermark and resumes from startIndex.
    const nextCursor = complete
      ? { ...nextWatermark(cursor, [winEnd]), startIndex: 0 }
      : { watermark: cursor?.watermark ?? null, startIndex, windowStart: winStart, windowEnd: winEnd };
    return { records, nextCursor, complete };
  },
};

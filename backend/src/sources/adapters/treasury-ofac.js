// US Treasury OFAC cyber-related sanctions program page (HTML; no RSS).
// Parses "Recent Actions" (/recent-actions/YYYYMMDD). Routine designations
// carry no consumer protective action, so the policy keeps them informational.
import { htmlToText, inWindow, absoluteUrl, parseDate } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark } from '../common.js';
import { extractFacts, classifyCategories } from '../../evidence.js';

const BASE = 'https://ofac.treasury.gov';
const URL = `${BASE}/sanctions-programs-and-country-information/sanctions-related-to-significant-malicious-cyber-enabled-activities`;
const HOSTS = ['ofac.treasury.gov'];

export function parseOfacPage(html) {
  const out = [];
  // The live page uses unquoted attributes (href=/recent-actions/20261215/).
  const re = /<a[^>]+href=["']?((?:https:\/\/ofac\.treasury\.gov)?\/recent-actions\/(\d{8})\/?)["']?[^>]*>([\s\S]{1,600}?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && out.length < 100) {
    const d = m[2];
    if (out.some((o) => o.id === d)) continue; // same action linked twice
    // Prefer the item's own <time datetime=...>; fall back to the date in the URL.
    const time = html.slice(m.index, m.index + 800).match(/<time[^>]*datetime=["']?([0-9T:.\-]+Z?)/i)?.[1];
    out.push({ id: d, url: absoluteUrl(m[1], BASE), title: htmlToText(m[3]), date: parseDate(time) || `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}T00:00:00.000Z` });
  }
  return out;
}

export default {
  id: 'treasury-ofac',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 3_000_000, signal, accept: 'text/html' });
    const actions = parseOfacPage(res.text);
    if (!actions.length && !/sanctions/i.test(res.text)) throw new SourceError('PARSER_CHANGED', 'treasury-ofac: page structure not recognized');
    const records = actions.filter((a) => inWindow(a.date, since) && /cyber/i.test(a.title)).map((a) => ({
      sourceId: 'treasury-ofac',
      sourceRecordId: a.id,
      canonicalUrl: a.url,
      title: a.title,
      publishedAt: a.date,
      type: 'campaign',
      aliases: [`OFAC-${a.id}`],
      categories: [...new Set(['sanctions', ...classifyCategories(a.title)])],
      affected: { products: [], audience: [] },
      facts: extractFacts(a.title, 'treasury-ofac'),
      excerpt: a.title,
    }));
    return { records, nextCursor: nextWatermark(cursor, records.map((r) => r.publishedAt)), complete: true };
  },
};

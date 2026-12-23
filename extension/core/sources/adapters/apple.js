// Apple security releases index (support.apple.com/en-us/100100) plus a
// bounded number of release detail pages. Apple's standard statement
// ("Apple is aware of a report that this issue may have been exploited")
// is allowlisted as vendor exploitation confirmation for the nearest CVE.
import { htmlToText, parseDate, inWindow, absoluteUrl } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark } from '../common.js';
import { extractFacts, exploitedCves, classifyCategories, findCves } from '../../evidence.js';

const BASE = 'https://support.apple.com';
const URL = `${BASE}/en-us/100100`;
const HOSTS = ['support.apple.com'];
const MAX_DETAILS = 6;

export function parseAppleIndex(html) {
  const rows = [];
  for (const tr of String(html).match(/<tr[\s>][\s\S]*?<\/tr>/gi) || []) {
    const cells = tr.match(/<td[\s>][\s\S]*?<\/td>/gi);
    if (!cells || cells.length < 3) continue;
    const link = cells[0].match(/<a[^>]+href="([^"]+)"/i);
    rows.push({
      name: htmlToText(cells[0]).replace(/\s*This update has no published CVE entries\.?/i, ''),
      url: link ? absoluteUrl(link[1], BASE) : null,
      availableFor: htmlToText(cells[1]),
      date: parseDate(htmlToText(cells[2])),
    });
  }
  return rows;
}

export default {
  id: 'apple',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http, isKnown = () => false }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 3_000_000, signal, accept: 'text/html' });
    const rows = parseAppleIndex(res.text);
    if (!rows.length) throw new SourceError('PARSER_CHANGED', 'apple: security releases table not found');
    const idOf = (r) => r.url?.match(/\/(\d+)$/)?.[1];
    const todo = rows.filter((r) => r.url && idOf(r) && inWindow(r.date, since) && !isKnown(idOf(r)))
      .sort((a, b) => a.date.localeCompare(b.date));
    const records = [];
    for (const row of todo.slice(0, MAX_DETAILS)) {
      const detail = await http(row.url, { allowHosts: HOSTS, allowPaths: ['/en-us/'], maxBytes: 3_000_000, signal });
      const text = htmlToText(detail.text);
      const exploited = exploitedCves(text, 'apple');
      const facts = extractFacts(text, 'apple');
      records.push({
        sourceId: 'apple',
        sourceRecordId: idOf(row),
        canonicalUrl: row.url,
        title: `Apple security release: ${row.name}`,
        publishedAt: row.date,
        type: 'vulnerability',
        aliases: exploited.length ? exploited : [`APPLE-${idOf(row)}`],
        categories: [...new Set(['mobile', ...classifyCategories(row.name)])],
        affected: { products: [row.name, row.availableFor.slice(0, 120)], audience: ['consumer'] },
        facts: {
          ...facts,
          exploitation: exploited.length ? facts.exploitation : { status: facts.exploitation.status === 'confirmed' ? 'reported' : facts.exploitation.status, phrase: facts.exploitation.phrase },
          // The release itself is the vendor's protective action.
          mitigation: findCves(text).length ? { text: `Install ${row.name} (or later) from Software Update.`, provenance: 'apple' } : null,
        },
        excerpt: exploited.length ? `Exploited per Apple: ${exploited.join(', ')}. ${facts.exploitation.phrase ?? ''}` : row.availableFor,
      });
    }
    const complete = todo.length <= MAX_DETAILS;
    return { records, nextCursor: complete ? nextWatermark(cursor, records.map((r) => r.publishedAt)) : cursor, complete };
  },
};

// SEC Investor.gov alerts and bulletins index (HTML). Only security-relevant
// alerts (account compromise, impersonation, crypto/fraud schemes) are kept;
// no market analysis. Endpoint returned 403 to the implementation fetcher,
// so this parser is unverified until a live smoke check passes.
import { htmlToText, parseDate, inWindow, absoluteUrl, decodeEntities } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark } from '../common.js';
import { extractFacts, classifyAudience, classifyCategories } from '../../evidence.js';

const BASE = 'https://www.investor.gov';
const URL = `${BASE}/introduction-investing/general-resources/news-alerts/alerts-bulletins`;
const HOSTS = ['www.investor.gov'];
const RELEVANT = /\b(fraud|scam|impersonat|account (takeover|intrusion)|hack|phishing|crypto|identity theft|cyber|social media|relationship investment)/i;
const DATE_RE = /\b((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? \d{1,2}, \d{4})\b/;

export function parseSecIndex(html) {
  const out = [];
  const re = /<a[^>]+href="(\/introduction-investing\/general-resources\/news-alerts\/alerts-bulletins\/[^"#?]+)"[^>]*>([\s\S]{1,400}?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && out.length < 200) {
    const title = htmlToText(m[2]);
    if (!title || /^(alerts|bulletins|investor alerts and bulletins)$/i.test(title) || /^view alerts related to/i.test(title)) continue; // navigation links
    const near = htmlToText(html.slice(m.index, m.index + 1500));
    const date = near.match(DATE_RE);
    out.push({ url: absoluteUrl(m[1], BASE), title: decodeEntities(title), date: date ? parseDate(date[1]) : null, text: near.slice(0, 800) });
  }
  return out;
}

export default {
  id: 'sec',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 3_000_000, signal, accept: 'text/html' });
    const entries = parseSecIndex(res.text);
    if (!entries.length) throw new SourceError('PARSER_CHANGED', 'sec: no alert links found in index');
    const records = [];
    for (const e of entries) {
      if (!inWindow(e.date, since) || !RELEVANT.test(`${e.title} ${e.text}`)) continue;
      const text = `${e.title}. ${e.text}`;
      records.push({
        sourceId: 'sec',
        sourceRecordId: e.url,
        canonicalUrl: e.url,
        title: e.title,
        publishedAt: e.date,
        type: /crypto/i.test(text) ? 'crypto' : 'campaign',
        aliases: [],
        categories: classifyCategories(text),
        affected: { products: [], audience: classifyAudience(text, ['consumer']) },
        facts: extractFacts(text, 'sec'),
        excerpt: e.text,
      });
    }
    return { records, nextCursor: nextWatermark(cursor, records.map((r) => r.publishedAt)), complete: true };
  },
};

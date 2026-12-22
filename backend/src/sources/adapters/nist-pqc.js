// NIST CSRC news index, filtered to post-quantum cryptography items.
// Standards and research milestones are informational by policy; only an
// explicit, authoritative statement of actual compromise could alert.
import { htmlToText, parseDate, inWindow, absoluteUrl } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark } from '../common.js';
import { extractFacts } from '../../evidence.js';

const BASE = 'https://csrc.nist.gov';
const URL = `${BASE}/news`;
const HOSTS = ['csrc.nist.gov'];
const PQC = /\b(post-quantum|pqc|quantum|ML-KEM|ML-DSA|SLH-DSA|FN-DSA|HQC|FIPS 20[3-6]|SP 800-227|IR 8547)\b/i;
const DATE_RE = /\b((?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, \d{4})\b/;

export function parseCsrcNews(html) {
  const out = [];
  const re = /<a[^>]+href="(\/News\/\d{4}\/[^"#?]+)"[^>]*>([\s\S]{1,500}?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && out.length < 200) {
    const near = htmlToText(html.slice(m.index, m.index + 600)); // this item's own link and date
    const date = near.match(DATE_RE);
    out.push({ url: absoluteUrl(m[1], BASE), title: htmlToText(m[2]), date: date ? parseDate(date[1]) : null, text: near });
  }
  return out;
}

export default {
  id: 'nist-pqc',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 3_000_000, signal, accept: 'text/html' });
    const entries = parseCsrcNews(res.text);
    if (!entries.length) throw new SourceError('PARSER_CHANGED', 'nist-pqc: no /News/ links found');
    const seen = new Set();
    const records = [];
    for (const e of entries) {
      if (seen.has(e.url) || !inWindow(e.date, since) || !PQC.test(e.title)) continue;
      seen.add(e.url);
      records.push({
        sourceId: 'nist-pqc',
        sourceRecordId: e.url,
        canonicalUrl: e.url,
        title: e.title,
        publishedAt: e.date,
        type: 'cryptography',
        aliases: [],
        categories: ['cryptography'],
        affected: { products: [], audience: [] },
        facts: extractFacts(e.title, 'nist-pqc'),
        excerpt: e.title,
      });
    }
    return { records, nextCursor: nextWatermark(cursor, records.map((r) => r.publishedAt)), complete: true };
  },
};

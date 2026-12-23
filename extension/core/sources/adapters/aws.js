// AWS security bulletins RSS. Feed retention is limited: when the RSS no
// longer reaches back to our resume point, the official bulletin archive page
// (which embeds bulletin metadata as JSON) is used to recover missing items,
// with bounded detail-page fetches.
import { parseFeed, parseDate, inWindow, htmlToText, absoluteUrl, decodeEntities } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark, retentionGap } from '../common.js';
import { extractFacts, classifyAudience, classifyCategories, findCves } from '../../evidence.js';

const BASE = 'https://aws.amazon.com';
const URL = `${BASE}/security/security-bulletins/rss/feed/`;
const ARCHIVE = `${BASE}/security/security-bulletins/`;
const HOSTS = ['aws.amazon.com'];
const MAX_DETAILS = 4;

function toRecord({ title, link, publishedAt, text, bulletin }) {
  const body = `${title}. ${text}`;
  const id = bulletin || text.match(/Bulletin ID:\s*([\w-]+)/i)?.[1];
  return {
    sourceId: 'aws',
    sourceRecordId: id || link,
    canonicalUrl: link,
    title,
    publishedAt,
    type: 'vulnerability',
    aliases: [...findCves(title).slice(0, 1), ...(id ? [`AWS-${id}`] : [])],
    categories: classifyCategories(body),
    affected: { products: [title.replace(/^CVE-\d{4}-\d+\s*-\s*/, '').slice(0, 120)], audience: classifyAudience(body, ['cloud']) },
    facts: extractFacts(body, 'aws'),
    excerpt: text,
  };
}

// The archive page embeds entries like
// "itemCTALink":"/security/security-bulletins/2026-237-aws/", "itemPublishedDate":"…", "itemTitle":"…", "itemMetaName":"2026-237-AWS"
// sometimes inside escaped JSON strings, so backslashes before quotes are optional.
export function parseAwsArchive(html) {
  const t = String(html).replace(/\\"/g, '"');
  const out = [];
  const seen = new Set();
  const re = /"itemCTALink":"(\/security\/security-bulletins\/[\w-]+\/?)"([^{}]{0,1500})/g;
  let m;
  while ((m = re.exec(t)) && out.length < 300) {
    const rest = m[2];
    const field = (name) => rest.match(new RegExp(`"${name}":"([^"]{1,400})"`))?.[1];
    const bulletin = field('itemMetaName');
    if (!bulletin || seen.has(bulletin)) continue;
    seen.add(bulletin);
    out.push({ link: absoluteUrl(m[1], BASE), bulletin, title: decodeEntities(field('itemTitle') ?? bulletin), publishedAt: parseDate(field('itemPublishedDate') ?? field('itemMetaDate')) });
  }
  return out;
}

export default {
  id: 'aws',
  version: '2',
  async fetchUpdates({ cursor, since, signal, http, isKnown = () => false }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 3_000_000, signal, accept: 'application/rss+xml, application/xml' });
    const items = parseFeed(res.text);
    const dates = items.map((i) => parseDate(i.published));
    const records = [];
    items.forEach((item, i) => {
      if (!inWindow(dates[i], since) || !item.link?.startsWith('https://aws.amazon.com/')) return;
      records.push(toRecord({ title: item.title, link: item.link, publishedAt: dates[i], text: item.text }));
    });

    let complete = true;
    let gap = false;
    if (retentionGap(dates, since)) {
      const archive = await http(ARCHIVE, { allowHosts: HOSTS, allowPaths: ['/security/security-bulletins/'], maxBytes: 8_000_000, signal, accept: 'text/html' });
      const entries = parseAwsArchive(archive.text);
      if (!entries.length) throw new SourceError('PARSER_CHANGED', 'aws: bulletin archive structure not recognized');
      const have = new Set(records.map((r) => r.sourceRecordId));
      const missing = entries.filter((e) => inWindow(e.publishedAt, since) && !have.has(e.bulletin) && !isKnown(e.bulletin))
        .sort((a, b) => a.publishedAt.localeCompare(b.publishedAt));
      for (const e of missing.slice(0, MAX_DETAILS)) {
        const detail = await http(e.link, { allowHosts: HOSTS, allowPaths: ['/security/security-bulletins/'], maxBytes: 3_000_000, signal, accept: 'text/html' });
        const main = detail.text.match(/<main[\s\S]*?<\/main>/i)?.[0] ?? detail.text;
        records.push(toRecord({ ...e, text: htmlToText(main).slice(0, 6000) }));
      }
      complete = missing.length <= MAX_DETAILS;
      gap = !entries.some((e) => e.publishedAt && e.publishedAt < since); // archive also too short
    }
    return { records, nextCursor: complete ? nextWatermark(cursor, records.map((r) => r.publishedAt)) : cursor, complete, gap };
  },
};

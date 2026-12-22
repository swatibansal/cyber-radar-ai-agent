// FBI IC3 public service announcements. The RSS has titles only, so a
// bounded number of new detail pages (same host, /PSA/ path) are fetched to
// extract the official statement and protective actions.
import { parseFeed, parseDate, inWindow, htmlToText } from '../parse.js';
import { nextWatermark } from '../common.js';
import { extractFacts, classifyAudience, classifyCategories } from '../../evidence.js';

const URL = 'https://www.ic3.gov/PSA/RSS';
const HOSTS = ['www.ic3.gov'];
const MAX_DETAILS = 4;

export default {
  id: 'fbi-ic3',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http, isKnown = () => false }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 2_000_000, signal, accept: 'application/rss+xml, application/xml' });
    const recordId = (i) => String(i.id || '').replace(/\D/g, '') || i.link;
    // Oldest first, skipping PSAs already stored, so a bounded batch always makes progress.
    const items = parseFeed(res.text)
      .filter((i) => inWindow(parseDate(i.published), since) && i.link && !isKnown(recordId(i)))
      .sort((a, b) => String(parseDate(a.published)).localeCompare(String(parseDate(b.published))));
    const records = [];
    let complete = true;
    for (const [n, item] of items.entries()) {
      if (n >= MAX_DETAILS) { complete = false; break; } // remaining items picked up next run
      const detail = await http(item.link, { allowHosts: HOSTS, allowPaths: ['/PSA/'], maxBytes: 2_000_000, signal });
      const body = htmlToText(detail.text.replace(/^[\s\S]*?<main[^>]*>|<\/main>[\s\S]*$/gi, ''));
      const text = `${item.title}. ${body}`;
      const id = recordId(item);
      records.push({
        sourceId: 'fbi-ic3',
        sourceRecordId: id,
        canonicalUrl: item.link,
        title: item.title,
        publishedAt: parseDate(item.published),
        type: /crypto|wallet|blockchain/i.test(text) ? 'crypto' : /breach/i.test(item.title) ? 'breach' : 'campaign',
        aliases: [`IC3-PSA${id}`],
        categories: classifyCategories(text),
        affected: { products: [], audience: classifyAudience(text, ['consumer']) },
        facts: extractFacts(text, 'fbi-ic3'),
        excerpt: body.slice(0, 500),
      });
    }
    // Only advance the watermark past items we actually stored.
    return { records, nextCursor: complete ? nextWatermark(cursor, records.map((r) => r.publishedAt)) : cursor, complete };
  },
};

// NSA cybersecurity advisories and guidance (published RSS).
// Joint CISA/NSA releases share an AA-number alias, so they merge into one
// incident instead of counting as a second independent claim.
import { parseFeed, parseDate, inWindow } from '../parse.js';
import { nextWatermark } from '../common.js';
import { extractFacts, classifyAudience, classifyCategories } from '../../evidence.js';
import { advisoryIds } from './cisa-advisories.js';

const URL = 'https://www.nsa.gov/DesktopModules/ArticleCS/RSS.ashx?ContentType=13&Site=920&max=20';
const HOSTS = ['www.nsa.gov'];

export default {
  id: 'nsa',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 3_000_000, signal, accept: 'application/rss+xml, application/xml' });
    const records = [];
    for (const item of parseFeed(res.text)) {
      const publishedAt = parseDate(item.published);
      if (!inWindow(publishedAt, since) || !item.link?.startsWith('https://www.nsa.gov/')) continue;
      const text = `${item.title}. ${item.text}`;
      const ids = advisoryIds(text);
      records.push({
        sourceId: 'nsa',
        sourceRecordId: item.id || item.link,
        canonicalUrl: item.link,
        title: item.title,
        publishedAt,
        type: 'campaign',
        aliases: ids,
        categories: classifyCategories(text),
        affected: { products: [], audience: classifyAudience(text) },
        facts: extractFacts(text, 'nsa'),
        excerpt: item.text,
      });
    }
    return { records, nextCursor: nextWatermark(cursor, records.map((r) => r.publishedAt)), complete: true };
  },
};

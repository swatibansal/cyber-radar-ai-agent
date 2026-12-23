// FTC consumer alerts (the consumer.ftc.gov blog RSS, filtered to
// /consumer-alerts/ links). Most are awareness pieces; the policy only
// alerts when an ongoing, severe scheme plus a protective action is stated.
import { parseFeed, parseDate, inWindow } from '../parse.js';
import { nextWatermark } from '../common.js';
import { extractFacts, classifyAudience, classifyCategories } from '../../evidence.js';

const URL = 'https://consumer.ftc.gov/blog/gd-rss.xml';
const HOSTS = ['consumer.ftc.gov'];

export default {
  id: 'ftc',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 3_000_000, signal, accept: 'application/rss+xml, application/xml' });
    const records = [];
    for (const item of parseFeed(res.text)) {
      const publishedAt = parseDate(item.published);
      if (!inWindow(publishedAt, since) || !item.link?.startsWith('https://consumer.ftc.gov/consumer-alerts/')) continue;
      const text = `${item.title}. ${item.text.replace(/^By [^\n.]{0,80}/, '')}`;
      records.push({
        sourceId: 'ftc',
        sourceRecordId: String(item.id || item.link),
        canonicalUrl: item.link,
        title: item.title,
        publishedAt,
        type: /crypto|bitcoin|wallet/i.test(text) ? 'crypto' : 'campaign',
        aliases: [`FTC-${String(item.id || '').replace(/\D/g, '') || item.link}`],
        categories: classifyCategories(text),
        affected: { products: [], audience: classifyAudience(text, ['consumer']) },
        facts: extractFacts(text, 'ftc'),
        excerpt: text.slice(0, 500),
      });
    }
    return { records, nextCursor: nextWatermark(cursor, records.map((r) => r.publishedAt)), complete: true };
  },
};

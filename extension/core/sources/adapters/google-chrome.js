// Chrome Releases blog (Blogger Atom feed, redirect=false avoids the
// FeedBurner hop). Desktop stable updates only. "Google is aware that an
// exploit for CVE-… exists in the wild" is the allowlisted zero-day phrase.
import { parseFeed, parseDate, inWindow } from '../parse.js';
import { nextWatermark } from '../common.js';
import { extractFacts, exploitedCves, findCves } from '../../evidence.js';

const URL = 'https://chromereleases.googleblog.com/feeds/posts/default?redirect=false&max-results=50';
const HOSTS = ['chromereleases.googleblog.com'];

export default {
  id: 'google-chrome',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 4_000_000, signal, accept: 'application/atom+xml' });
    const records = [];
    for (const e of parseFeed(res.text)) {
      const publishedAt = parseDate(e.published);
      if (!inWindow(publishedAt, since) || !/stable channel update for desktop/i.test(e.title)) continue;
      const exploited = exploitedCves(e.text, 'google-chrome');
      const facts = extractFacts(e.text, 'google-chrome');
      const version = e.text.match(/\b(\d{2,3}\.0\.\d{4}\.\d{1,3})\b/)?.[1];
      const critical = /\bCritical\s+CVE-\d{4}-\d+/i.test(e.text);
      records.push({
        sourceId: 'google-chrome',
        sourceRecordId: e.id,
        canonicalUrl: e.link,
        title: `Chrome ${e.title}${version ? ` (${version})` : ''}`,
        publishedAt,
        updatedAt: parseDate(e.updated),
        type: 'vulnerability',
        aliases: exploited.length ? exploited : [`CHROME-${version || e.id}`],
        categories: [],
        affected: { products: [`Google Chrome desktop${version ? ` before ${version}` : ''}`], audience: ['consumer'] },
        severity: { vendorLabel: critical ? 'critical' : findCves(e.text).length ? 'high' : null, provenance: 'Chrome Releases severity label' },
        facts: {
          ...facts,
          mitigation: version ? { text: `Update Google Chrome to ${version} or later (Settings > About Chrome) and relaunch.`, provenance: 'google-chrome' } : facts.mitigation,
        },
        excerpt: exploited.length ? facts.exploitation.phrase : `Fixes ${findCves(e.text).length} CVEs`,
      });
    }
    return { records, nextCursor: nextWatermark(cursor, records.map((r) => r.publishedAt)), complete: true };
  },
};

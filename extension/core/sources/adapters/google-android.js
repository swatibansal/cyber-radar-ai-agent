// Android Security Bulletins overview table plus bounded detail pages.
// Platform patch availability is distinguished from device availability:
// the mitigation tells users to install the patch level when their device
// maker ships it.
import { htmlToText, parseDate, inWindow, absoluteUrl } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark } from '../common.js';
import { extractFacts, exploitedCves } from '../../evidence.js';

const BASE = 'https://source.android.com';
// auto_signin=false: with a browser User-Agent the site otherwise redirects to a
// Google sign-in flow (accounts.google.com), which an extension fetch can't follow.
const NO_SIGNIN = 'auto_signin=false';
const URL = `${BASE}/docs/security/bulletin/asb-overview?hl=en&${NO_SIGNIN}`;
const HOSTS = ['source.android.com'];
const MAX_DETAILS = 2;

export function parseAndroidIndex(html) {
  const rows = [];
  for (const tr of String(html).match(/<tr[\s>][\s\S]*?<\/tr>/gi) || []) {
    const link = tr.match(/href=["']?((?:https:\/\/source\.android\.com)?\/docs\/security\/bulletin\/(\d{4})\/(\d{4}-\d{2}-\d{2}))/i);
    if (!link) continue;
    const cells = (tr.match(/<td[\s>][\s\S]*?<\/td>/gi) || []).map(htmlToText);
    const dateCell = cells.find((c) => /\b[A-Z][a-z]+ \d{1,2}, \d{4}\b/.test(c));
    rows.push({ id: link[3], url: `${absoluteUrl(link[1], BASE)}?hl=en`, date: dateCell ? parseDate(dateCell.match(/[A-Z][a-z]+ \d{1,2}, \d{4}/)[0]) : null });
  }
  return rows;
}

export default {
  id: 'google-android',
  version: '1',
  async fetchUpdates({ cursor, since, signal, http, isKnown = () => false }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 3_000_000, signal, accept: 'text/html' });
    const rows = parseAndroidIndex(res.text);
    if (!rows.length) throw new SourceError('PARSER_CHANGED', 'google-android: bulletin table not found');
    const todo = rows.filter((r) => inWindow(r.date, since) && !isKnown(r.id)).sort((a, b) => a.date.localeCompare(b.date));
    const records = [];
    for (const row of todo.slice(0, MAX_DETAILS)) {
      const detail = await http(`${row.url}&${NO_SIGNIN}`, { allowHosts: HOSTS, allowPaths: ['/docs/security/bulletin/'], maxBytes: 4_000_000, signal });
      const text = htmlToText(detail.text);
      const exploited = exploitedCves(text, 'google-android');
      const facts = extractFacts(text, 'google-android');
      const critical = /most severe of these issues is a critical/i.test(text);
      records.push({
        sourceId: 'google-android',
        sourceRecordId: row.id,
        canonicalUrl: row.url,
        title: `Android Security Bulletin ${row.id}`,
        publishedAt: row.date,
        type: 'vulnerability',
        aliases: exploited.length ? exploited : [`ASB-${row.id}`],
        categories: ['mobile'],
        affected: { products: ['Android platform (patch availability depends on device maker)'], audience: ['consumer'] },
        severity: { vendorLabel: critical ? 'critical' : null, provenance: 'Android bulletin summary' },
        facts: { ...facts, mitigation: { text: `Install the Android security patch level ${row.id} or later when your device maker provides it (Settings > Security).`, provenance: 'google-android' } },
        excerpt: exploited.length ? `Limited, targeted exploitation indicated for ${exploited.join(', ')}` : (critical ? 'Most severe issue rated critical' : null),
      });
    }
    const complete = todo.length <= MAX_DETAILS;
    return { records, nextCursor: complete ? nextWatermark(cursor, records.map((r) => r.publishedAt)) : cursor, complete };
  },
};

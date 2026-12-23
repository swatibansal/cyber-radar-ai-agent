// CISA alerts and advisories RSS (all.xml). Campaign/incident statements,
// ICS advisories, and KEV notices (the latter are covered by cisa-kev and are
// kept as informational to avoid double-counting one original claim).
// The RSS keeps only ~30 items (about three days). When it no longer reaches
// back to our resume point, the official advisory index pages are walked to
// recover the missing items (bounded pages + detail fetches).
import { parseFeed, parseDate, inWindow, htmlToText, absoluteUrl } from '../parse.js';
import { SourceError } from '../http.js';
import { nextWatermark, retentionGap } from '../common.js';
import { extractFacts, classifyAudience, classifyCategories } from '../../evidence.js';

const BASE = 'https://www.cisa.gov';
const URL = `${BASE}/cybersecurity-advisories/all.xml`;
const INDEX = `${BASE}/news-events/cybersecurity-advisories`;
const HOSTS = ['www.cisa.gov'];
const MAX_INDEX_PAGES = 5;
const MAX_DETAILS = 6;

export const advisoryIds = (text) => [...new Set((String(text).match(/\b(AA\d{2}-\d{3}[A-Z]|ICSA-\d{2}-\d{3}-\d{2}[A-Z]?|ICSMA-\d{2}-\d{3}-\d{2})\b/gi) || []).map((s) => s.toUpperCase()))];

function toRecord({ title, link, publishedAt, text }) {
  const body = `${title}. ${text}`;
  const kevNotice = /known exploited vulnerabilit(y|ies) to (the )?catalog/i.test(title);
  const ics = /\/ics-(medical-)?advisories\//.test(link);
  const ids = advisoryIds(`${title} ${link}`);
  return {
    sourceId: 'cisa-advisories',
    // Stable across RSS and index copies of the same advisory.
    sourceRecordId: ids[0] || link,
    canonicalUrl: link,
    title,
    publishedAt,
    type: ics ? 'vulnerability' : /breach/i.test(body) ? 'breach' : 'campaign',
    aliases: ids,
    categories: classifyCategories(body),
    affected: { products: [], audience: classifyAudience(body, ics ? ['enterprise'] : []) },
    facts: extractFacts(body, 'cisa-advisories'),
    informationalOnly: kevNotice,
    excerpt: text,
  };
}

// Index page entries: <article> teasers with <time datetime> and a title link.
export function parseCisaIndex(html) {
  const out = [];
  for (const block of String(html).split(/<article[\s>]/i).slice(1, 60)) {
    const time = block.match(/<time[^>]*datetime=["']?([0-9T:.\-]+Z?)/i)?.[1];
    const a = block.match(/<a[^>]+href=["']?(\/news-events\/(?:alerts|cybersecurity-advisories|ics-advisories|ics-medical-advisories|analysis-reports)\/[^"'#?\s>]+)["']?[^>]*>([\s\S]{1,600}?)<\/a>/i);
    if (a) out.push({ link: absoluteUrl(a[1], BASE), title: htmlToText(a[2]), publishedAt: parseDate(time) });
  }
  return out;
}

async function catchUp({ since, rssLinks, http, signal, isKnown }) {
  const missing = [];
  let reachedSince = false;
  for (let page = 0; page < MAX_INDEX_PAGES && !reachedSince; page++) {
    const res = await http(`${INDEX}?page=${page}`, { allowHosts: HOSTS, allowPaths: ['/news-events/'], maxBytes: 3_000_000, signal, accept: 'text/html' });
    const entries = parseCisaIndex(res.text);
    if (!entries.length) {
      if (page === 0) throw new SourceError('PARSER_CHANGED', 'cisa-advisories: advisory index structure not recognized');
      break;
    }
    for (const e of entries) {
      if (e.publishedAt && e.publishedAt < since) reachedSince = true;
      else if (inWindow(e.publishedAt, since) && !rssLinks.has(e.link)) missing.push(e);
    }
  }
  const todo = missing.filter((e) => !isKnown(advisoryIds(`${e.title} ${e.link}`)[0] || e.link)).sort((a, b) => a.publishedAt.localeCompare(b.publishedAt));
  const records = [];
  for (const e of todo.slice(0, MAX_DETAILS)) {
    const detail = await http(e.link, { allowHosts: HOSTS, allowPaths: ['/news-events/'], maxBytes: 3_000_000, signal, accept: 'text/html' });
    const main = detail.text.match(/<main[\s\S]*?<\/main>/i)?.[0] ?? detail.text;
    records.push(toRecord({ ...e, text: htmlToText(main).slice(0, 6000) }));
  }
  return { records, complete: todo.length <= MAX_DETAILS, coveredWindow: reachedSince };
}

export default {
  id: 'cisa-advisories',
  version: '2',
  async fetchUpdates({ cursor, since, signal, http, isKnown = () => false }) {
    const res = await http(URL, { allowHosts: HOSTS, maxBytes: 10_000_000, signal, accept: 'application/rss+xml, application/xml' });
    const items = parseFeed(res.text);
    const dates = items.map((i) => parseDate(i.published));
    const records = [];
    items.forEach((item, idx) => {
      if (!inWindow(dates[idx], since) || !item.link?.startsWith('https://www.cisa.gov/')) return;
      records.push(toRecord({ title: item.title, link: item.link, publishedAt: dates[idx], text: item.text }));
    });

    let complete = true;
    let gap = false;
    if (retentionGap(dates, since)) {
      const rec = await catchUp({ since, rssLinks: new Set(items.map((i) => i.link)), http, signal, isKnown });
      records.push(...rec.records);
      complete = rec.complete;
      gap = !rec.coveredWindow; // only a gap if the index could not reach back far enough
    }
    // Keep the old resume point until catch-up has stored everything.
    return { records, nextCursor: complete ? nextWatermark(cursor, records.map((r) => r.publishedAt)) : cursor, complete, gap };
  },
};

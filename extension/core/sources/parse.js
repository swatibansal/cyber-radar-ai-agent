// Small, bounded parsing helpers shared by adapters: RSS/Atom items, HTML to
// text, link extraction, and tolerant date parsing. Regex-based on purpose:
// no DOM, no script execution, explicit size limits.
import { SourceError } from './http.js';

const MAX_ITEMS = 400;
const MAX_FIELD = 60_000;

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', ndash: '–', mdash: '—', rsquo: '’', lsquo: '‘', rdquo: '”', ldquo: '“', hellip: '…' };
export function decodeEntities(s) {
  return String(s).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === '#') {
      const code = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

const unCdata = (s) => s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');

export function htmlToText(html) {
  return decodeEntities(String(html).slice(0, 2_000_000)
    .replace(/<(script|style|noscript|svg)[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<br\s*\/?>|<\/(p|div|li|tr|h[1-6]|td|th)>/gi, '\n')
    .replace(/<[^>]{0,2000}>/g, ' '))
    .replace(/[ \t\f\v\r]+/g, ' ').replace(/\n\s*/g, '\n').trim();
}

function tag(block, name) {
  const re = new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'i');
  const m = block.match(re);
  return m ? unCdata(m[1]).slice(0, MAX_FIELD).trim() : null;
}

// Parse RSS 2.0 <item> or Atom <entry> blocks into a common shape.
export function parseFeed(xml) {
  const text = String(xml);
  if (!/<(rss|feed|rdf:RDF)[\s>]/i.test(text)) throw new SourceError('PARSER_CHANGED', 'Response is not an RSS/Atom feed');
  const atom = /<feed[\s>]/i.test(text);
  const blocks = text.match(atom ? /<entry[\s>][\s\S]*?<\/entry>/gi : /<item[\s>][\s\S]*?<\/item>/gi) || [];
  return blocks.slice(0, MAX_ITEMS).map((b) => {
    let link = tag(b, 'link');
    if (atom) {
      const alt = b.match(/<link[^>]*rel=['"]alternate['"][^>]*href=['"]([^'"]+)['"]/i) || b.match(/<link[^>]*href=['"]([^'"]+)['"]/i);
      link = alt ? alt[1] : null;
    }
    const categories = atom
      ? [...b.matchAll(/<category[^>]*term=['"]([^'"]+)['"]/gi)].map((m) => decodeEntities(m[1]))
      : [...b.matchAll(/<category[^>]*>([\s\S]*?)<\/category>/gi)].map((m) => decodeEntities(unCdata(m[1])).trim());
    const body = atom ? (tag(b, 'content') || tag(b, 'summary')) : (tag(b, 'description') || tag(b, 'content:encoded'));
    return {
      id: decodeEntities(tag(b, atom ? 'id' : 'guid') || link || ''),
      title: htmlToText(decodeEntities(tag(b, 'title') || '')),
      link: link ? decodeEntities(link).trim() : null,
      published: tag(b, atom ? 'published' : 'pubDate') || tag(b, 'dc:date') || tag(b, 'updated'),
      updated: tag(b, 'updated'),
      text: body ? htmlToText(decodeEntities(body)) : '',
      categories: categories.filter(Boolean),
      extra: { revision: tag(b, 'Revision') },
    };
  });
}

const MONTHS = 'jan feb mar apr may jun jul aug sep oct nov dec'.split(' ');
// Tolerant date parsing; date-only strings are treated as UTC midnight.
export function parseDate(s) {
  if (!s) return null;
  const str = decodeEntities(String(s)).trim();
  // FTC style: "December 21, 2026 | 8:12AM" (US Eastern assumed)
  let m = str.match(/^([A-Za-z]+)\.? (\d{1,2}), (\d{4})(?:\s*\|?\s*(\d{1,2}):(\d{2})\s*([AP]M))?/i);
  if (m && MONTHS.includes(m[1].slice(0, 3).toLowerCase())) {
    const mon = MONTHS.indexOf(m[1].slice(0, 3).toLowerCase());
    let hour = m[4] ? Number(m[4]) % 12 + (m[6].toUpperCase() === 'PM' ? 12 : 0) : 0;
    const offset = m[4] ? 5 : 0;
    return new Date(Date.UTC(Number(m[3]), mon, Number(m[2]), hour + offset, m[5] ? Number(m[5]) : 0)).toISOString();
  }
  // "21 Dec 2026"
  m = str.match(/^(\d{1,2}) ([A-Za-z]{3})[a-z]* (\d{4})$/);
  if (m && MONTHS.includes(m[2].toLowerCase())) return new Date(Date.UTC(Number(m[3]), MONTHS.indexOf(m[2].toLowerCase()), Number(m[1]))).toISOString();
  if (/^\d{4}-\d{2}-\d{2}$/.test(str)) return new Date(`${str}T00:00:00Z`).toISOString();
  const t = Date.parse(str);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

export function absoluteUrl(href, base) {
  try { return new URL(decodeEntities(href), base).href; } catch { return null; }
}

export function parseJson(text, sourceId) {
  try { return JSON.parse(text); } catch { throw new SourceError('PARSER_CHANGED', `${sourceId}: response is not valid JSON`); }
}

// Inclusive window check on ISO dates.
export function inWindow(isoDate, since) {
  return Boolean(isoDate) && (!since || isoDate >= since);
}

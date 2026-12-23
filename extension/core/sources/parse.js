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
    .replace(/<\/?[a-z!?][^>]{0,2000}>/gi, ' ')) // '<' + letter only, so text like '< 2.1' survives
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

// US Eastern offset: EDT (4) from the second Sunday of March to the first
// Sunday of November, otherwise EST (5). Day-level precision is enough here.
function easternOffsetHours(y, mon, d) {
  const nthSunday = (m, n) => { const first = new Date(Date.UTC(y, m, 1)).getUTCDay(); return 1 + ((7 - first) % 7) + 7 * (n - 1); };
  const t = Date.UTC(y, mon, d);
  return t >= Date.UTC(y, 2, nthSunday(2, 2)) && t < Date.UTC(y, 10, nthSunday(10, 1)) ? 4 : 5;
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
    const [y, d, min] = [Number(m[3]), Number(m[2]), m[5] ? Number(m[5]) : 0];
    return new Date(Date.UTC(y, mon, d, hour + (m[4] ? easternOffsetHours(y, mon, d) : 0), min)).toISOString();
  }
  // "21 Dec 2026"
  m = str.match(/^(\d{1,2}) ([A-Za-z]{3})[a-z]* (\d{4})$/);
  if (m && MONTHS.includes(m[2].toLowerCase())) return new Date(Date.UTC(Number(m[3]), MONTHS.indexOf(m[2].toLowerCase()), Number(m[1]))).toISOString();
  if (/^\d{4}-\d{2}-\d{2}$/.test(str)) return new Date(`${str}T00:00:00Z`).toISOString();
  // Zoneless ISO date-time (as in some vendor JSON): treat as UTC.
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(str)) { const t = Date.parse(`${str}Z`); return Number.isNaN(t) ? null : new Date(t).toISOString(); }
  // Anything else must carry an explicit zone (ISO or RFC 822); a zoneless
  // string would otherwise be read in the user's local time.
  if (!/(Z|[+-]\d{2}:?\d{2}|\b(GMT|UTC|[ECMP][SD]T))\s*$/i.test(str)) return null;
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

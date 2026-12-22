// Safe HTTP for source adapters: fixed HTTPS host allowlist, per-hop redirect
// validation, DNS private/reserved address rejection, byte caps, timeouts,
// conditional requests and Retry-After. No credentials cross origins.
import { lookup as dnsLookup } from 'node:dns/promises';
import net from 'node:net';

export class SourceError extends Error {
  constructor(code, message, { retryAfterSeconds = null } = {}) {
    super(message);
    this.code = code; // SOURCE_UNAVAILABLE | RATE_LIMITED | TIMEOUT | PARSER_CHANGED | BLOCKED_URL | TOO_LARGE
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

const USER_AGENT = 'cybersecurity-intelligence-agent/0.1 (local defensive monitoring; contact: local user)';

export function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  const v6 = ip.toLowerCase();
  if (v6.startsWith('::ffff:')) return isPrivateAddress(v6.slice(7));
  return v6 === '::' || v6 === '::1' || v6.startsWith('fc') || v6.startsWith('fd') || v6.startsWith('fe8') || v6.startsWith('fe9') ||
    v6.startsWith('fea') || v6.startsWith('feb') || v6.startsWith('ff');
}

// Validate scheme, host allowlist, port and optional path prefixes.
export function validateUrl(raw, { allowHosts, allowPaths = null }) {
  let u;
  try { u = new URL(raw); } catch { throw new SourceError('BLOCKED_URL', 'Malformed URL'); }
  if (u.protocol !== 'https:') throw new SourceError('BLOCKED_URL', `Only https is allowed (${u.protocol})`);
  if (u.username || u.password) throw new SourceError('BLOCKED_URL', 'Credentials in URL are not allowed');
  if (u.port && u.port !== '443') throw new SourceError('BLOCKED_URL', 'Non-default port is not allowed');
  if (!allowHosts.includes(u.hostname)) throw new SourceError('BLOCKED_URL', `Host not in adapter allowlist: ${u.hostname}`);
  if (allowPaths && !allowPaths.some((p) => u.pathname.startsWith(p))) throw new SourceError('BLOCKED_URL', `Path not allowed: ${u.pathname}`);
  return u;
}

async function assertPublicDns(hostname, lookup) {
  if (net.isIP(hostname)) {
    if (isPrivateAddress(hostname)) throw new SourceError('BLOCKED_URL', 'Private address rejected');
    return;
  }
  const addrs = await lookup(hostname, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateAddress(a.address))) throw new SourceError('BLOCKED_URL', `DNS for ${hostname} resolved to a private/reserved address`);
}

async function readCapped(res, maxBytes) {
  const declared = Number(res.headers.get('content-length'));
  if (declared && declared > maxBytes) throw new SourceError('TOO_LARGE', `Response exceeds ${maxBytes} bytes`);
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength; // counted after decompression
    if (total > maxBytes) { await reader.cancel(); throw new SourceError('TOO_LARGE', `Response exceeds ${maxBytes} bytes`); }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function retryAfterSeconds(value, now = Date.now()) {
  if (!value) return null;
  const n = Number(value);
  if (Number.isFinite(n)) return Math.max(0, Math.min(n, 86400));
  const t = Date.parse(value);
  return Number.isNaN(t) ? null : Math.max(0, Math.min(Math.round((t - now) / 1000), 86400));
}

// Returns { status, text, headers, url, notModified }.
export function createHttp({ fetchImpl = fetch, lookup = dnsLookup, timeoutMs = 20_000 } = {}) {
  return async function safeFetch(url, opts) {
    const { allowHosts, allowPaths, maxBytes = 2_000_000, headers = {}, secretHeaders = {}, etag, lastModified, signal, accept } = opts;
    let current = validateUrl(url, { allowHosts, allowPaths });
    const originHost = current.hostname;
    const timeout = AbortSignal.timeout(timeoutMs);
    const sig = signal ? AbortSignal.any([signal, timeout]) : timeout;
    for (let hop = 0; hop <= 3; hop++) {
      await assertPublicDns(current.hostname, lookup);
      // English pages keep date/phrase parsing stable regardless of geo-IP locale.
      const h = { 'user-agent': USER_AGENT, accept: accept || '*/*', 'accept-language': 'en-US,en;q=0.8', ...headers };
      if (current.hostname === originHost) Object.assign(h, secretHeaders); // never cross-origin
      if (hop === 0 && etag) h['if-none-match'] = etag;
      if (hop === 0 && lastModified) h['if-modified-since'] = lastModified;
      let res;
      try {
        res = await fetchImpl(current.href, { headers: h, redirect: 'manual', signal: sig, credentials: 'omit' });
      } catch (err) {
        if (err?.name === 'TimeoutError' || err?.name === 'AbortError') throw new SourceError('TIMEOUT', `Request timed out after ${timeoutMs} ms`);
        throw new SourceError('SOURCE_UNAVAILABLE', 'Network error contacting source');
      }
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const loc = res.headers.get('location');
        if (!loc) throw new SourceError('SOURCE_UNAVAILABLE', 'Redirect without location');
        current = validateUrl(new URL(loc, current).href, { allowHosts, allowPaths });
        continue;
      }
      if (res.status === 304) return { status: 304, notModified: true, text: '', headers: res.headers, url: current.href };
      if (res.status === 429 || res.status === 503) {
        throw new SourceError('RATE_LIMITED', `Source responded ${res.status}`, { retryAfterSeconds: retryAfterSeconds(res.headers.get('retry-after')) });
      }
      if (res.status === 403) throw new SourceError('SOURCE_UNAVAILABLE', 'Source refused automated access (403); not bypassing.');
      if (res.status < 200 || res.status >= 300) throw new SourceError('SOURCE_UNAVAILABLE', `Source responded ${res.status}`);
      const text = await readCapped(res, maxBytes);
      // An empty 200 is typically automated-access protection, not a format change.
      if (!text.trim()) throw new SourceError('SOURCE_UNAVAILABLE', 'Source returned an empty response (likely automated-access protection); not bypassing.');
      return { status: res.status, text, headers: res.headers, url: current.href, notModified: false };
    }
    throw new SourceError('BLOCKED_URL', 'Too many redirects');
  };
}

// Fixture HTTP for tests and parser checks: maps URL prefixes to file contents.
export function createFixtureHttp(routes) {
  const calls = [];
  async function fixtureFetch(url, opts) {
    validateUrl(url, opts);
    calls.push(url);
    const key = Object.keys(routes).filter((k) => url.startsWith(k)).sort((a, b) => b.length - a.length)[0];
    if (!key) throw new SourceError('SOURCE_UNAVAILABLE', `No fixture for ${url}`);
    const r = routes[key];
    const route = typeof r === 'function' ? r(url, opts) : r;
    if (route instanceof Error) throw route;
    const headers = new Headers(route.headers || {});
    if (route.status === 304) return { status: 304, notModified: true, text: '', headers, url };
    return { status: route.status || 200, text: route.text ?? '', headers, url, notModified: false };
  }
  fixtureFetch.calls = calls;
  return fixtureFetch;
}

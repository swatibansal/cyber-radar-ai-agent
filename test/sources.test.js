import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SOURCES, SOURCE_BY_ID } from '../extension/core/sources/registry.js';
import { createFixtureHttp, createHttp, validateUrl, isPrivateAddress, SourceError } from '../extension/core/sources/http.js';
import { refreshSources, liveFetcher } from '../extension/core/sources/ingest.js';
import { makeRecord } from '../extension/core/sources/record.js';
import { parseDate } from '../extension/core/sources/parse.js';
import { NOW, fixture, testConfig, memStore } from './helpers.js';

const SINCE = new Date(NOW.getTime() - 7 * 86400_000).toISOString();
const UNTIL = NOW.toISOString();
const ROUTES = {
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json': { text: fixture('cisa-kev.json'), headers: { etag: '"v1"' } },
  'https://services.nvd.nist.gov/rest/json/cves/2.0?lastMod': (url) => ({ text: fixture(url.includes('startIndex=0') ? 'nvd-page1.json' : 'nvd-page2.json') }),
  'https://www.cisa.gov/cybersecurity-advisories/all.xml': { text: fixture('cisa-advisories.xml') },
  'https://www.nsa.gov/': { text: fixture('nsa.xml') },
  'https://csrc.nist.gov/news': { text: fixture('nist-pqc.html') },
  'https://www.ic3.gov/PSA/RSS': { text: fixture('fbi-ic3.xml') },
  'https://www.ic3.gov/PSA/2026/': { text: fixture('fbi-ic3-detail.html') },
  'https://consumer.ftc.gov/blog/gd-rss.xml': { text: fixture('ftc.xml') },
  'https://www.investor.gov/': { text: fixture('sec.html') },
  'https://ofac.treasury.gov/': { text: fixture('treasury-ofac.html') },
  'https://support.apple.com/en-us/100100': { text: fixture('apple-index.html') },
  'https://support.apple.com/en-us/99': { text: fixture('apple-detail.html') },
  'https://chromereleases.googleblog.com/': { text: fixture('chrome.xml') },
  'https://source.android.com/docs/security/bulletin/asb-overview': { text: fixture('android-index.html') },
  'https://source.android.com/docs/security/bulletin/2026/': { text: fixture('android-detail.html') },
  'https://api.msrc.microsoft.com/update-guide/rss': { text: fixture('microsoft.xml') },
  'https://api.msrc.microsoft.com/cvrf/v3.0/updates': { text: fixture('msrc-updates.json') },
  'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec': { text: fixture('msrc-cvrf.json') },
  'https://aws.amazon.com/security/': { text: fixture('aws.xml') },
  'https://api.github.com/advisories?type': { text: fixture('github-page1.json'), headers: { link: '<https://api.github.com/advisories?after=abc>; rel="next"' } },
  'https://api.github.com/advisories?after=abc': { text: fixture('github-page2.json') },
};

async function fetchFrom(id, routes = ROUTES, extra = {}) {
  const http = createFixtureHttp(routes);
  const out = await SOURCE_BY_ID[id].adapter.fetchUpdates({ cursor: null, since: SINCE, until: UNTIL, http, options: { sleep: async () => {} }, ...extra });
  return { ...out, records: out.records.map((r) => makeRecord(r, { authority: SOURCE_BY_ID[id].authority, retrievedAt: NOW })), calls: http.calls };
}

test('registry lists all 15 official sources with metadata and adapters', () => {
  assert.equal(SOURCES.length, 15);
  assert.equal(new Set(SOURCES.map((s) => s.id)).size, 15);
  for (const s of SOURCES) {
    assert.equal(s.adapter.id, s.id);
    for (const k of ['owner', 'authority', 'scope', 'mode', 'cadenceMinutes', 'entry', 'terms', 'lastVerified']) assert.ok(s[k] != null, `${s.id}.${k}`);
    assert.ok(s.entry.startsWith('https://'));
  }
});

test('cisa-kev: window filter, CVE validation, ransomware and KEV facts', async () => {
  const { records, nextCursor } = await fetchFrom('cisa-kev');
  assert.deepEqual(records.map((r) => r.sourceRecordId), ['CVE-2099-0001', 'CVE-2099-0002']);
  const chrome = records[0];
  assert.equal(chrome.exploitation.status, 'confirmed');
  assert.ok(chrome.affected.audience.includes('consumer'));
  assert.ok(chrome.consequence.severe);
  assert.ok(records[1].categories.includes('ransomware'));
  assert.deepEqual(records[1].affected.audience, ['enterprise']);
  assert.equal(nextCursor.watermark, '2026-12-19T00:00:00.000Z');
});

test('cisa-kev: 304 Not Modified is only trusted with a cursor', async () => {
  const routes = { 'https://www.cisa.gov/': { status: 304 } };
  const r = await fetchFrom('cisa-kev', routes, { cursor: { watermark: '2026-12-19T00:00:00.000Z' }, state: { etag: '"v1"' } });
  assert.equal(r.notModified, true);
  await assert.rejects(fetchFrom('cisa-kev', routes), (e) => e instanceof SourceError);
});

test('nist-nvd: paginates, maps CVSS, flags rejected CVEs, tags enrichment', async () => {
  const { records, complete, calls } = await fetchFrom('nist-nvd');
  assert.equal(calls.length, 2);
  assert.equal(complete, true);
  assert.equal(records[0].severity.cvss, 9.6);
  assert.equal(records[0].authority, 'enrichment');
  assert.equal(records[1].withdrawn, true);
});

test('cisa-advisories: campaign facts, ICS negation, KEV notices marked informational', async () => {
  const { records } = await fetchFrom('cisa-advisories');
  assert.equal(records.length, 3);
  const [kevNotice, ransom, ics] = records;
  assert.equal(kevNotice.informationalOnly, true);
  assert.deepEqual(ransom.aliases, ['AA99-350A']);
  assert.equal(kevNotice.sourceRecordId, 'https://www.cisa.gov/news-events/alerts/2026/12/19/cisa-adds-2-known-exploited-vulnerabilities-catalog');
  assert.ok(ransom.campaign.confirmed);
  assert.ok(ransom.urgency.urgent);
  assert.equal(ics.exploitation.status, 'denied');
  assert.equal(ics.type, 'vulnerability');
});

test('nsa: joint advisory shares the CISA AA alias', async () => {
  const { records } = await fetchFrom('nsa');
  assert.deepEqual(records[0].aliases, ['AA99-350A']);
});

test('nist-pqc: keeps only PQC items inside the window', async () => {
  const { records } = await fetchFrom('nist-pqc');
  assert.equal(records.length, 1);
  assert.equal(records[0].type, 'cryptography');
  assert.match(records[0].title, /HQC/);
});

test('fbi-ic3: fetches detail pages, strips scripts, extracts campaign + protective action', async () => {
  const { records, calls } = await fetchFrom('fbi-ic3');
  assert.equal(records.length, 1);
  assert.ok(calls.some((c) => c.endsWith('/PSA/2026/PSA261218')));
  const r = records[0];
  assert.deepEqual(r.aliases, ['IC3-PSA261218']);
  assert.ok(r.campaign.confirmed);
  assert.ok(r.mitigation.text.includes('verify'));
  assert.ok(r.categories.includes('ai-impersonation'));
  assert.ok(!JSON.stringify(r).includes("alert('x')"));
  const skipped = await fetchFrom('fbi-ic3', ROUTES, { isKnown: () => true });
  assert.equal(skipped.records.length, 0);
});

test('ftc: consumer-alerts only, FTC date format parsed', async () => {
  const { records } = await fetchFrom('ftc');
  assert.equal(records.length, 1);
  assert.equal(records[0].publishedAt, '2026-12-20T13:12:00.000Z');
  assert.equal(parseDate('December 20, 2026 | 8:12PM'), '2026-12-21T01:12:00.000Z');
});

test('sec: keeps security-relevant alerts only', async () => {
  const { records } = await fetchFrom('sec');
  assert.equal(records.length, 1);
  assert.match(records[0].title, /Impersonation/);
});

test('treasury-ofac: cyber-related recent actions in window', async () => {
  const { records } = await fetchFrom('treasury-ofac');
  assert.deepEqual(records.map((r) => r.sourceRecordId), ['20261215']);
  assert.equal(records[0].publishedAt, '2026-12-15T05:00:00.000Z'); // from <time datetime>, unquoted attributes
  assert.ok(records[0].categories.includes('sanctions'));
});

test('apple: index + detail; exploited CVE aliased with vendor confirmation', async () => {
  const { records } = await fetchFrom('apple');
  assert.equal(records.length, 1);
  const r = records[0];
  assert.deepEqual(r.aliases, ['CVE-2099-1111']);
  assert.equal(r.exploitation.status, 'confirmed');
  assert.ok(r.consequence.severe);
  assert.match(r.mitigation.text, /iOS 27\.3\.1/);
});

test('google-chrome: desktop stable only, zero-day CVE, version-based mitigation', async () => {
  const { records } = await fetchFrom('google-chrome');
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].aliases, ['CVE-2099-2001']);
  assert.match(records[0].mitigation.text, /999\.0\.7000\.101/);
});

test('google-android: bulletin with limited targeted exploitation and critical label', async () => {
  const { records } = await fetchFrom('google-android');
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].aliases, ['CVE-2099-3001']);
  assert.equal(records[0].severity.vendorLabel, 'critical');
  assert.match(records[0].mitigation.text, /device maker/);
});

test('microsoft: RSS discovery plus CVRF exploitation evidence; unchanged CVRF docs are not re-downloaded', async () => {
  const { records, nextCursor, calls } = await fetchFrom('microsoft');
  assert.deepEqual(records.map((r) => r.aliases[0]), ['CVE-2099-4001', 'CVE-2099-4101', 'CVE-2099-4102']);
  assert.ok(records[0].affected.audience.includes('consumer'));
  const exploited = records[1];
  assert.equal(exploited.exploitation.status, 'confirmed');
  assert.equal(exploited.severity.vendorLabel, 'critical');
  assert.equal(exploited.severity.cvss, 8.8);
  assert.match(exploited.mitigation.text, /KB5099999/);
  assert.ok(exploited.consequence.severe);
  assert.equal(records[2].exploitation.status, 'unknown');
  assert.equal(records[2].mitigation, null);
  assert.ok(calls.some((c) => c.endsWith('/cvrf/2026-Dec')));
  assert.ok(!calls.some((c) => c.endsWith('/cvrf/1999-Sep'))); // non-monthly documents ignored
  assert.equal(nextCursor.cvrf['2026-Dec'], '2026-12-20T01:04:40Z');
  const again = await fetchFrom('microsoft', ROUTES, { cursor: nextCursor });
  assert.ok(!again.calls.some((c) => c.includes('/cvrf/2026-Dec')));
});

// Feed with >=10 items, all newer than the window start: retention gap.
const gapFeed = (makeItem) => `<?xml version="1.0"?><rss version="2.0"><channel>${Array.from({ length: 10 }, (_, i) => makeItem(i)).join('')}</channel></rss>`;

test('cisa-advisories: RSS retention gap is recovered from the advisory index with bounded detail fetches', async () => {
  const rss = gapFeed((i) => `<item><title>Item ${i}</title><link>https://www.cisa.gov/news-events/alerts/2026/12/18/item-${i}</link><description>x</description><pubDate>Fri, 18 Dec 2026 12:00:00 +0000</pubDate><guid>/node/${i}</guid></item>`);
  const routes = { 'https://www.cisa.gov/cybersecurity-advisories/all.xml': { text: rss },
    'https://www.cisa.gov/news-events/cybersecurity-advisories?page=0': { text: fixture('cisa-index-page0.html') },
    'https://www.cisa.gov/news-events/cybersecurity-advisories/aa99-349a': { text: fixture('cisa-gap-detail.html') } };
  const { records, gap, complete, calls } = await fetchFrom('cisa-advisories', routes);
  assert.equal(records.length, 11);
  const recovered = records.find((r) => r.sourceRecordId === 'AA99-349A');
  assert.ok(recovered.campaign.confirmed);
  assert.ok(recovered.urgency.urgent);
  assert.equal(gap, false); // index reached back past the window start
  assert.equal(complete, true);
  assert.ok(!calls.some((c) => c.endsWith('/older')));
  const known = await fetchFrom('cisa-advisories', routes, { isKnown: (id) => id === 'AA99-349A' });
  assert.equal(known.records.length, 10);
});

test('aws: RSS retention gap is recovered from the bulletin archive JSON', async () => {
  const rss = gapFeed((i) => `<item><link>https://aws.amazon.com/security/security-bulletins/rss/2099-0${50 + i}-aws/</link><guid>g${i}</guid><title>CVE-2099-50${50 + i} - Issue ${i}</title><description>&lt;b&gt;Bulletin ID:&lt;/b&gt; 2099-0${50 + i}-AWS</description><pubDate>Sat, 19 Dec 2026 19:50:02 +0000</pubDate></item>`);
  const routes = { 'https://aws.amazon.com/security/security-bulletins/rss/feed/': { text: rss },
    'https://aws.amazon.com/security/security-bulletins/': { text: fixture('aws-archive.html') },
    'https://aws.amazon.com/security/security-bulletins/2099-049-aws/': { text: fixture('aws-detail.html') } };
  const { records, gap } = await fetchFrom('aws', routes);
  const recovered = records.find((r) => r.sourceRecordId === '2099-049-AWS');
  assert.ok(recovered);
  assert.deepEqual(recovered.aliases, ['CVE-2099-5049', 'AWS-2099-049-AWS']);
  assert.ok(recovered.mitigation.text.includes('upgrade'));
  assert.equal(records.filter((r) => r.sourceRecordId === '2099-050-AWS').length, 1);
  assert.equal(gap, false);
});

test('aws: bulletin id alias and cloud audience', async () => {
  const { records } = await fetchFrom('aws');
  assert.deepEqual(records[0].aliases, ['CVE-2099-5001', 'AWS-2099-001-AWS']);
  assert.ok(records[0].affected.audience.includes('cloud'));
});

test('github: Link-header pagination, GHSA+CVE aliases, withdrawn advisories', async () => {
  const { records, calls, complete } = await fetchFrom('github');
  assert.equal(calls.length, 2);
  assert.equal(complete, true);
  assert.deepEqual(records[0].aliases, ['GHSA-AAAA-BBBB-CCCC', 'CVE-2099-6001']);
  assert.equal(records[0].severity.cvss, 9.8);
  assert.match(records[0].mitigation.text, /1\.2\.3/);
  assert.equal(records[1].withdrawn, true);
});

test('malformed feeds raise PARSER_CHANGED instead of an empty success', async () => {
  const html = { text: '<html>maintenance page</html>' };
  for (const [id, route] of [['cisa-advisories', 'https://www.cisa.gov/'], ['apple', 'https://support.apple.com/'], ['nist-pqc', 'https://csrc.nist.gov/'], ['google-android', 'https://source.android.com/']]) {
    await assert.rejects(fetchFrom(id, { [route]: html }), (e) => e.code === 'PARSER_CHANGED', id);
  }
  await assert.rejects(fetchFrom('cisa-kev', { 'https://www.cisa.gov/': { text: '{"nope":1}' } }), (e) => e.code === 'PARSER_CHANGED');
});

test('URL validation: https-only allowlist, no credentials, no odd ports', () => {
  const opts = { allowHosts: ['www.cisa.gov'] };
  assert.ok(validateUrl('https://www.cisa.gov/x', opts));
  for (const bad of ['http://www.cisa.gov/x', 'https://evil.example/', 'https://user:pw@www.cisa.gov/', 'https://www.cisa.gov:8443/', 'file:///etc/passwd', 'not a url']) {
    assert.throws(() => validateUrl(bad, opts), (e) => e.code === 'BLOCKED_URL', bad);
  }
  assert.throws(() => validateUrl('https://www.ic3.gov/other', { allowHosts: ['www.ic3.gov'], allowPaths: ['/PSA/'] }));
  for (const ip of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '192.168.1.1', '172.20.0.1', '::1', 'fd00::1', '::ffff:127.0.0.1']) assert.ok(isPrivateAddress(ip), ip);
  assert.equal(isPrivateAddress('8.8.8.8'), false);
});

function fakeFetch(handlers) {
  const seen = [];
  const impl = async (url, init) => {
    seen.push({ url, headers: init.headers });
    const h = handlers[url];
    return new Response(h.status === 304 ? null : (h.body ?? ''), { status: h.status ?? 200, headers: h.headers ?? {} });
  };
  impl.seen = seen;
  return impl;
}
const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

test('safe fetch: redirects are re-validated (SSRF) and secrets stay on the origin host', async () => {
  const toPrivate = createHttp({ fetchImpl: fakeFetch({ 'https://a.example/': { status: 302, headers: { location: 'https://b.example/x' } }, 'https://b.example/x': { body: 'ok' } }),
    lookup: async (h) => [{ address: h === 'b.example' ? '10.0.0.5' : '93.184.216.34', family: 4 }] });
  await assert.rejects(toPrivate('https://a.example/', { allowHosts: ['a.example', 'b.example'] }), (e) => e.code === 'BLOCKED_URL');

  const offList = createHttp({ fetchImpl: fakeFetch({ 'https://a.example/': { status: 301, headers: { location: 'https://evil.example/' } } }), lookup: publicDns });
  await assert.rejects(offList('https://a.example/', { allowHosts: ['a.example'] }), (e) => e.code === 'BLOCKED_URL');

  const ff = fakeFetch({ 'https://a.example/': { status: 302, headers: { location: 'https://b.example/y' } }, 'https://b.example/y': { body: 'fine' } });
  const ok = createHttp({ fetchImpl: ff, lookup: publicDns });
  const res = await ok('https://a.example/', { allowHosts: ['a.example', 'b.example'], secretHeaders: { apiKey: 'nvd-secret' } });
  assert.equal(res.text, 'fine');
  assert.equal(ff.seen[0].headers.apiKey, 'nvd-secret');
  assert.equal(ff.seen[1].headers.apiKey, undefined);
});

test('browser (follow) mode: final URL must be allowlisted; secret headers forbid redirects; no cookies', async () => {
  const seen = [];
  const mk = (finalUrl, status = 200, body = 'ok') => async (url, init) => { seen.push(init); const r = new Response(body, { status }); Object.defineProperty(r, 'url', { value: finalUrl }); return r; };
  const offsite = createHttp({ fetchImpl: mk('https://evil.example/landing'), redirectMode: 'follow' });
  await assert.rejects(offsite('https://a.example/x', { allowHosts: ['a.example'] }), (e) => e.code === 'BLOCKED_URL');
  const fine = createHttp({ fetchImpl: mk('https://a.example/y'), redirectMode: 'follow' });
  assert.equal((await fine('https://a.example/x', { allowHosts: ['a.example'] })).text, 'ok');
  await fine('https://a.example/x', { allowHosts: ['a.example'], secretHeaders: { apiKey: 'nvd' } });
  assert.equal(seen.at(-1).redirect, 'error');
  assert.equal(seen.at(-2).redirect, 'follow');
  assert.ok(seen.every((i) => i.credentials === 'omit'));
});

test('safe fetch: empty 200 body is reported as unavailable, not as a parser change', async () => {
  const http = createHttp({ lookup: publicDns, fetchImpl: fakeFetch({ 'https://a.example/empty': { body: '' } }) });
  await assert.rejects(http('https://a.example/empty', { allowHosts: ['a.example'] }), (e) => e.code === 'SOURCE_UNAVAILABLE' && /empty response/.test(e.message));
});

test('safe fetch: size cap, rate limit with Retry-After, 403 not bypassed, 304', async () => {
  const http = createHttp({ lookup: publicDns, fetchImpl: fakeFetch({
    'https://a.example/big': { body: 'x'.repeat(5000) },
    'https://a.example/429': { status: 429, headers: { 'retry-after': '120' } },
    'https://a.example/403': { status: 403 },
    'https://a.example/304': { status: 304 },
  }) });
  const o = { allowHosts: ['a.example'] };
  await assert.rejects(http('https://a.example/big', { ...o, maxBytes: 1000 }), (e) => e.code === 'TOO_LARGE');
  await assert.rejects(http('https://a.example/429', o), (e) => e.code === 'RATE_LIMITED' && e.retryAfterSeconds === 120);
  await assert.rejects(http('https://a.example/403', o), (e) => e.code === 'SOURCE_UNAVAILABLE');
  assert.equal((await http('https://a.example/304', o)).notModified, true);
});

test('ingest: watermark + overlap, idempotent re-fetch, per-source failure isolation, rate-limit status', async () => {
  const config = testConfig();
  const store = await memStore();
  const http = createFixtureHttp({ ...ROUTES, 'https://consumer.ftc.gov/blog/gd-rss.xml': new SourceError('RATE_LIMITED', 'slow', { retryAfterSeconds: 60 }), 'https://www.investor.gov/': new SourceError('SOURCE_UNAVAILABLE', '403') });
  const fetcher = liveFetcher({ http, options: { sleep: async () => {} }, isKnownFor: () => () => false });
  const settings = store.getSettings();
  const first = await refreshSources({ store, fetcher, now: NOW, limits: config.limits, settings, mode: 'live' });
  assert.equal(first.complete, false);
  assert.equal(first.sources.find((s) => s.sourceId === 'ftc').status, 'rate_limited');
  assert.equal(first.sources.find((s) => s.sourceId === 'nsa').status, 'disabled');
  assert.equal(first.sources.find((s) => s.sourceId === 'sec').status, 'failed');
  assert.equal(first.sources.find((s) => s.sourceId === 'cisa-kev').status, 'healthy');
  const total = store.db.prepare('SELECT COUNT(*) n FROM source_records').get().n;
  assert.ok(total >= 15);
  const kevCursor = store.getSource('cisa-kev').cursor;
  assert.equal(kevCursor.watermark, '2026-12-19T00:00:00.000Z');

  const second = await refreshSources({ store, fetcher, now: new Date(NOW.getTime() + 3600_000), limits: config.limits, settings, mode: 'live' });
  assert.equal(second.sources.find((s) => s.sourceId === 'cisa-kev').newRecords, 0);
  assert.equal(store.db.prepare('SELECT COUNT(*) n FROM source_records').get().n, total);
  // Joint CISA/NSA advisory and KEV/NVD/Chrome records collapse into shared incidents.
  assert.equal(store.findIncidentByAliases(['CVE-2099-0001']), 'CVE-2099-0001');
  assert.ok(store.incidentRecords('CVE-2099-0001').length >= 2);
});

test('parsers keep comparison text, handle US Eastern DST and reject zoneless dates', async () => {
  const { htmlToText } = await import('../extension/core/sources/parse.js');
  assert.equal(htmlToText('Affects versions < 2.1 of Foo. Upgrade > now. <p>Done</p>'), 'Affects versions < 2.1 of Foo. Upgrade > now. Done');
  assert.equal(parseDate('July 1, 2026 | 9:00AM'), '2026-07-01T13:00:00.000Z'); // EDT
  assert.equal(parseDate('December 21, 2026 | 9:00AM'), '2026-12-21T14:00:00.000Z'); // EST
  assert.equal(parseDate('12/21/2026'), null);
  assert.equal(parseDate('2026-12-09T08:00:00'), '2026-12-09T08:00:00.000Z');
});

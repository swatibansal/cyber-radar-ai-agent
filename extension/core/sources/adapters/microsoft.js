// MSRC Security Update Guide. Two official interfaces:
//  - RSS (one item per CVE revision) for discovery;
//  - CVRF monthly documents for structured evidence: "Exploited:Yes",
//    MSRC severity, CVSS and vendor-fix remediation.
// A CVRF document (~25 MB) is only downloaded when the updates list shows it
// changed since our last fetch. Chromium CVEs re-published for Edge are
// skipped (google-chrome is the original source).
import { parseFeed, parseDate, inWindow, parseJson } from '../parse.js';
import { nextWatermark } from '../common.js';
import { extractFacts, classifyAudience, classifyCategories, isCveId } from '../../evidence.js';

const RSS = 'https://api.msrc.microsoft.com/update-guide/rss';
const UPDATES = 'https://api.msrc.microsoft.com/cvrf/v3.0/updates';
const HOSTS = ['api.msrc.microsoft.com'];
const MAX_DOCS = 2;

const mitigationFor = (cve, kb) => ({ text: `Install the Microsoft security update for ${cve}${kb ? ` (KB${kb})` : ''} via Windows Update / Microsoft Update.`, provenance: 'microsoft' });

function rssRecords(xml, since) {
  const records = [];
  for (const item of parseFeed(xml)) {
    const cve = String(item.id).trim().toUpperCase();
    const publishedAt = parseDate(item.published);
    if (!isCveId(cve) || !inWindow(publishedAt, since)) continue;
    if (/assigned by Chrome/i.test(item.text) || /^Chromium\b/i.test(item.title)) continue;
    const text = `${item.title}. ${item.text}`;
    const revision = item.extra.revision ? Number(item.extra.revision) : 1;
    records.push({
      sourceId: 'microsoft',
      sourceRecordId: `${cve}@${revision}`,
      canonicalUrl: `https://msrc.microsoft.com/update-guide/vulnerability/${cve}`,
      title: item.title,
      publishedAt,
      type: 'vulnerability',
      aliases: [cve],
      categories: classifyCategories(text),
      affected: { products: [item.title.replace(/^CVE-\d{4}-\d+:?\s*/, '').slice(0, 120)], audience: classifyAudience(item.title, ['enterprise']) },
      facts: { ...extractFacts(text, 'microsoft'), mitigation: mitigationFor(cve) },
      excerpt: item.text,
    });
  }
  return records;
}

// Exploited or MSRC-critical vulnerabilities revised inside the window.
export function cvrfRecords(doc, since) {
  const records = [];
  for (const v of doc.Vulnerability || []) {
    const cve = String(v.CVE || '').toUpperCase();
    if (!isCveId(cve)) continue;
    const revised = parseDate(v.RevisionHistory?.at(-1)?.Date ? `${v.RevisionHistory.at(-1).Date}Z`.replace(/ZZ$/, 'Z') : null);
    if (!inWindow(revised, since)) continue;
    const exploitability = (v.Threats || []).find((t) => t.Type === 1)?.Description?.Value ?? '';
    const severity = (v.Threats || []).find((t) => t.Type === 3)?.Description?.Value ?? null;
    const title = v.Title?.Value ?? cve;
    if (/^Chromium\b/i.test(title)) continue;
    const exploited = /Exploited:\s*Yes/i.test(exploitability);
    if (!exploited && !/critical/i.test(severity ?? '')) continue; // keep the batch bounded
    const kb = (v.Remediations || []).find((r) => r.Type === 2 && /^\d{6,8}$/.test(r.Description?.Value ?? ''))?.Description?.Value;
    const hasFix = (v.Remediations || []).some((r) => r.Type === 2);
    const text = `${title}. MSRC exploitability: ${exploitability}. Severity: ${severity ?? 'unknown'}.`;
    const facts = extractFacts(text, 'microsoft');
    const score = Number(v.CVSSScoreSets?.[0]?.BaseScore);
    records.push({
      sourceId: 'microsoft',
      sourceRecordId: `${cve}@cvrf:${revised}`,
      canonicalUrl: `https://msrc.microsoft.com/update-guide/vulnerability/${cve}`,
      title: `${cve} ${title}`,
      publishedAt: revised,
      type: 'vulnerability',
      aliases: [cve],
      categories: classifyCategories(title),
      affected: { products: [title.slice(0, 120)], audience: classifyAudience(title, ['enterprise']) },
      severity: { cvss: Number.isFinite(score) && score > 0 ? score : null, vector: v.CVSSScoreSets?.[0]?.Vector ?? null, vendorLabel: severity, provenance: 'MSRC CVRF' },
      facts: { ...facts, exploitation: exploited ? { status: 'confirmed', phrase: `MSRC: ${exploitability}` } : facts.exploitation, mitigation: hasFix ? mitigationFor(cve, kb) : null },
      excerpt: text,
    });
  }
  return records;
}

export default {
  id: 'microsoft',
  version: '2',
  async fetchUpdates({ cursor, since, signal, http }) {
    const res = await http(RSS, { allowHosts: HOSTS, maxBytes: 12_000_000, signal, accept: 'application/rss+xml, application/xml' });
    const records = rssRecords(res.text, since);

    // CVRF: only months whose document changed since we last read it.
    const seenDocs = { ...(cursor?.cvrf ?? {}) };
    const updates = parseJson((await http(UPDATES, { allowHosts: HOSTS, maxBytes: 5_000_000, signal, accept: 'application/json' })).text, 'microsoft');
    // Only recent monthly security-update documents; old documents (e.g. "1999-Sep"
    // release notes) are still revised occasionally but carry no new advisories.
    const recent = new Date(Date.parse(since) - 62 * 86400_000).toISOString();
    const changed = (updates.value || [])
      .filter((u) => /^\d{4}-[A-Z][a-z]{2}$/.test(u.ID) && inWindow(parseDate(u.InitialReleaseDate), recent)
        && inWindow(parseDate(u.CurrentReleaseDate), since) && seenDocs[u.ID] !== u.CurrentReleaseDate)
      .sort((a, b) => String(b.CurrentReleaseDate).localeCompare(String(a.CurrentReleaseDate)))
      .slice(0, MAX_DOCS);
    for (const u of changed) {
      const doc = parseJson((await http(u.CvrfUrl, { allowHosts: HOSTS, allowPaths: ['/cvrf/'], maxBytes: 60_000_000, signal, accept: 'application/json' })).text, 'microsoft');
      records.push(...cvrfRecords(doc, since));
      seenDocs[u.ID] = u.CurrentReleaseDate;
    }
    return { records, nextCursor: { ...nextWatermark(cursor, records.map((r) => r.publishedAt)), cvrf: seenDocs }, complete: true };
  },
};

// Version-controlled official source registry (CLAUDE.md §7.1).
// `endpointVerified` records whether the exact feed URL/format was observed
// during implementation (2026-12-21). `liveSmoke` is filled by `npm run smoke`
// results in the README Status section — a source is only "covered" after fixture tests AND
// a passing live smoke check.
import cisaKev from './adapters/cisa-kev.js';
import nistNvd from './adapters/nist-nvd.js';
import cisaAdvisories from './adapters/cisa-advisories.js';
import nsa from './adapters/nsa.js';
import nistPqc from './adapters/nist-pqc.js';
import fbiIc3 from './adapters/fbi-ic3.js';
import ftc from './adapters/ftc.js';
import sec from './adapters/sec.js';
import treasuryOfac from './adapters/treasury-ofac.js';
import apple from './adapters/apple.js';
import googleChrome from './adapters/google-chrome.js';
import googleAndroid from './adapters/google-android.js';
import microsoft from './adapters/microsoft.js';
import aws from './adapters/aws.js';
import github from './adapters/github.js';

const VERIFIED = '2026-12-21';

export const SOURCES = [
  { id: 'cisa-kev', owner: 'CISA', authority: 'government', scope: 'Known exploited CVEs', mode: 'json', cadenceMinutes: 240,
    entry: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', terms: 'US government public data', endpointVerified: true, lastVerified: VERIFIED, adapter: cisaKev },
  { id: 'nist-nvd', owner: 'NIST', authority: 'enrichment', scope: 'CVE/CVSS enrichment (not exploitation evidence)', mode: 'json-api', cadenceMinutes: 240,
    entry: 'https://nvd.nist.gov/developers/vulnerabilities', terms: 'NVD API terms; rate limited (5 req/30 s without key)', endpointVerified: true, lastVerified: VERIFIED, adapter: nistNvd },
  { id: 'cisa-advisories', owner: 'CISA', authority: 'government', scope: 'Campaigns, ransomware, breaches, ICS advisories', mode: 'rss', cadenceMinutes: 240,
    entry: 'https://www.cisa.gov/news-events/cybersecurity-advisories', terms: 'US government public data', endpointVerified: true, lastVerified: VERIFIED, adapter: cisaAdvisories,
    knownGaps: 'Advisory index page is not cross-checked yet; RSS only.' },
  { id: 'nsa', enabled: false, owner: 'NSA', authority: 'government', scope: 'Nation-state campaigns, joint advisories', mode: 'rss', cadenceMinutes: 240,
    entry: 'https://www.nsa.gov/Cybersecurity/Cybersecurity-Advisories-Guidance/', terms: 'US government public data', endpointVerified: false, lastVerified: VERIFIED, adapter: nsa,
    knownGaps: 'DISABLED (owner decision 2026-12-22): HTTP 200 with empty body (automated-access protection). Not bypassed; joint NSA/CISA advisories still arrive via cisa-advisories (shared AA alias).' },
  { id: 'nist-pqc', owner: 'NIST CSRC', authority: 'government', scope: 'PQC standards; urgent cryptographic issues only', mode: 'html-index', cadenceMinutes: 1440,
    entry: 'https://csrc.nist.gov/projects/post-quantum-cryptography', terms: 'US government public data', endpointVerified: true, lastVerified: VERIFIED, adapter: nistPqc,
    knownGaps: 'No CSRC RSS feed found; parses the CSRC news index (slower daily cadence, stable standards source).' },
  { id: 'fbi-ic3', owner: 'FBI IC3', authority: 'government', scope: 'Fraud, impersonation, SIM swap, account theft, crypto scams', mode: 'rss+detail', cadenceMinutes: 240,
    entry: 'https://www.ic3.gov/PSA', terms: 'US government public data', endpointVerified: true, lastVerified: VERIFIED, adapter: fbiIc3 },
  { id: 'ftc', owner: 'FTC', authority: 'government', scope: 'Consumer fraud, identity theft, phishing', mode: 'rss', cadenceMinutes: 240,
    entry: 'https://consumer.ftc.gov/consumer-alerts', terms: 'US government public data', endpointVerified: true, lastVerified: VERIFIED, adapter: ftc },
  { id: 'sec', owner: 'SEC Investor.gov', authority: 'government', scope: 'Investment account compromise, crypto scams (no market analysis)', mode: 'html-index', cadenceMinutes: 240,
    entry: 'https://www.investor.gov/introduction-investing/general-resources/news-alerts/alerts-bulletins', terms: 'US government public data', endpointVerified: true, lastVerified: VERIFIED, adapter: sec,
    knownGaps: 'Index HTML parse; navigation links filtered. Live smoke passed 2026-12-22.' },
  { id: 'treasury-ofac', owner: 'US Treasury OFAC', authority: 'government', scope: 'Cyber-related sanctions actions and advisories', mode: 'html-index', cadenceMinutes: 240,
    entry: 'https://ofac.treasury.gov/sanctions-programs-and-country-information/sanctions-related-to-significant-malicious-cyber-enabled-activities', terms: 'US government public data', endpointVerified: true, lastVerified: VERIFIED, adapter: treasuryOfac,
    knownGaps: 'No RSS; routine designations are informational by policy.' },
  { id: 'apple', owner: 'Apple', authority: 'vendor', scope: 'iOS, iPadOS, macOS, Safari security releases', mode: 'html-index+detail', cadenceMinutes: 240,
    entry: 'https://support.apple.com/en-us/100100', terms: 'Public vendor page', endpointVerified: true, lastVerified: VERIFIED, adapter: apple },
  { id: 'google-chrome', owner: 'Google', authority: 'vendor', scope: 'Chrome security fixes and zero-days', mode: 'atom', cadenceMinutes: 240,
    entry: 'https://chromereleases.googleblog.com/', terms: 'Public vendor blog', endpointVerified: true, lastVerified: VERIFIED, adapter: googleChrome },
  { id: 'google-android', owner: 'Google', authority: 'vendor', scope: 'Android platform security bulletins', mode: 'html-index+detail', cadenceMinutes: 240,
    entry: 'https://source.android.com/docs/security/bulletin', terms: 'Public vendor page', endpointVerified: true, lastVerified: VERIFIED, adapter: googleAndroid },
  { id: 'microsoft', owner: 'Microsoft MSRC', authority: 'vendor', scope: 'Windows, Office, Edge, cloud CVEs', mode: 'rss', cadenceMinutes: 240,
    entry: 'https://msrc.microsoft.com/update-guide', terms: 'Public vendor data', endpointVerified: true, lastVerified: VERIFIED, adapter: microsoft,
    knownGaps: 'RSS has no exploitation field; exploitation evidence comes from KEV via CVE alias. CVRF/CSAF not yet used.' },
  { id: 'aws', owner: 'AWS', authority: 'vendor', scope: 'Cloud security bulletins', mode: 'rss', cadenceMinutes: 240,
    entry: 'https://aws.amazon.com/security/security-bulletins/', terms: 'Public vendor feed', endpointVerified: true, lastVerified: VERIFIED, adapter: aws,
    knownGaps: 'RSS retention is limited; gaps beyond retention are flagged, archive catch-up not implemented.' },
  { id: 'github', owner: 'GitHub', authority: 'vendor', scope: 'Reviewed open-source supply-chain advisories (critical)', mode: 'json-api', cadenceMinutes: 240,
    entry: 'https://github.com/advisories', terms: 'GitHub API terms; 60 req/h unauthenticated', endpointVerified: true, lastVerified: VERIFIED, adapter: github },
];

export const SOURCE_BY_ID = Object.fromEntries(SOURCES.map((s) => [s.id, s]));
// Disabled sources are shown explicitly as 'disabled' and never counted as covered.
export const isEnabled = (s) => s.enabled !== false;

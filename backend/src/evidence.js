// Deterministic evidence extraction from official source text.
// Allowlisted phrases, sentence-scoped, with negation handling. If a fact
// cannot be reliably established it stays unknown — the policy then refuses
// to auto-alert. The LLM never sets these facts.

const MAX_TEXT = 40_000;

export const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/g;
export const isCveId = (s) => /^CVE-\d{4}-\d{4,7}$/.test(s);

export function findCves(text) {
  return [...new Set((String(text).slice(0, MAX_TEXT).match(CVE_RE) || []))];
}

export function sentences(text) {
  return String(text).slice(0, MAX_TEXT).split(/(?<=[.!?])\s+|\n+/).map((s) => s.trim()).filter(Boolean);
}

const NEGATION = /\b(no evidence|not aware|not been exploited|not exploited|no indication|no known|unconfirmed|has not|have not|is not being|are not being|no reports?|isn't|aren't|without evidence)\b/i;

// Exploitation statements. Generic phrases apply to every authoritative
// source; vendor-specific standard phrasing is allowlisted per source.
const EXPLOITATION = {
  generic: [/\bactively exploited\b/i, /\bactive exploitation\b/i, /\bexploited in the wild\b/i, /\bexploitation in the wild\b/i, /\bare exploiting\b/i, /\bactively exploiting\b/i],
  apple: [/\bApple is aware of a report that this issue may have been (actively )?exploited\b/i],
  'google-chrome': [/\bGoogle is aware (?:that an exploit|of reports that an exploit) for CVE-\d{4}-\d+ exists in the wild\b/i],
  'google-android': [/\bmay be under limited,? targeted exploitation\b/i],
  microsoft: [/\bExploitation Detected\b/i, /\bExploited:\s*Yes\b/i],
};
const REPORTED = [/\breports? of (exploitation|attacks)\b/i, /\bproof[- ]of[- ]concept\b/i, /\bexploit code is (publicly )?available\b/i];

const URGENT = [/\bimmediately\b/i, /\bas soon as possible\b/i, /\burgent(ly)?\b/i, /\bwithout delay\b/i, /\b(update|patch|upgrade) now\b/i, /\bact now\b/i, /\bemergency directive\b/i];

const SEVERE = [/\barbitrary code\b/i, /\bremote code execution\b/i, /\bexecute (arbitrary |malicious )?code\b/i, /\btake (full )?control\b/i, /\baccount takeover\b/i, /\btake over (your |their |victims' )?accounts?\b/i,
  /\bsteal(s|ing)? (credentials|passwords|money|funds|cryptocurrency|personal)\b/i, /\bdrain(ed|ing)? (wallets?|accounts?|funds)\b/i, /\bsandbox escape\b/i, /\bransomware\b/i, /\belevat(e|ion of) privileges?\b/i,
  /\bkernel privileges\b/i, /\bauthentication bypass\b/i, /\bidentity theft\b/i, /\bstolen (funds|credentials|cryptocurrency)\b/i, /\blos(t|ses) of (more than )?\$/i];

const CAMPAIGN = [/\b(are|is) (actively )?targeting\b/i, /\bongoing (campaign|activity|scheme|attacks?)\b/i, /\bhave compromised\b/i, /\bhas compromised\b/i, /\bobserved (threat actors|actors|criminals|scammers)\b/i,
  /\b(threat actors|criminals|scammers|fraudsters|actors) (are|have been) (using|impersonating|sending|exploiting|targeting|stealing)\b/i, /\bwarning the public\b/i, /\bwarns? (the public|consumers|individuals)\b/i, /\bconfirmed (breach|compromise|intrusion)\b/i];

const PROTECTIVE = /\b(should|recommends?|urges?|encourages?|advises?|instructs?|must)\b.{0,40}\b(update|install|upgrade|patch|apply|enable|disable|change|reset|verify|contact|report|avoid|block|remove|revoke|rotate|review|use|do not|never)\b/i;

const CRYPTO_COMPROMISE = [/\b(private keys?|signing keys?|root keys?) (were|was|have been|has been) (compromised|stolen|exposed)\b/i, /\bcertificate authority (was |has been )?compromised\b/i, /\bpractical (attack|break) (against|on) (ML-KEM|ML-DSA|SLH-DSA|RSA|ECDSA|AES)\b/i];

function matchSentence(text, patterns) {
  for (const s of sentences(text)) {
    if (patterns.some((p) => p.test(s)) && !NEGATION.test(s)) return s.slice(0, 300);
  }
  return null;
}

// Returns facts with provenance. Unknown stays unknown.
export function extractFacts(text, sourceId) {
  const t = String(text || '').slice(0, MAX_TEXT);
  const exploitPatterns = [...EXPLOITATION.generic, ...(EXPLOITATION[sourceId] || [])];
  const exploitPhrase = matchSentence(t, exploitPatterns);
  const reportedPhrase = exploitPhrase ? null : matchSentence(t, REPORTED);
  const negatedExploit = !exploitPhrase && sentences(t).some((s) => exploitPatterns.some((p) => p.test(s)) && NEGATION.test(s));
  const urgentPhrase = matchSentence(t, URGENT);
  const severePhrase = matchSentence(t, SEVERE);
  const campaignPhrase = matchSentence(t, CAMPAIGN);
  const protective = matchSentence(t, [PROTECTIVE]);
  const cryptoPhrase = matchSentence(t, CRYPTO_COMPROMISE);
  return {
    exploitation: exploitPhrase
      ? { status: 'confirmed', phrase: exploitPhrase }
      : negatedExploit
        ? { status: 'denied', phrase: null }
        : { status: reportedPhrase ? 'reported' : 'unknown', phrase: reportedPhrase },
    urgency: { urgent: Boolean(urgentPhrase), phrase: urgentPhrase },
    consequence: { severe: Boolean(severePhrase), phrase: severePhrase },
    campaign: { confirmed: Boolean(campaignPhrase), phrase: campaignPhrase },
    mitigation: protective ? { text: protective, provenance: sourceId } : null,
    cryptoCompromise: { confirmed: Boolean(cryptoPhrase), phrase: cryptoPhrase },
  };
}

// For a vendor bulletin with many CVEs, return only the CVEs that an
// allowlisted exploitation statement refers to (statement then nearest CVE,
// or "CVE ... may be under limited, targeted exploitation").
export function exploitedCves(text, sourceId) {
  const t = String(text || '').slice(0, MAX_TEXT);
  const out = new Set();
  for (const p of [...EXPLOITATION.generic, ...(EXPLOITATION[sourceId] || [])]) {
    const re = new RegExp(p.source, 'gi');
    let m;
    while ((m = re.exec(t))) {
      const sentenceStart = Math.max(t.lastIndexOf('.', m.index), t.lastIndexOf('\n', m.index)) + 1;
      const sentence = t.slice(sentenceStart, m.index + m[0].length);
      if (NEGATION.test(sentence)) continue;
      const inSentence = sentence.match(CVE_RE);
      if (inSentence) { inSentence.forEach((c) => out.add(c)); continue; }
      const after = t.slice(m.index, m.index + 700).match(CVE_RE);
      if (after) out.add(after[0]);
    }
  }
  return [...out];
}

// --- classification ---------------------------------------------------------
const AUDIENCE_KEYWORDS = {
  consumer: /\b(iphone|ipad|ios|ipados|macos|watchos|visionos|safari|android|pixel|chrome|chromium|firefox|edge|windows|microsoft office|outlook|whatsapp|telegram|signal|home routers?|smartphones?|consumers?|individuals|the public|seniors|older adults|parents|students|shoppers|bank accounts?|personal information|crypto(currency)? (wallets?|investors?|users?)|users of)\b/i,
  enterprise: /\b(server|enterprise|exchange server|sharepoint|citrix|fortinet|fortios|ivanti|vmware|cisco|palo alto|juniper|sap|oracle|sonicwall|f5|netscaler|mitel|zimbra|confluence|jira|active directory|organizations|businesses|critical infrastructure|ics|scada|plc)\b/i,
  developer: /\b(npm|pypi|pip|maven|rubygems|crates\.io|nuget|go modules?|composer|github actions|package|library|sdk)\b/i,
  cloud: /\b(aws|amazon|azure|google cloud|gcp|s3|ec2|lambda|iam|kubernetes|cloud)\b/i,
};

export function classifyAudience(text, defaults = []) {
  const out = new Set(defaults);
  for (const [aud, re] of Object.entries(AUDIENCE_KEYWORDS)) if (re.test(String(text || ''))) out.add(aud);
  return [...out];
}

const CATEGORY_KEYWORDS = {
  phishing: /\b(phishing|smishing|vishing|spoofed (emails?|texts?|calls?))\b/i,
  'ai-impersonation': /\b(deepfake|voice clon|ai[- ](generated|powered|assisted)|generative ai|synthetic (voice|media))/i,
  impersonation: /\bimpersonat/i,
  'account-takeover': /\b(account takeover|stolen credentials|credential (theft|stuffing)|password reset|mfa fatigue|session (token|cookie) theft)\b/i,
  fraud: /\b(fraud|scam|scheme|swindl|money mule|investment scam)\b/i,
  'identity-theft': /\bidentity theft\b/i,
  'sim-swap': /\b(sim[- ]swap|port[- ]out|sim hijack)/i,
  mobile: /\b(mobile|smartphone|android|ios|iphone)\b/i,
  ransomware: /\bransomware\b/i,
  malware: /\b(malware|infostealer|info-stealer|trojan|malicious (download|app|extension|package))\b/i,
  breach: /\b(data breach|breach|exfiltrat|leak(ed)? data)\b/i,
  'supply-chain': /\b(supply[- ]chain|compromised (package|dependency|update)|malicious (package|commit))\b/i,
  crypto: /\b(crypto(currency)?|bitcoin|ethereum|wallet|exchange|blockchain|stablecoin|defi)\b/i,
  'ai-security': /\b(llm|large language model|ai (system|model|agent)s?|prompt injection|model poisoning)\b/i,
  cryptography: /\b(post-quantum|pqc|quantum|ml-kem|ml-dsa|slh-dsa|fn-dsa|fips 20[3-6]|cryptograph)/i,
  sanctions: /\b(sanction|designation|ofac)\b/i,
};

export function classifyCategories(text) {
  return Object.entries(CATEGORY_KEYWORDS).filter(([, re]) => re.test(String(text || ''))).map(([c]) => c);
}

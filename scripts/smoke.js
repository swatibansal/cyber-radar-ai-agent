// Live smoke check for source adapters: real HTTPS requests, 7-day window,
// no database writes and no LLM calls. Uses manual redirect validation and
// DNS private-address checks (available in Node, not in the extension).
//   npm run smoke                 # all enabled sources
//   npm run smoke -- --source apple
import { writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { ROOT, env, dnsLookup, arg } from './env.js';
import { SOURCES, isEnabled } from '../extension/core/sources/registry.js';
import { createHttp } from '../extension/core/sources/http.js';
import { makeRecord } from '../extension/core/sources/record.js';

const only = arg('source', null);
const http = createHttp({ lookup: dnsLookup, timeoutMs: 25_000 });
const now = new Date();
const since = new Date(now.getTime() - 7 * 86400_000).toISOString();
const results = [];

for (const source of SOURCES.filter((s) => !only || s.id === only)) {
  if (!isEnabled(source) && !only) {
    results.push({ sourceId: source.id, outcome: 'disabled', message: source.knownGaps ?? 'disabled in registry' });
    console.log(`SKIP ${source.id.padEnd(16)} disabled in registry`);
    continue;
  }
  const started = Date.now();
  try {
    const out = await source.adapter.fetchUpdates({ cursor: null, since, until: now.toISOString(), http, options: { nvdApiKey: env.NVD_API_KEY },
      signal: AbortSignal.timeout(120_000), isKnown: () => false });
    const records = out.records.map((r) => makeRecord(r, { authority: source.authority, retrievedAt: now }));
    results.push({ sourceId: source.id, outcome: 'pass', records: records.length, complete: out.complete, gap: Boolean(out.gap), ms: Date.now() - started,
      sample: records.slice(0, 2).map((x) => ({ id: x.sourceRecordId, title: x.title.slice(0, 90), exploitation: x.exploitation.status })) });
    console.log(`PASS ${source.id.padEnd(16)} ${String(records.length).padStart(4)} records${out.complete ? '' : ' (partial)'}${out.gap ? ' GAP' : ''}  ${Date.now() - started} ms`);
  } catch (err) {
    results.push({ sourceId: source.id, outcome: 'fail', code: err.code ?? 'ADAPTER_ERROR', message: String(err.message).slice(0, 200), ms: Date.now() - started });
    console.log(`FAIL ${source.id.padEnd(16)} ${err.code ?? 'ADAPTER_ERROR'}: ${String(err.message).slice(0, 160)}`);
  }
}

mkdirSync(path.join(ROOT, 'data'), { recursive: true });
const file = path.join(ROOT, 'data', 'smoke-results.json');
writeFileSync(file, JSON.stringify({ ranAt: now.toISOString(), results }, null, 2));
const enabled = results.filter((r) => r.outcome !== 'disabled');
console.log(`\n${enabled.filter((r) => r.outcome === 'pass').length}/${enabled.length} enabled sources passed. Details: ${file}`);
process.exitCode = enabled.every((r) => r.outcome === 'pass') ? 0 : 1;

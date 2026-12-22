// Live smoke check for source adapters: real HTTPS requests through the same
// safe fetch, 7-day window, no database writes and no LLM calls.
//   npm run smoke                 # all 15 sources
//   npm run smoke -- --source apple
// Results are written to data/smoke-results.json; copy outcomes into PROGRESS.md.
import { writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { loadConfig, BACKEND_DIR } from './config.js';
import { SOURCES, isEnabled } from './sources/registry.js';
import { createHttp } from './sources/http.js';
import { makeRecord } from './sources/record.js';

const config = loadConfig();
const only = process.argv.includes('--source') ? process.argv[process.argv.indexOf('--source') + 1] : null;
const http = createHttp({ timeoutMs: config.limits.sourceTimeoutMs });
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
    const out = await source.adapter.fetchUpdates({ cursor: null, since, until: now.toISOString(), http, options: { nvdApiKey: config.nvdApiKey },
      signal: AbortSignal.timeout(120_000), isKnown: () => false });
    const records = out.records.map((r) => makeRecord(r, { authority: source.authority, retrievedAt: now }));
    const r = { sourceId: source.id, outcome: 'pass', records: records.length, complete: out.complete, gap: Boolean(out.gap), ms: Date.now() - started,
      sample: records.slice(0, 2).map((x) => ({ id: x.sourceRecordId, title: x.title.slice(0, 90), exploitation: x.exploitation.status })) };
    results.push(r);
    console.log(`PASS ${source.id.padEnd(16)} ${String(records.length).padStart(4)} records${out.complete ? '' : ' (partial)'}${r.gap ? ' GAP' : ''}  ${r.ms} ms`);
  } catch (err) {
    results.push({ sourceId: source.id, outcome: 'fail', code: err.code ?? 'ADAPTER_ERROR', message: String(err.message).slice(0, 200), ms: Date.now() - started });
    console.log(`FAIL ${source.id.padEnd(16)} ${err.code ?? 'ADAPTER_ERROR'}: ${String(err.message).slice(0, 160)}`);
  }
}

mkdirSync(path.join(BACKEND_DIR, 'data'), { recursive: true });
const file = path.join(BACKEND_DIR, 'data', 'smoke-results.json');
writeFileSync(file, JSON.stringify({ ranAt: now.toISOString(), results }, null, 2));
const enabled = results.filter((r) => r.outcome !== 'disabled');
console.log(`\n${enabled.filter((r) => r.outcome === 'pass').length}/${enabled.length} enabled sources passed. Details: ${file}`);
process.exitCode = enabled.every((r) => r.outcome === 'pass') ? 0 : 1;

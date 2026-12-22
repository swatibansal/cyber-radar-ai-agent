// A run = deterministic source prefetch + up to N bounded agent sessions over
// a shared persisted backlog. Each session has its own fresh, untruncated
// message history. One run at a time (lease); terminal status is always saved.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { runAgent } from './agent.js';
import { createToolRegistry, createSessionContext } from './tools.js';
import { createLlmClient, createMockClient, LlmError } from './llm.js';
import { refreshSources, scenarioFetcher, liveFetcher } from './sources/ingest.js';
import { createHttp } from './sources/http.js';
import { lookupCve } from './sources/adapters/nist-nvd.js';
import { BACKEND_DIR } from './config.js';
import { effectiveConfig } from './credentials.js';

export function loadScenario(name) {
  if (!/^[a-z0-9-]+$/.test(name)) throw new Error('Invalid scenario name');
  return JSON.parse(readFileSync(path.join(BACKEND_DIR, 'test', 'fixtures', 'scenarios', `${name}.json`), 'utf8'));
}

// Wire the real or mock dependencies from configuration.
export function defaultDeps(config, store, creds = null) {
  if (config.mockMode) {
    return {
      clientFactory: () => createMockClient(),
      fetcherFor: (now) => scenarioFetcher(loadScenario(config.mockScenario), now),
      enrich: null,
    };
  }
  const http = createHttp({ timeoutMs: config.limits.sourceTimeoutMs });
  const isKnownFor = (sourceId) => (recordId) => Boolean(store.db.prepare('SELECT 1 FROM source_records WHERE source_id = ? AND source_record_id = ? LIMIT 1').get(sourceId, recordId));
  return {
    // Resolved at run time so keys saved from the extension apply immediately.
    clientFactory: (provider) => createLlmClient(provider, effectiveConfig(config, creds)),
    extraSecrets: () => creds?.allKeys() ?? [],
    fetcherFor: () => liveFetcher({ http, options: { nvdApiKey: config.nvdApiKey }, isKnownFor }),
    enrich: (cveId) => lookupCve(cveId, { http, apiKey: config.nvdApiKey }),
  };
}

export function createRunner({ store, config, deps, clock = () => new Date() }) {
  const running = new Map();
  const baseSecrets = [config.openaiApiKey, config.anthropicApiKey, config.googleApiKey, config.nvdApiKey, config.pairingToken];

  function startRun({ trigger }) {
    const now = clock();
    store.recoverAbandonedRuns(now);
    const active = store.activeRun();
    if (active) return { conflict: true, runId: active };
    const owner = `pending_${now.getTime()}_${Math.random().toString(36).slice(2)}`;
    const ttl = config.limits.runBudgetMs + 120_000;
    if (!store.acquireLease('run', owner, ttl, now)) return { conflict: true, runId: store.activeRun() };
    const runId = store.createRun({ trigger, mode: config.mode, now });
    store.transferLease('run', owner, runId); // the lease is now owned by the run id
    const promise = execute(runId, trigger).finally(() => { store.releaseLease('run', runId); running.delete(runId); });
    running.set(runId, promise);
    return { conflict: false, runId };
  }

  async function execute(runId, trigger) {
    const started = Date.now();
    const runSignal = AbortSignal.timeout(config.limits.runBudgetMs);
    let session = 0;
    const trace = (type, data) => store.appendTrace(runId, session, type, data, Date.now() - started);
    const secrets = [...baseSecrets, ...(deps.extraSecrets?.() ?? [])]; // redacted from every trace event
    try {
      const now = clock();
      const settings = store.getSettings();
      const provider = config.mockMode ? 'mock' : (settings.llmProvider || config.defaultLlmProvider);
      let client;
      try { client = deps.clientFactory(provider); }
      catch (err) {
        const msg = err instanceof LlmError ? err.message : 'LLM client could not be created';
        trace('decision_summary', { status: 'failed', reason: 'LLM_NOT_CONFIGURED', provider, message: msg });
        store.updateRun(runId, { status: 'failed', finished_at: clock().toISOString(), error: `LLM_NOT_CONFIGURED: ${msg}` });
        return;
      }

      // 1. Deterministic prefetch (manual runs refresh every source).
      const coverage = await refreshSources({ store, fetcher: deps.fetcherFor(now), now, signal: runSignal, force: trigger === 'manual',
        limits: config.limits, settings, mode: config.mode });
      trace('ingest', { mode: config.mode, provider, coverage, inbox: store.inboxCount(), incidentStates: store.countIncidentsByState() });

      // 2. Bounded agent sessions over the shared backlog.
      const usage = { calls: 0, prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 };
      const results = [];
      const offeredInRun = new Set();
      const registry = createToolRegistry();
      for (session = 1; session <= config.limits.maxSessionsPerRun; session++) {
        if (session > 1 && (!store.inboxCount() || runSignal.aborted)) break;
        const context = createSessionContext({ store, runId, session, mode: config.mode, now: clock(), settings: store.getSettings(), limits: config.limits,
          coverage, enrich: deps.enrich, offeredInRun });
        trace('session_start', { session, inbox: store.inboxCount() });
        const result = await runAgent({ client, registry, trace, context, now: clock(), maxSteps: config.limits.maxStepsPerSession,
          sessionBudgetMs: config.limits.sessionBudgetMs, signal: runSignal, secrets });
        results.push(result);
        for (const k of Object.keys(usage)) usage[k] += result.usage[k] ?? 0;
        if (result.status === 'failed' || context.verified.size === 0) break; // no progress: stop, keep backlog
      }

      // 3. Terminal status: never report success over partial coverage or leftover work.
      const backlog = store.inboxCount();
      const reasons = [...new Set(results.flatMap((r) => r.reasons))];
      if (!coverage.complete) reasons.push('SOURCE_COVERAGE_INCOMPLETE');
      if (backlog) reasons.push(`BACKLOG_REMAINING:${backlog}`);
      const status = results.some((r) => r.status === 'failed') && !results.some((r) => r.status === 'completed') ? 'failed'
        : reasons.length ? 'incomplete' : 'completed';
      const finalText = results.map((r) => r.finalText).filter(Boolean).at(-1) ?? null;
      const summary = status === 'completed' ? finalText : `${status === 'failed' ? 'Check failed' : 'Check incomplete'} (${reasons.join(', ')}). ${finalText ?? ''}`.trim();
      session = 0;
      trace('run_summary', { status, reasons, summary, usage, sessions: results.length, backlog });
      store.updateRun(runId, { status, finished_at: clock().toISOString(), summary, coverage, usage, sessions: results.length, llm_calls: usage.calls,
        error: status === 'failed' ? reasons.join(', ') : null });
      store.pruneTraces({ keepRuns: config.limits.traceRetentionRuns, keepDays: config.limits.traceRetentionDays, now: clock() });
    } catch (err) {
      console.error(`[run ${runId}] unexpected failure:`, err?.message);
      try { trace('decision_summary', { status: 'failed', reason: 'INTERNAL_ERROR' }); } catch { /* ignore */ }
      store.updateRun(runId, { status: 'failed', finished_at: clock().toISOString(), error: 'INTERNAL_ERROR: run aborted; pending candidates retained' });
    }
  }

  return { startRun, wait: (runId) => running.get(runId) ?? Promise.resolve() };
}

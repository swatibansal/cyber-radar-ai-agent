// A run = deterministic source prefetch + up to N bounded agent sessions over
// a shared persisted backlog. Each session has its own fresh, untruncated
// message history. One run at a time (lease); terminal status is always saved.
//
// deps:
//   createClient(provider) -> Promise<{ client, secrets, fallback? }>   (secrets are redacted from traces;
//                             fallback() builds a client for the provider's recommended model)
//   fetcherFor(now) -> source fetcher (live adapters or demo scenario)
//   enrich(cveId) -> NVD record or null
//   onFinished(runId) -> optional hook (persist + deliver notifications)
import { runAgent } from './agent.js';
import { createToolRegistry, createSessionContext } from './tools.js';
import { LlmError } from './llm.js';
import { refreshSources } from './sources/ingest.js';

// Provider failures worth switching models for: overload, rate limit, no reply in time.
const BUSY = /\b(503|529|overloaded|high demand|RATE_LIMITED|TIMEOUT)\b/i;

export function createRunner({ store, config, deps, clock = () => new Date() }) {
  const running = new Map();
  const baseSecrets = [config.nvdApiKey].filter(Boolean);

  function startRun({ trigger }) {
    const now = clock();
    store.recoverAbandonedRuns(now);
    const active = store.activeRun();
    if (active) return { conflict: true, runId: active };
    // Also guard on in-memory state, in case a run outlived its lease.
    if (running.size) return { conflict: true, runId: [...running.keys()][0] };
    const owner = `pending_${now.getTime()}_${Math.random().toString(36).slice(2)}`;
    const ttl = config.limits.runBudgetMs + 120_000;
    if (!store.acquireLease('run', owner, ttl, now)) return { conflict: true, runId: store.activeRun() };
    const runId = store.createRun({ trigger, mode: config.mode, now });
    store.transferLease('run', owner, runId); // the lease is now owned by the run id
    const promise = execute(runId, trigger).finally(async () => {
      store.releaseLease('run', runId);
      running.delete(runId);
      try { await deps.onFinished?.(runId); } catch (e) { console.error(`[run ${runId}] post-run delivery failed:`, e?.message); }
    });
    running.set(runId, promise);
    return { conflict: false, runId };
  }

  async function execute(runId, trigger) {
    const started = Date.now();
    const runSignal = AbortSignal.timeout(config.limits.runBudgetMs);
    let session = 0;
    const trace = (type, data) => store.appendTrace(runId, session, type, data, Date.now() - started);
    let secrets = [...baseSecrets]; // redacted from every trace event
    try {
      const now = clock();
      const settings = store.getSettings();
      const provider = config.mockMode ? 'mock' : ((await deps.resolveProvider?.()) ?? settings.llmProvider ?? null);
      let client;
      let fallback = null;
      let usedFallback = false;
      let chosenModel = null;
      try {
        const made = await deps.createClient(provider);
        client = made.client;
        chosenModel = client.model ?? null;
        fallback = made.fallback ?? null;
        secrets = [...secrets, ...(made.secrets ?? [])];
      } catch (err) {
        const msg = err instanceof LlmError || err?.code === 'LOCKED' ? err.message : 'LLM client could not be created';
        const reason = err?.code === 'LOCKED' ? 'KEYS_LOCKED' : 'LLM_NOT_CONFIGURED';
        trace('decision_summary', { status: 'failed', reason, provider, message: msg });
        store.updateRun(runId, { status: 'failed', finished_at: clock().toISOString(), error: `${reason}: ${msg}` });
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
        if (session > 1 && (!store.inboxCount({ exclude: [...offeredInRun] }) || runSignal.aborted)) break;
        const context = createSessionContext({ store, runId, session, mode: config.mode, now: clock(), settings: store.getSettings(), limits: config.limits,
          coverage, enrich: deps.enrich, offeredInRun });
        trace('session_start', { session, inbox: store.inboxCount() });
        const result = await runAgent({ client, registry, trace, context, now: clock(), maxSteps: config.limits.maxStepsPerSession,
          sessionBudgetMs: config.limits.sessionBudgetMs, signal: runSignal, secrets });
        results.push(result);
        for (const k of Object.keys(usage)) usage[k] += result.usage[k] ?? 0;
        // Candidates this session fetched but never decided on are still pending
        // work: a later session of this run (e.g. on the fallback model) may take them.
        for (const id of context.offered.keys()) if (!context.verified.has(id)) offeredInRun.delete(id);
        // A busy or unresponsive model: switch once to the provider's recommended
        // model (chosen when the key was saved) and try again. Then stop and keep the backlog.
        if (result.status === 'failed' && fallback && !usedFallback && BUSY.test(result.detail ?? '')) {
          usedFallback = true;
          const from = client.model;
          client = fallback();
          trace('llm_fallback', { from, to: client.model, reason: result.detail });
          results.pop(); // the failed attempt is in the trace; it should not decide the run's status
          continue;
        }
        if (result.status === 'failed' || context.verified.size === 0) break; // no progress: stop, keep backlog
      }

      // 3. Terminal status: never report success over partial coverage or leftover work.
      const backlog = store.inboxCount();
      const reasons = [...new Set(results.flatMap((r) => r.reasons))];
      if (!coverage.complete) reasons.push('SOURCE_COVERAGE_INCOMPLETE');
      if (backlog) reasons.push(`BACKLOG_REMAINING:${backlog}`);
      // 'failed' only when no session got anywhere; a provider error after
      // productive sessions is an incomplete run with the rest kept as backlog.
      const status = results.length && results.every((r) => r.status === 'failed') ? 'failed'
        : reasons.length ? 'incomplete' : 'completed';
      const finalText = results.map((r) => r.finalText).filter(Boolean).at(-1) ?? null;
      // Say *why* in plain words: the LLM error and each degraded source.
      const failed = results.filter((r) => r.detail).at(-1);
      const llmProblem = failed?.detail;
      const dailyQuota = failed?.error?.code === 'RATE_LIMITED' && failed.error.quota?.perDay;
      const busy = !dailyQuota && BUSY.test(llmProblem ?? '');
      const advice = dailyQuota ? ' — this model\'s daily quota is used up; it resets within a day, or choose another model or provider in Settings'
        : busy ? ' — the model is busy; the next check retries, or choose another model in Settings' : '';
      const models = `${provider}/${chosenModel ?? 'unknown'}${usedFallback ? `, then the fallback model ${client?.model ?? 'unknown'}` : ''}`;
      const degraded = coverage.sources.filter((x) => !['healthy', 'disabled'].includes(x.status)).map((x) => `${x.sourceId} (${x.error ?? x.status})`);
      const details = [
        llmProblem && `AI provider (${models}): ${llmProblem}${advice}`,
        degraded.length && `Degraded sources: ${degraded.join('; ')}`,
        backlog && `${backlog} candidate(s) kept for the next check`,
      ].filter(Boolean).join('. ');
      const summary = status === 'completed' ? finalText
        : `${status === 'failed' ? 'Check failed' : 'Check incomplete'}. ${details}${finalText ? `. ${finalText}` : ''} [${reasons.join(', ')}]`.replace(/\. \./g, '.').trim();
      session = 0;
      trace('run_summary', { status, reasons, summary, usage, sessions: results.length, backlog, llmError: llmProblem ?? null, degradedSources: degraded });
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

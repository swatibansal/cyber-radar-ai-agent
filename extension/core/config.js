// Application configuration. Everything that controls *what the agent may do*
// (time windows, budgets, sources, policy) lives here — never in model text.
export const DEFAULT_LIMITS = {
  maxStepsPerSession: 10,
  maxSessionsPerRun: 3,
  candidateBatchSize: 2,
  llmTimeoutMs: 25_000, // time to first streamed byte; Chrome allows a service worker 30 s
  sessionBudgetMs: 5 * 60_000,
  runBudgetMs: 15 * 60_000,
  sourceTimeoutMs: 25_000,
  baselineDays: 7,
  overlapHours: 24,
  freshnessDays: 7,
  maxToolResultChars: 6_000,
  traceRetentionRuns: 20,
  traceRetentionDays: 30,
  recordRetentionDays: 45,
};

// mode: 'demo' (fixture sources + mock LLM, separate database) or 'live'.
export function createConfig({ mode = 'demo', mockScenario = 'critical', limits = {}, ...rest } = {}) {
  return {
    mode: mode === 'live' ? 'live' : 'mock',
    mockMode: mode !== 'live',
    mockScenario,
    sendParallelToolCallsParam: true,
    anthropicEffort: 'medium',
    anthropicFallbacks: true,
    nvdApiKey: '',
    checkIntervalMinutes: 240,
    subscriptionId: 'local-installation',
    ...rest,
    limits: { ...DEFAULT_LIMITS, ...limits },
  };
}

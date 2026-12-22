// Application configuration. Everything that controls *what the agent may do*
// (time windows, budgets, sources, policy) lives here — never in model text.
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
export const BACKEND_DIR = path.resolve(here, '..');

export function loadConfig(env = process.env) {
  const envFile = path.join(BACKEND_DIR, '.env');
  if (env === process.env && existsSync(envFile)) process.loadEnvFile(envFile);

  const mockMode = (env.MOCK_MODE ?? 'true') !== 'false';
  const int = (name, def) => {
    const v = Number.parseInt(env[name] ?? '', 10);
    return Number.isFinite(v) && v > 0 ? v : def;
  };
  return {
    mockMode,
    mode: mockMode ? 'mock' : 'live',
    mockScenario: env.MOCK_SCENARIO || 'critical',
    port: int('PORT', 8787),
    host: '127.0.0.1',
    pairingToken: env.LOCAL_PAIRING_TOKEN || '',
    extensionOrigin: env.EXTENSION_ORIGIN || '',
    // LLM providers. Keys live only here (backend .env); the extension only
    // chooses which configured provider to use.
    defaultLlmProvider: env.LLM_PROVIDER || 'openai',
    openaiApiKey: env.OPENAI_API_KEY || '',
    openaiModel: env.OPENAI_MODEL || '',
    // Some models reject parallel_tool_calls; allow turning the parameter off.
    sendParallelToolCallsParam: env.OPENAI_SEND_PARALLEL_TOOL_CALLS !== 'false',
    anthropicApiKey: env.ANTHROPIC_API_KEY || '',
    anthropicModel: env.ANTHROPIC_MODEL || '',
    anthropicEffort: env.ANTHROPIC_EFFORT || 'medium',
    anthropicFallbacks: env.ANTHROPIC_FALLBACKS !== 'off',
    googleApiKey: env.GOOGLE_API_KEY || env.GEMINI_API_KEY || '',
    googleModel: env.GOOGLE_MODEL || '',
    nvdApiKey: env.NVD_API_KEY || '',
    // API keys entered in the extension are stored here (owner-only file), never in the extension.
    credentialsPath: env.CREDENTIALS_PATH || path.join(BACKEND_DIR, 'data', 'credentials.json'),
    // Mock and live state are kept in separate databases.
    dbPath: env.DB_PATH || path.join(BACKEND_DIR, 'data', mockMode ? 'mock.db' : 'live.db'),
    limits: {
      maxStepsPerSession: int('MAX_STEPS_PER_SESSION', 10),
      maxSessionsPerRun: int('MAX_SESSIONS_PER_RUN', 3),
      candidateBatchSize: int('CANDIDATE_BATCH_SIZE', 2),
      llmTimeoutMs: int('LLM_TIMEOUT_MS', 60_000),
      sessionBudgetMs: int('SESSION_BUDGET_MS', 5 * 60_000),
      runBudgetMs: int('RUN_BUDGET_MS', 15 * 60_000),
      sourceTimeoutMs: int('SOURCE_TIMEOUT_MS', 20_000),
      baselineDays: 7,
      overlapHours: 24,
      freshnessDays: int('FRESHNESS_DAYS', 7),
      maxToolResultChars: 6_000,
      traceRetentionRuns: 20,
      traceRetentionDays: 30,
    },
    checkIntervalMinutes: 240,
    subscriptionId: 'local-installation',
  };
}

// LLM adapters with one interface: complete(request, { signal }) returns a
// Chat Completions-shaped response. The agent keeps ONE canonical history
// (OpenAI message shape); each adapter translates the FULL history into its
// provider's format on every call and translates the reply back. No auto
// tool execution, no server-side conversation state, for any provider.
//
// Provider-native assistant content (Claude thinking blocks, Gemini thought
// signatures) must be replayed unchanged, so adapters attach it to the
// canonical assistant message as `provider_content` and reuse it verbatim.
import OpenAI from 'openai';
import Anthropic from '@anthropic-ai/sdk';
import { GoogleGenAI } from '@google/genai';

export class LlmError extends Error {
  constructor(code, message, { retryAfterSeconds = null } = {}) {
    super(message);
    this.code = code; // RATE_LIMITED | TIMEOUT | PROVIDER_ERROR | AUTH_ERROR | MALFORMED_RESPONSE | NOT_CONFIGURED
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export const PROVIDERS = ['openai', 'anthropic', 'google'];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const parseArgs = (s) => { try { return JSON.parse(s || '{}'); } catch { return {}; } };

// Provider error text helps diagnose config mistakes; strip anything key-like.
const reason = (err) => String(err?.message ?? '').replace(/(sk-[\w-]{8,}|sk-ant-[\w-]{8,}|AIza[\w-]{20,}|key=[^&\s]+)/g, '[REDACTED]').replace(/\s+/g, ' ').slice(0, 200);

function classify(err, timeoutMs) {
  const status = err?.status ?? err?.code;
  const h = err?.headers;
  const retryAfter = Number(typeof h?.get === 'function' ? h.get('retry-after') : h?.['retry-after']);
  if (status === 429) return new LlmError('RATE_LIMITED', 'LLM provider rate limited the request', { retryAfterSeconds: Number.isFinite(retryAfter) ? retryAfter : null });
  if (status === 401 || status === 403 || /api key not valid|invalid api key|invalid x-api-key|incorrect api key/i.test(err?.message ?? '')) return new LlmError('AUTH_ERROR', 'LLM provider rejected the API key or project permissions');
  if (/timeout|abort/i.test(err?.name ?? '') || /timed? ?out/i.test(err?.message ?? '')) return new LlmError('TIMEOUT', `LLM request timed out after ${timeoutMs} ms`);
  return new LlmError('PROVIDER_ERROR', `LLM provider error${Number.isInteger(status) ? ` (HTTP ${status})` : ''}: ${reason(err) || err?.name || 'unknown'}`);
}

// Bounded retry for transient provider failures; respects Retry-After.
async function withRetry(fn, { timeoutMs, signal, maxAttempts = 3 }) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      const e = err instanceof LlmError ? err : classify(err, timeoutMs);
      const status = err?.status;
      const transient = e.code === 'RATE_LIMITED' || (e.code === 'PROVIDER_ERROR' && (!Number.isInteger(status) || status >= 500));
      if (!transient || attempt >= maxAttempts || signal?.aborted) throw e;
      await sleep(Math.min((e.retryAfterSeconds ?? 2 ** attempt) * 1000, 20_000));
    }
  }
}

const canonical = (message, finishReason, usage, model) => ({
  model, choices: [{ index: 0, message, finish_reason: finishReason }], usage,
});

// --- OpenAI (Chat Completions, native format) --------------------------------

export function toOpenAIBody(request, model, sendParallelToolCallsParam = true) {
  return {
    model,
    messages: request.messages.map(({ provider_content, ...m }) => m), // strip other providers' data
    tools: request.tools,
    tool_choice: 'auto',
    ...(sendParallelToolCallsParam ? { parallel_tool_calls: false } : {}),
  };
}

export function createOpenAIClient({ apiKey, model, timeoutMs, sendParallelToolCallsParam = true }) {
  if (!apiKey || !model) throw new LlmError('NOT_CONFIGURED', 'OPENAI_API_KEY and OPENAI_MODEL are required for the OpenAI provider');
  const client = new OpenAI({ apiKey, timeout: timeoutMs, maxRetries: 0 });
  return {
    name: 'openai',
    model,
    async complete(request, { signal } = {}) {
      const body = toOpenAIBody(request, model, sendParallelToolCallsParam);
      const res = await withRetry(() => client.chat.completions.create(body, { signal, timeout: timeoutMs }), { timeoutMs, signal });
      return res; // already canonical
    },
  };
}

// --- Anthropic Claude (Messages API, manual tool loop) ------------------------

// Translate canonical history -> Anthropic messages. Consecutive tool results
// go into ONE user message as tool_result blocks, in call order.
export function toAnthropicMessages(messages) {
  const out = [];
  for (const m of messages) {
    if (m.role === 'system') continue; // sent as top-level `system`
    if (m.role === 'user') out.push({ role: 'user', content: m.content });
    else if (m.role === 'assistant') {
      if (m.provider_content?.provider === 'anthropic') {
        out.push({ role: 'assistant', content: m.provider_content.content });
      } else {
        const blocks = [];
        if (m.content) blocks.push({ type: 'text', text: m.content });
        for (const c of m.tool_calls || []) blocks.push({ type: 'tool_use', id: c.id, name: c.function.name, input: parseArgs(c.function.arguments) });
        out.push({ role: 'assistant', content: blocks });
      }
    } else if (m.role === 'tool') {
      let isError = false;
      try { isError = JSON.parse(m.content)?.ok === false; } catch { /* plain text */ }
      const block = { type: 'tool_result', tool_use_id: m.tool_call_id, content: m.content, ...(isError ? { is_error: true } : {}) };
      const prev = out.at(-1);
      if (prev?.role === 'user' && Array.isArray(prev.content) && prev.content.every((b) => b.type === 'tool_result')) prev.content.push(block);
      else out.push({ role: 'user', content: [block] });
    }
  }
  return out;
}

// After a server-side refusal fallback, model-internal blocks before the last
// `fallback` marker must not be echoed back.
export function echoableAnthropicContent(content) {
  const lastFallback = content.map((b) => b.type).lastIndexOf('fallback');
  if (lastFallback < 0) return content;
  const internal = new Set(['thinking', 'redacted_thinking', 'tool_use']);
  return content.filter((b, i) => i > lastFallback || !internal.has(b.type));
}

const ANTHROPIC_STOP = { end_turn: 'stop', stop_sequence: 'stop', tool_use: 'tool_calls', max_tokens: 'length', refusal: 'refusal', pause_turn: 'length' };

export function fromAnthropicResponse(res) {
  const content = echoableAnthropicContent(res.content || []);
  const text = content.filter((b) => b.type === 'text').map((b) => b.text).join('\n') || null;
  const toolCalls = content.filter((b) => b.type === 'tool_use')
    .map((b) => ({ id: b.id, type: 'function', function: { name: b.name, arguments: JSON.stringify(b.input ?? {}) } }));
  const message = { role: 'assistant', content: text, ...(toolCalls.length ? { tool_calls: toolCalls } : {}),
    provider_content: { provider: 'anthropic', content } };
  const u = res.usage || {};
  return canonical(message, ANTHROPIC_STOP[res.stop_reason] ?? 'stop',
    { prompt_tokens: u.input_tokens ?? 0, completion_tokens: u.output_tokens ?? 0, total_tokens: (u.input_tokens ?? 0) + (u.output_tokens ?? 0),
      cache_read_input_tokens: u.cache_read_input_tokens ?? 0 }, res.model);
}

export function createAnthropicClient({ apiKey, model, timeoutMs, effort = 'medium', fallbacks = true }) {
  if (!apiKey || !model) throw new LlmError('NOT_CONFIGURED', 'ANTHROPIC_API_KEY and ANTHROPIC_MODEL are required for the Claude provider');
  const client = new Anthropic({ apiKey, timeout: timeoutMs, maxRetries: 0 });
  return {
    name: 'anthropic',
    model,
    async complete(request, { signal } = {}) {
      const system = request.messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n\n');
      const body = {
        model,
        max_tokens: 16000,
        system,
        messages: toAnthropicMessages(request.messages),
        tools: request.tools.map((t) => ({ name: t.function.name, description: t.function.description, input_schema: t.function.parameters })),
        // One tool call per turn keeps the trace easy to follow.
        tool_choice: { type: 'auto', disable_parallel_tool_use: true },
        output_config: { effort },
        // Server-side refusal fallback (routes by refusal category).
        ...(fallbacks ? { betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default' } : {}),
      };
      const res = await withRetry(() => (fallbacks ? client.beta.messages.create(body, { signal, timeout: timeoutMs }) : client.messages.create(body, { signal, timeout: timeoutMs })), { timeoutMs, signal });
      return fromAnthropicResponse(res);
    },
  };
}

// --- Google Gemini (generateContent, manual function calling) ------------------

export function toGeminiContents(messages) {
  const names = new Map(); // tool_call_id -> function name (Gemini responses are matched by name and id)
  const out = [];
  for (const m of messages) {
    if (m.role === 'system') continue; // sent as systemInstruction
    if (m.role === 'user') out.push({ role: 'user', parts: [{ text: m.content }] });
    else if (m.role === 'assistant') {
      for (const c of m.tool_calls || []) names.set(c.id, c.function.name);
      if (m.provider_content?.provider === 'google') out.push(m.provider_content.content);
      else {
        const parts = [];
        if (m.content) parts.push({ text: m.content });
        for (const c of m.tool_calls || []) parts.push({ functionCall: { id: c.id, name: c.function.name, args: parseArgs(c.function.arguments) } });
        out.push({ role: 'model', parts });
      }
    } else if (m.role === 'tool') {
      let response;
      try { response = JSON.parse(m.content); } catch { response = { output: m.content }; }
      const part = { functionResponse: { id: m.tool_call_id, name: names.get(m.tool_call_id) ?? 'unknown', response } };
      const prev = out.at(-1);
      if (prev?.role === 'user' && prev.parts.every((p) => p.functionResponse)) prev.parts.push(part);
      else out.push({ role: 'user', parts: [part] });
    }
  }
  return out;
}

const GEMINI_STOP = { STOP: 'stop', MAX_TOKENS: 'length', SAFETY: 'content_filter', RECITATION: 'content_filter', PROHIBITED_CONTENT: 'content_filter', BLOCKLIST: 'content_filter', SPII: 'content_filter', MALFORMED_FUNCTION_CALL: 'malformed' };

export function fromGeminiResponse(res, { nextId }) {
  const cand = res.candidates?.[0];
  if (!cand?.content) {
    // Prompt blocked or empty candidate: surface as a filtered/malformed finish.
    return canonical({ role: 'assistant', content: null }, res.promptFeedback?.blockReason ? 'content_filter' : 'malformed', usageOf(res), res.modelVersion);
  }
  // Gemini may omit function call IDs; assign stable ones and store them in
  // the replayed content so later functionResponses match exactly.
  const content = structuredClone(cand.content);
  content.role = 'model';
  const toolCalls = [];
  for (const p of content.parts || []) {
    if (!p.functionCall) continue;
    p.functionCall.id ||= nextId();
    toolCalls.push({ id: p.functionCall.id, type: 'function', function: { name: p.functionCall.name, arguments: JSON.stringify(p.functionCall.args ?? {}) } });
  }
  const text = (content.parts || []).filter((p) => p.text && !p.thought).map((p) => p.text).join('\n') || null;
  const finish = toolCalls.length ? 'tool_calls' : (GEMINI_STOP[cand.finishReason] ?? 'stop');
  return canonical({ role: 'assistant', content: text, ...(toolCalls.length ? { tool_calls: toolCalls } : {}), provider_content: { provider: 'google', content } },
    finish, usageOf(res), res.modelVersion);
}

function usageOf(res) {
  const u = res.usageMetadata || {};
  return { prompt_tokens: u.promptTokenCount ?? 0, completion_tokens: (u.candidatesTokenCount ?? 0) + (u.thoughtsTokenCount ?? 0), total_tokens: u.totalTokenCount ?? 0 };
}

export function createGoogleClient({ apiKey, model, timeoutMs }) {
  if (!apiKey || !model) throw new LlmError('NOT_CONFIGURED', 'GOOGLE_API_KEY and GOOGLE_MODEL are required for the Gemini provider');
  const ai = new GoogleGenAI({ apiKey });
  let counter = 0;
  const nextId = () => `call_gemini_${Date.now().toString(36)}_${++counter}`;
  return {
    name: 'google',
    model,
    async complete(request, { signal } = {}) {
      const params = {
        model,
        contents: toGeminiContents(request.messages),
        config: {
          systemInstruction: request.messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n\n'),
          tools: [{ functionDeclarations: request.tools.map((t) => ({ name: t.function.name, description: t.function.description, parametersJsonSchema: t.function.parameters })) }],
          toolConfig: { functionCallingConfig: { mode: 'AUTO' } },
          automaticFunctionCalling: { disable: true }, // we run tools ourselves
          abortSignal: signal,
          httpOptions: { timeout: timeoutMs },
        },
      };
      const res = await withRetry(() => ai.models.generateContent(params), { timeoutMs, signal });
      return fromGeminiResponse(res, { nextId });
    },
  };
}

// --- key validation -------------------------------------------------------------

// Validate an API key by listing models (free, no tokens) and return the
// model IDs usable for tool calling. Errors never include the key.
export async function listModels(provider, apiKey, { timeoutMs = 15_000 } = {}) {
  try {
    if (provider === 'openai') {
      const client = new OpenAI({ apiKey, timeout: timeoutMs, maxRetries: 0 });
      const ids = [];
      for await (const m of client.models.list()) ids.push(m.id);
      return ids.filter((id) => /^(gpt-|o\d|chatgpt-)/.test(id) && !/(audio|realtime|transcribe|tts|image|search|embedding)/.test(id)).sort();
    }
    if (provider === 'anthropic') {
      const client = new Anthropic({ apiKey, timeout: timeoutMs, maxRetries: 0 });
      const ids = [];
      for await (const m of client.models.list()) ids.push(m.id);
      return ids;
    }
    if (provider === 'google') {
      const ai = new GoogleGenAI({ apiKey });
      const ids = [];
      for await (const m of await ai.models.list({ config: { pageSize: 100 } })) {
        if ((m.supportedActions || []).includes('generateContent') && /gemini/i.test(m.name)) ids.push(m.name.replace(/^models\//, ''));
      }
      return ids;
    }
  } catch (err) {
    const e = classify(err, timeoutMs);
    throw new LlmError(e.code === 'AUTH_ERROR' ? 'AUTH_ERROR' : e.code, e.code === 'AUTH_ERROR' ? 'The provider rejected this API key.' : e.message);
  }
  throw new LlmError('NOT_CONFIGURED', `Unknown LLM provider "${provider}"`);
}

// --- factory --------------------------------------------------------------------

// Which providers have credentials configured (never exposes the keys).
// Model IDs, not display names ("gemini-3.5-flash-lite", not "Gemini 3.5 Flash-Lite").
const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._:\/-]{0,127}$/;

export function providerStatus(config) {
  const entry = (id, label, key, model) => {
    const validModel = Boolean(model) && MODEL_ID.test(model);
    return { id, label, configured: Boolean(key) && validModel, model: model || null,
      ...(model && !validModel ? { problem: 'Model must be an API model ID (no spaces), e.g. gemini-3.5-flash-lite' } : {}) };
  };
  return [
    entry('openai', 'OpenAI', config.openaiApiKey, config.openaiModel),
    entry('anthropic', 'Anthropic Claude', config.anthropicApiKey, config.anthropicModel),
    entry('google', 'Google Gemini', config.googleApiKey, config.googleModel),
  ];
}

export function createLlmClient(provider, config) {
  const timeoutMs = config.limits.llmTimeoutMs;
  if (provider === 'openai') return createOpenAIClient({ apiKey: config.openaiApiKey, model: config.openaiModel, timeoutMs, sendParallelToolCallsParam: config.sendParallelToolCallsParam });
  if (provider === 'anthropic') return createAnthropicClient({ apiKey: config.anthropicApiKey, model: config.anthropicModel, timeoutMs, effort: config.anthropicEffort, fallbacks: config.anthropicFallbacks });
  if (provider === 'google') return createGoogleClient({ apiKey: config.googleApiKey, model: config.googleModel, timeoutMs });
  throw new LlmError('NOT_CONFIGURED', `Unknown LLM provider "${provider}"`);
}

// --- mock adapters ------------------------------------------------------------

const estimateTokens = (v) => Math.ceil(JSON.stringify(v).length / 4);

function response(message, request, finishReason) {
  const prompt = estimateTokens(request.messages);
  const completion = estimateTokens(message);
  return { id: `mock-${Date.now()}`, model: 'mock', choices: [{ index: 0, message, finish_reason: finishReason }],
    usage: { prompt_tokens: prompt, completion_tokens: completion, total_tokens: prompt + completion } };
}

// Reconstruct (tool name, arguments, result) events from the message history.
export function toolEvents(messages) {
  const calls = new Map();
  const events = [];
  for (const m of messages) {
    if (m.role === 'assistant') for (const c of m.tool_calls || []) calls.set(c.id, c);
    if (m.role === 'tool') {
      const c = calls.get(m.tool_call_id);
      let result = null, args = null;
      try { result = JSON.parse(m.content); } catch { /* keep null */ }
      try { args = JSON.parse(c?.function?.arguments ?? 'null'); } catch { /* keep null */ }
      events.push({ id: m.tool_call_id, name: c?.function?.name, args, result });
    }
  }
  return events;
}

// A deterministic stand-in for a tool-using model. It reads ONLY the
// messages it is sent (proving full-history replay matters) and follows the
// system prompt's procedure. It is not intelligent; it exercises the loop.
export function createMockClient() {
  let n = 0;
  return {
    name: 'mock',
    model: 'mock',
    async complete(request) {
      n++;
      const events = toolEvents(request.messages);
      const call = (name, args) => response({ role: 'assistant', content: null,
        tool_calls: [{ id: `call_mock_${n}`, type: 'function', function: { name, arguments: JSON.stringify(args) } }] }, request, 'tool_calls');

      if (!events.length) return call('fetch_security_advisories', { lookbackDays: 7 });

      const fetches = events.filter((e) => e.name === 'fetch_security_advisories');
      const candidates = fetches.flatMap((e) => e.result?.candidates ?? []);
      const verified = new Map(events.filter((e) => e.name === 'verify_threat').map((e) => [e.args?.candidateId, e.result]));
      const checked = new Map(events.filter((e) => e.name === 'check_alert_history').map((e) => [e.args?.candidateId, e.result]));
      const sent = new Map(events.filter((e) => e.name === 'send_notification').map((e) => [e.args?.candidateId, e.result]));
      const last = events.at(-1);

      if (last.name === 'verify_threat' && last.result?.ok && last.result.policyDecision === 'eligible' && !checked.has(last.args.candidateId)) {
        return call('check_alert_history', { candidateId: last.args.candidateId });
      }
      if (last.name === 'check_alert_history' && last.result?.ok && last.result.duplicate === false && !sent.has(last.args.candidateId)) {
        const v = verified.get(last.args.candidateId);
        const summary = `${v.policyPath} for ${last.args.candidateId}: exploitation ${v.exploitationStatus}${v.cvss ? `, CVSS ${v.cvss.score}` : ''}; affected ${v.affectedProducts?.[0] ?? v.affectedAudience.join('/')}. Action: ${v.mitigation}`;
        return call('send_notification', { candidateId: last.args.candidateId, summary: summary.slice(0, 400) });
      }
      const next = candidates.find((c) => !verified.has(c.candidateId));
      if (next) return call('verify_threat', { candidateId: next.candidateId });
      const lastFetch = fetches.at(-1)?.result;
      if (lastFetch?.ok && lastFetch.hasMore) return call('fetch_security_advisories', { lookbackDays: 7 });

      // Final answer, grounded only in tool results.
      const queued = [...sent.entries()].filter(([, r]) => r?.queued).map(([id]) => id);
      const withheld = [...verified.entries()].filter(([id]) => !queued.includes(id))
        .map(([id, r]) => `${id} (${r?.policyDecision ?? r?.error?.code}: ${(r?.reasonCodes ?? []).slice(0, 2).join(', ')})`);
      const coverage = lastFetch?.coverage ?? fetches.at(-1)?.result?.coverage;
      const parts = [queued.length ? `Queued ${queued.length} alert(s): ${queued.join(', ')}.` : 'No new verified critical alerts.'];
      if (withheld.length) parts.push(`Withheld: ${withheld.join('; ')}.`);
      parts.push(coverage?.complete ? 'Source coverage complete.' : `Check incomplete: degraded sources ${(coverage?.degraded ?? []).map((d) => d.sourceId).join(', ') || 'unknown'}.`);
      return response({ role: 'assistant', content: parts.join(' ') }, request, 'stop');
    },
  };
}

// Test helper: returns pre-programmed responses (or a function of request).
export function createScriptedClient(script) {
  const requests = [];
  return {
    name: 'scripted',
    model: 'scripted',
    requests,
    async complete(request) {
      requests.push(structuredClone(request));
      const step = typeof script === 'function' ? script(request, requests.length) : script[requests.length - 1];
      if (step instanceof Error) throw step;
      if (!step) throw new LlmError('PROVIDER_ERROR', 'scripted client exhausted');
      if (step.raw) return step.raw;
      return response(step.message, request, step.finish_reason ?? (step.message.tool_calls ? 'tool_calls' : 'stop'));
    },
  };
}

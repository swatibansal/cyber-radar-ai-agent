// LLM adapters with one interface: complete(request, { signal }) returns a
// Chat Completions-shaped response. The agent keeps ONE canonical history
// (OpenAI message shape); each adapter translates the FULL history into its
// provider's format on every call and translates the reply back. No auto
// tool execution, no server-side conversation state, for any provider.
//
// Transport is plain fetch with streaming (server-sent events): the extension
// has no bundler for provider SDKs, and Chrome stops a service worker whose
// fetch response takes over 30 s to start arriving. Streams start in seconds.
// Each provider's key is only ever sent to that provider's API origin.
//
// Provider-native assistant content (Claude thinking blocks, Gemini thought
// signatures) must be replayed unchanged, so adapters attach it to the
// canonical assistant message as `provider_content` and reuse it verbatim.

export class LlmError extends Error {
  constructor(code, message, { retryAfterSeconds = null, status = null, midStream = false, quota = null } = {}) {
    super(message);
    this.code = code; // RATE_LIMITED | TIMEOUT | PROVIDER_ERROR | AUTH_ERROR | MALFORMED_RESPONSE | NOT_CONFIGURED
    this.retryAfterSeconds = retryAfterSeconds;
    this.status = status;
    this.midStream = midStream; // failed after the reply started arriving
    this.quota = quota; // rate limits: { id, value, perMinute, perDay, freeTier, model } when the provider says which quota
  }
}

export const PROVIDERS = ['openai', 'anthropic', 'google'];
export const PROVIDER_ORIGINS = { openai: 'https://api.openai.com', anthropic: 'https://api.anthropic.com', google: 'https://generativelanguage.googleapis.com' };
export const PROVIDER_LABELS = { openai: 'OpenAI', anthropic: 'Anthropic Claude', google: 'Google Gemini' };
// Model IDs, not display names ("gemini-3.5-flash-lite", not "Gemini 3.5 Flash-Lite").
export const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._:\/-]{0,127}$/;

// Abortable wait: a rate-limit pause must not outlive the session's deadline.
const sleep = (ms, signal) => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(signal.reason);
  const onAbort = () => { clearTimeout(timer); reject(signal.reason); };
  const timer = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
  signal?.addEventListener('abort', onAbort, { once: true });
});
const parseArgs = (s) => { try { return JSON.parse(s || '{}'); } catch { return {}; } };
const MAX_STREAM_BYTES = 8_000_000;

// Provider error text helps diagnose config mistakes; strip anything key-like.
const scrub = (text, secret) => {
  let s = String(text ?? '');
  if (secret) s = s.split(secret).join('[REDACTED]');
  return s.replace(/(sk-[\w-]{8,}|sk-ant-[\w-]{8,}|AIza[\w-]{20,}|key=[^&\s]+)/g, '[REDACTED]').replace(/\s+/g, ' ').slice(0, 240);
};

// Seconds to wait, from a Retry-After header (seconds or HTTP date) or, for
// Gemini, from google.rpc.RetryInfo in the error body ("36s" or {seconds}).
export function retryAfterSecondsOf(header, json) {
  if (header) {
    const n = Number(header);
    if (Number.isFinite(n) && n >= 0) return n;
    const at = Date.parse(header);
    if (Number.isFinite(at)) return Math.max(0, Math.ceil((at - Date.now()) / 1000));
  }
  const info = (json?.error?.details ?? []).find((d) => /RetryInfo$/.test(d?.['@type'] ?? ''));
  const d = info?.retryDelay;
  if (typeof d === 'string') { const m = d.match(/^(\d+(?:\.\d+)?)s$/); if (m) return Math.ceil(Number(m[1])); }
  if (d && typeof d === 'object' && Number.isFinite(Number(d.seconds))) return Number(d.seconds) + (d.nanos ? 1 : 0);
  return null;
}

// Which quota was hit (Gemini google.rpc.QuotaFailure), so the user learns
// whether waiting a minute helps or the day's allowance is gone.
export function quotaOf(json) {
  const fail = (json?.error?.details ?? []).find((d) => /QuotaFailure$/.test(d?.['@type'] ?? ''));
  const v = fail?.violations?.[0];
  if (!v) return null;
  const text = `${v.quotaId ?? ''} ${v.quotaMetric ?? ''}`;
  const value = Number(v.quotaValue);
  return { id: String(v.quotaId ?? '').slice(0, 120), value: Number.isFinite(value) ? value : null,
    perMinute: /perminute|per_minute/i.test(text), perDay: /perday|per_day|daily/i.test(text), freeTier: /free[_-]?tier/i.test(text),
    model: typeof v.quotaDimensions?.model === 'string' ? v.quotaDimensions.model.slice(0, 80) : null,
    tokens: /token/i.test(text) };
}

function describeQuota(q) {
  if (!q) return '';
  const unit = q.tokens ? 'tokens' : 'requests';
  const window = q.perDay ? ' per day' : q.perMinute ? ' per minute' : '';
  return `${q.freeTier ? 'free tier ' : ''}limit${q.value != null ? ` of ${q.value} ${unit}` : ''}${window}${q.model ? ` for ${q.model}` : ''}`;
}

function classifyHttp(status, message, retryAfter, quota = null) {
  if (status === 429) {
    // Say which quota (if the provider did) and when to retry; drop the provider's boilerplate and links.
    const detail = quota ? describeQuota(quota) : message.replace(/https?:\/\/\S+/g, '').replace(/For more information.*$/i, '').trim().slice(0, 160);
    const when = retryAfter != null && !quota?.perDay ? ` (retry in ${retryAfter} s)` : '';
    return new LlmError('RATE_LIMITED', `LLM provider rate limited the request${detail ? `: ${detail}` : ''}${when}`, { retryAfterSeconds: retryAfter, status, quota });
  }
  if (status === 401 || status === 403 || /api key not valid|invalid api key|invalid x-api-key|incorrect api key|authentication_error/i.test(message)) {
    return new LlmError('AUTH_ERROR', 'The provider rejected this API key (or the project lacks access to the model).', { status });
  }
  return new LlmError('PROVIDER_ERROR', `LLM provider error${status ? ` (HTTP ${status})` : ''}: ${message || 'unknown'}`, { status });
}

// fetch to a provider origin only, with the provider's auth header.
async function providerFetch(provider, path, { apiKey, body, method = 'POST', signal, timeoutMs, extraHeaders = {}, fetchImpl }) {
  const origin = PROVIDER_ORIGINS[provider];
  const url = new URL(path, origin);
  if (url.origin !== origin) throw new LlmError('NOT_CONFIGURED', 'Refusing to send an API key outside the provider origin');
  const auth = provider === 'openai' ? { authorization: `Bearer ${apiKey}` }
    : provider === 'anthropic' ? { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01', 'anthropic-dangerous-direct-browser-access': 'true' }
    : { 'x-goog-api-key': apiKey };
  // timeoutMs bounds the wait for response headers only; once streaming,
  // readSse applies an idle timeout per chunk instead (long replies are fine).
  const ctrl = new AbortController();
  const headerTimer = setTimeout(() => ctrl.abort(new DOMException('LLM request timed out', 'TimeoutError')), timeoutMs);
  let res;
  try {
    res = await (fetchImpl ?? fetch)(url.href, {
      method, headers: { ...auth, ...(body ? { 'content-type': 'application/json' } : {}), ...extraHeaders },
      body: body ? JSON.stringify(body) : undefined, signal: signal ? AbortSignal.any([signal, ctrl.signal]) : ctrl.signal,
      redirect: 'error', credentials: 'omit', cache: 'no-store',
    });
  } catch (err) {
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') throw new LlmError('TIMEOUT', `LLM request timed out after ${timeoutMs} ms`);
    throw new LlmError('PROVIDER_ERROR', 'Network error contacting the LLM provider');
  } finally {
    clearTimeout(headerTimer);
  }
  streamAbort.set(res, () => ctrl.abort(new DOMException('LLM stream stalled', 'TimeoutError')));
  if (!res.ok) {
    let text = '';
    try { text = (await res.text()).slice(0, 2000); } catch { /* ignore */ }
    let message = text;
    let json = null;
    try { json = JSON.parse(text); message = json.error?.message ?? json.message ?? text; } catch { /* plain text */ }
    throw classifyHttp(res.status, scrub(message, apiKey), retryAfterSecondsOf(res.headers.get('retry-after'), json), quotaOf(json));
  }
  return res;
}

const streamAbort = new WeakMap(); // response -> abort its request

function parseSseEvent(raw) {
  let event = 'message';
  const data = [];
  for (const line of raw.split('\n')) {
    if (line.startsWith('event:')) event = line.slice(6).trim();
    else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
  }
  return data.length ? { event, data: data.join('\n') } : null;
}

// Server-sent events parser over a fetch body. Fails with TIMEOUT if no bytes
// arrive for idleMs. Errors after the first byte are marked midStream so the
// (already billed) request is not retried blindly.
export async function* readSse(res, { idleMs = 25_000 } = {}) {
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  let total = 0;
  const read = () => new Promise((resolve, reject) => {
    const timer = setTimeout(() => { streamAbort.get(res)?.(); reader.cancel().catch(() => {}); reject(new LlmError('TIMEOUT', `LLM stream stalled for ${idleMs} ms`, { midStream: true })); }, idleMs);
    reader.read().then((r) => { clearTimeout(timer); resolve(r); }, (err) => {
      clearTimeout(timer);
      reject(err instanceof LlmError ? err : err?.name === 'TimeoutError' || err?.name === 'AbortError'
        ? new LlmError('TIMEOUT', 'LLM stream was interrupted', { midStream: true })
        : new LlmError('PROVIDER_ERROR', 'LLM stream was interrupted', { midStream: true }));
    });
  });
  for (;;) {
    const { done, value } = await read();
    // Normalize CRLF and bare CR; keep a trailing CR in case its LF is in the next chunk.
    buf += done ? dec.decode() : dec.decode(value, { stream: true });
    buf = buf.replace(/\r\n/g, '\n').replace(/\r(?!$)/g, '\n');
    if (done) buf = buf.replace(/\r$/, '\n');
    for (let i = buf.indexOf('\n\n'); i !== -1; i = buf.indexOf('\n\n')) {
      const ev = parseSseEvent(buf.slice(0, i));
      buf = buf.slice(i + 2);
      if (ev) yield ev;
    }
    if (done) { const last = buf.trim() && parseSseEvent(buf); if (last) yield last; return; }
    total += value.byteLength;
    if (total > MAX_STREAM_BYTES) { await reader.cancel(); throw new LlmError('MALFORMED_RESPONSE', 'LLM stream exceeded size limit'); }
  }
}

// How long to wait before retrying a transient failure, or null to give up.
// Per-minute rate limits (the common free-tier case) are waited out for up to
// about a minute, using the provider's own hint when it gives one. A daily
// quota or a hint beyond a minute is not worth waiting for inside a run: the
// next scheduled check retries. Other failures use short exponential backoff.
const RATE_LIMIT_MAX_WAIT_MS = 65_000;
const RATE_LIMIT_FALLBACK_WAITS_MS = [5_000, 15_000, 30_000];
export function retryDelayMs(e, attempt) {
  if (e.code === 'RATE_LIMITED') {
    if (e.quota?.perDay) return null;
    const ms = e.retryAfterSeconds != null ? (e.retryAfterSeconds + 1) * 1000 : (RATE_LIMIT_FALLBACK_WAITS_MS[attempt - 1] ?? RATE_LIMIT_FALLBACK_WAITS_MS.at(-1));
    return ms > RATE_LIMIT_MAX_WAIT_MS ? null : ms;
  }
  return Math.min((e.retryAfterSeconds ?? 2 ** attempt) * 1000, 20_000);
}

// Bounded retry for transient provider failures; respects the provider's retry hints.
async function withRetry(fn, { signal, maxAttempts = 3, maxRateLimitAttempts = 4 }) {
  let waitedMs = 0;
  for (let attempt = 1; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      const e = err instanceof LlmError ? err
        : err instanceof SyntaxError ? new LlmError('MALFORMED_RESPONSE', 'The provider sent an unreadable streamed reply')
        : new LlmError('PROVIDER_ERROR', 'LLM call failed');
      // Retry rate limits, overloads and failures before any reply arrived; a
      // reply that broke mid-stream is retried only for an explicit overload.
      const transient = e.code === 'RATE_LIMITED' || (e.code === 'TIMEOUT' && !e.midStream)
        || (e.code === 'PROVIDER_ERROR' && (e.midStream ? e.status === 529 : !e.status || e.status >= 500));
      const limit = e.code === 'RATE_LIMITED' ? maxRateLimitAttempts : maxAttempts;
      const delay = transient ? retryDelayMs(e, attempt) : null;
      if (delay == null || attempt >= limit || signal?.aborted) {
        if (e.code === 'RATE_LIMITED' && attempt > 1) e.message += ` [still limited after ${attempt} attempts and ${Math.round(waitedMs / 1000)} s of waiting]`;
        throw e;
      }
      try { await sleep(delay, signal); } catch { throw e; } // aborted while waiting: report the provider error, not the abort
      waitedMs += delay;
    }
  }
}

const canonical = (message, finishReason, usage, model) => ({ model, choices: [{ index: 0, message, finish_reason: finishReason }], usage });

// --- OpenAI (Chat Completions) ------------------------------------------------

export function toOpenAIBody(request, model, sendParallelToolCallsParam = true) {
  return {
    model,
    messages: request.messages.map(({ provider_content, ...m }) => m), // strip other providers' data
    tools: request.tools,
    tool_choice: 'auto',
    ...(sendParallelToolCallsParam ? { parallel_tool_calls: false } : {}),
  };
}

export async function accumulateOpenAIStream(events) {
  const msg = { role: 'assistant', content: '', tool_calls: [] };
  let finish = null, usage = null, model = null;
  for await (const ev of events) {
    if (ev.data === '[DONE]') break;
    const j = JSON.parse(ev.data);
    if (j.error) throw new LlmError('PROVIDER_ERROR', `LLM provider error: ${scrub(j.error.message)}`);
    model = j.model ?? model;
    if (j.usage) usage = j.usage;
    const ch = j.choices?.[0];
    if (!ch) continue;
    const d = ch.delta ?? {};
    if (d.content) msg.content += d.content;
    for (const tc of d.tool_calls ?? []) {
      const t = (msg.tool_calls[tc.index ?? 0] ??= { id: '', type: 'function', function: { name: '', arguments: '' } });
      if (tc.id) t.id = tc.id;
      if (tc.function?.name) t.function.name += tc.function.name;
      if (tc.function?.arguments) t.function.arguments += tc.function.arguments;
    }
    if (ch.finish_reason) finish = ch.finish_reason;
  }
  const toolCalls = msg.tool_calls.filter(Boolean);
  const message = { role: 'assistant', content: msg.content || null, ...(toolCalls.length ? { tool_calls: toolCalls } : {}) };
  return canonical(message, finish ?? (toolCalls.length ? 'tool_calls' : 'stop'), usage ?? { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 }, model);
}

export function createOpenAIClient({ apiKey, model, timeoutMs, sendParallelToolCallsParam = true, fetchImpl }) {
  if (!apiKey || !model) throw new LlmError('NOT_CONFIGURED', 'Add an OpenAI API key and choose a model in Settings');
  return {
    name: 'openai', model,
    async complete(request, { signal } = {}) {
      const body = { ...toOpenAIBody(request, model, sendParallelToolCallsParam), stream: true, stream_options: { include_usage: true } };
      return withRetry(async () => accumulateOpenAIStream(readSse(await providerFetch('openai', '/v1/chat/completions', { apiKey, body, signal, timeoutMs, fetchImpl }))), { signal });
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

// rawArgs: tool_use id -> streamed JSON text (kept verbatim so malformed
// arguments reach the registry and come back to the model as INVALID_JSON).
export function fromAnthropicResponse(res, { rawArgs = {} } = {}) {
  const content = echoableAnthropicContent(res.content || []);
  const text = content.filter((b) => b.type === 'text').map((b) => b.text).join('\n') || null;
  const toolCalls = content.filter((b) => b.type === 'tool_use')
    .map((b) => ({ id: b.id, type: 'function', function: { name: b.name, arguments: rawArgs[b.id] ?? JSON.stringify(b.input ?? {}) } }));
  const message = { role: 'assistant', content: text, ...(toolCalls.length ? { tool_calls: toolCalls } : {}),
    provider_content: { provider: 'anthropic', content } };
  const u = res.usage || {};
  const input = (u.input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0);
  return canonical(message, ANTHROPIC_STOP[res.stop_reason] ?? 'stop',
    { prompt_tokens: input, completion_tokens: u.output_tokens ?? 0, total_tokens: input + (u.output_tokens ?? 0), cache_read_input_tokens: u.cache_read_input_tokens ?? 0 }, res.model);
}

export async function accumulateAnthropicStream(events) {
  const msg = { model: null, stop_reason: null, content: [], usage: {} };
  const partial = {};
  for await (const ev of events) {
    const d = JSON.parse(ev.data);
    switch (d.type) {
      case 'message_start': msg.model = d.message?.model ?? null; Object.assign(msg.usage, d.message?.usage ?? {}); break;
      case 'content_block_start':
        msg.content[d.index] = structuredClone(d.content_block);
        if (d.content_block.type === 'tool_use') partial[d.index] = '';
        break;
      case 'content_block_delta': {
        const b = msg.content[d.index];
        const x = d.delta;
        if (x.type === 'text_delta') b.text = (b.text ?? '') + x.text;
        else if (x.type === 'input_json_delta') partial[d.index] += x.partial_json;
        else if (x.type === 'thinking_delta') b.thinking = (b.thinking ?? '') + x.thinking;
        else if (x.type === 'signature_delta') b.signature = (b.signature ?? '') + x.signature;
        break;
      }
      case 'content_block_stop': break;
      case 'message_delta': if (d.delta?.stop_reason) msg.stop_reason = d.delta.stop_reason; Object.assign(msg.usage, d.usage ?? {}); break;
      case 'error': throw new LlmError('PROVIDER_ERROR', `LLM provider error: ${scrub(d.error?.message)}`, { status: d.error?.type === 'overloaded_error' ? 529 : null, midStream: true });
      default: break;
    }
  }
  // Streamed tool inputs are keyed by block index; keep the raw text per tool ID.
  const rawArgs = {};
  msg.content.forEach((b, idx) => {
    if (b?.type !== 'tool_use') return;
    const raw = partial[idx] ?? '';
    rawArgs[b.id] = raw || '{}';
    try { b.input = raw ? JSON.parse(raw) : {}; } catch { b.input = {}; }
  });
  // Drop empty text blocks: the API rejects them when the history is replayed.
  msg.content = msg.content.filter((b) => b && !(b.type === 'text' && !b.text));
  return fromAnthropicResponse(msg, { rawArgs });
}

export function createAnthropicClient({ apiKey, model, timeoutMs, effort = 'medium', fallbacks = true, fetchImpl }) {
  if (!apiKey || !model) throw new LlmError('NOT_CONFIGURED', 'Add a Claude API key and choose a model in Settings');
  return {
    name: 'anthropic', model,
    async complete(request, { signal } = {}) {
      const body = {
        model,
        max_tokens: 16000,
        stream: true,
        system: request.messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n\n'),
        messages: toAnthropicMessages(request.messages),
        // Inputs stream as generated; the registry validates every argument object.
        tools: request.tools.map((t) => ({ name: t.function.name, description: t.function.description, input_schema: t.function.parameters, eager_input_streaming: true })),
        // One tool call per turn keeps the trace easy to follow.
        tool_choice: { type: 'auto', disable_parallel_tool_use: true },
        output_config: { effort },
        // Server-side refusal fallback (routes by refusal category).
        ...(fallbacks ? { fallbacks: 'default' } : {}),
      };
      const extraHeaders = fallbacks ? { 'anthropic-beta': 'server-side-fallback-2026-07-01' } : {};
      return withRetry(async () => accumulateAnthropicStream(readSse(await providerFetch('anthropic', '/v1/messages', { apiKey, body, signal, timeoutMs, extraHeaders, fetchImpl }))), { signal });
    },
  };
}

// --- Google Gemini (generateContent, manual function calling) ------------------

export function toGeminiContents(messages) {
  const names = new Map(); // tool_call_id -> function name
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
  const text = (content.parts || []).filter((p) => p.text && !p.thought).map((p) => p.text).join('') || null;
  const finish = toolCalls.length ? 'tool_calls' : (GEMINI_STOP[cand.finishReason] ?? 'stop');
  return canonical({ role: 'assistant', content: text, ...(toolCalls.length ? { tool_calls: toolCalls } : {}), provider_content: { provider: 'google', content } },
    finish, usageOf(res), res.modelVersion);
}

function usageOf(res) {
  const u = res.usageMetadata || {};
  return { prompt_tokens: u.promptTokenCount ?? 0, completion_tokens: (u.candidatesTokenCount ?? 0) + (u.thoughtsTokenCount ?? 0), total_tokens: u.totalTokenCount ?? 0 };
}

// Merge streamed GenerateContentResponse chunks; parts are kept as received
// (thought signatures must stay attached to their parts).
export async function accumulateGeminiStream(events, { nextId }) {
  const parts = [];
  let finishReason, usageMetadata, modelVersion, promptFeedback;
  for await (const ev of events) {
    const j = JSON.parse(ev.data);
    if (j.error) throw new LlmError('PROVIDER_ERROR', `LLM provider error: ${scrub(j.error.message)}`, { status: j.error.code });
    const c = j.candidates?.[0];
    if (c?.content?.parts) parts.push(...c.content.parts);
    finishReason = c?.finishReason ?? finishReason;
    usageMetadata = j.usageMetadata ?? usageMetadata;
    modelVersion = j.modelVersion ?? modelVersion;
    promptFeedback = j.promptFeedback ?? promptFeedback;
  }
  const res = parts.length ? { candidates: [{ content: { role: 'model', parts }, finishReason }], usageMetadata, modelVersion } : { promptFeedback, usageMetadata, modelVersion };
  return fromGeminiResponse(res, { nextId });
}

export function createGoogleClient({ apiKey, model, timeoutMs, fetchImpl }) {
  if (!apiKey || !model) throw new LlmError('NOT_CONFIGURED', 'Add a Gemini API key and choose a model in Settings');
  if (!MODEL_ID.test(model)) throw new LlmError('NOT_CONFIGURED', 'Gemini model must be an API model ID');
  let counter = 0;
  const nextId = () => `call_gemini_${Date.now().toString(36)}_${++counter}`;
  return {
    name: 'google', model,
    async complete(request, { signal } = {}) {
      const body = {
        contents: toGeminiContents(request.messages),
        systemInstruction: { parts: [{ text: request.messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n\n') }] },
        tools: [{ functionDeclarations: request.tools.map((t) => ({ name: t.function.name, description: t.function.description, parametersJsonSchema: t.function.parameters })) }],
        toolConfig: { functionCallingConfig: { mode: 'AUTO' } },
      };
      const path = `/v1beta/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse`;
      return withRetry(async () => accumulateGeminiStream(readSse(await providerFetch('google', path, { apiKey, body, signal, timeoutMs, fetchImpl })), { nextId }), { signal });
    },
  };
}

// --- key validation -------------------------------------------------------------

// Validate an API key by listing models (free, no tokens) and return the model
// IDs usable for tool calling. Errors never include the key.
export async function listModels(provider, apiKey, { timeoutMs = 15_000, fetchImpl } = {}) {
  const get = async (path) => (await providerFetch(provider, path, { apiKey, method: 'GET', timeoutMs, fetchImpl })).json();
  if (provider === 'openai') {
    const j = await get('/v1/models');
    return (j.data ?? []).map((m) => m.id).filter((id) => /^(gpt-|o\d)/.test(id)
      // Keep chat models that support function calling on Chat Completions.
      && !/(audio|realtime|transcribe|tts|image|search|embedding|instruct|codex|-pro\b|deep-research|moderation|davinci|babbage)/.test(id)).sort();
  }
  if (provider === 'anthropic') {
    const ids = [];
    let after = null;
    for (let page = 0; page < 10; page++) {
      const j = await get(`/v1/models?limit=100${after ? `&after_id=${encodeURIComponent(after)}` : ''}`);
      ids.push(...(j.data ?? []).map((m) => m.id));
      if (!j.has_more) break;
      after = j.last_id;
    }
    return ids.filter((id) => /^claude-/.test(id));
  }
  if (provider === 'google') {
    const ids = [];
    let token = null;
    for (let page = 0; page < 10; page++) {
      const j = await get(`/v1beta/models?pageSize=1000${token ? `&pageToken=${encodeURIComponent(token)}` : ''}`);
      for (const m of j.models ?? []) {
        const actions = m.supportedGenerationMethods ?? m.supportedActions ?? [];
        if (actions.includes('generateContent') && /gemini/i.test(m.name)) ids.push(m.name.replace(/^models\//, ''));
      }
      if (!j.nextPageToken) break;
      token = j.nextPageToken;
    }
    return ids;
  }
  throw new LlmError('NOT_CONFIGURED', `Unknown LLM provider "${provider}"`);
}

// Sensible default model after a key is verified (the user can change it).
// Prefers a fast, inexpensive, tool-capable model from the key's real list.
const DEFAULT_MODEL_PREFERENCES = {
  // flash-lite: cheapest and highest-capacity tier; the newest flash is often overloaded (HTTP 503).
  google: [/^gemini-[\d.]+-flash-lite$/, /^gemini-[\d.]+-flash$/, /^gemini-.*flash/],
  // Sonnet: strong tool use at a lower price than Opus (users pay for their own usage).
  anthropic: [/^claude-sonnet-5-5$/, /^claude-sonnet-/, /^claude-opus-/, /^claude-/],
  openai: [/^gpt-5(\.\d+)?-mini$/, /^gpt-5(\.\d+)?$/, /^gpt-/],
};
const versionOf = (id) => (id.match(/(\d+(?:\.\d+)?)/)?.[1] ?? '0').split('.').map(Number);
const newerFirst = (a, b) => { const [x, y] = [versionOf(a), versionOf(b)]; return (y[0] - x[0]) || ((y[1] ?? 0) - (x[1] ?? 0)); };
export function pickDefaultModel(provider, models) {
  for (const re of DEFAULT_MODEL_PREFERENCES[provider] ?? []) {
    const hits = models.filter((m) => re.test(m) && !/preview|exp|image|tts|audio|embedding/i.test(m)).sort(newerFirst);
    if (hits.length) return hits[0];
  }
  return null;
}

// --- factory --------------------------------------------------------------------

// Status of each provider for the UI (never includes key material).
export function providerStatus(creds) {
  return PROVIDERS.map((id) => {
    const c = creds[id] ?? {};
    const validModel = Boolean(c.model) && MODEL_ID.test(c.model);
    return { id, label: PROVIDER_LABELS[id], configured: Boolean(c.hasKey) && validModel, model: c.model ?? null, keyHint: c.keyHint ?? null,
      savedAt: c.savedAt ?? null, ...(c.model && !validModel ? { problem: 'Model must be an API model ID (no spaces)' } : {}) };
  });
}

export function createLlmClient(provider, { apiKey, model, config, fetchImpl }) {
  const timeoutMs = config.limits.llmTimeoutMs;
  if (provider === 'openai') return createOpenAIClient({ apiKey, model, timeoutMs, sendParallelToolCallsParam: config.sendParallelToolCallsParam, fetchImpl });
  if (provider === 'anthropic') return createAnthropicClient({ apiKey, model, timeoutMs, effort: config.anthropicEffort, fallbacks: config.anthropicFallbacks, fetchImpl });
  if (provider === 'google') return createGoogleClient({ apiKey, model, timeoutMs, fetchImpl });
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

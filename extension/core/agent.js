// The explicit agent loop (CLAUDE.md §5). One bounded *session*:
//   1. send the COMPLETE message history + tool definitions to the LLM
//   2. append the assistant message exactly as returned (all tool call IDs)
//   3. if it asked for tools: run each via the registry, append one `tool`
//      message per call ID, and loop
//   4. otherwise validate completion and finish
// Nothing is truncated inside a session; limits end the session instead.
import { SYSTEM_PROMPT, buildUserQuery } from './prompt.js';
import { LlmError } from './llm.js';

const SECRET_KEYS = /^(api[-_]?key|authorization|token|password|secret|pairing[-_]?token)$/i;
const SECRET_VALUES = /\b(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|Bearer\s+[A-Za-z0-9._~+/-]{16,})/g;

// Redacted copy for traces only. The messages sent to the LLM are never altered.
export function redact(value, secrets = []) {
  const scrub = (s) => {
    let out = s.replace(SECRET_VALUES, '[REDACTED]');
    for (const sec of secrets) if (sec && sec.length >= 8) out = out.split(sec).join('[REDACTED]');
    return out;
  };
  const walk = (v, key) => {
    if (key && SECRET_KEYS.test(key)) return '[REDACTED]';
    if (key === 'signature' || key === 'thoughtSignature') return '[opaque provider signature]';
    if (typeof v === 'string') return scrub(v);
    if (Array.isArray(v)) return v.map((x) => walk(x));
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, k)]));
    return v;
  };
  return walk(value);
}

// Ensure every tool call has a unique ID before it enters history, so each
// tool result can be matched to exactly one call.
function normalizeToolCalls(message, step) {
  const seen = new Set();
  return (message.tool_calls || []).map((c, i) => {
    let id = typeof c.id === 'string' && c.id ? c.id : `call_local_${step}_${i}`;
    for (let n = i; seen.has(id); n++) id = `${c.id || 'call_local'}_${n}`;
    seen.add(id);
    return { ...c, id };
  });
}

function finalizeRun({ choice, context, trace, usage, step }) {
  const reasons = [];
  if (choice.finish_reason === 'length') reasons.push('OUTPUT_TRUNCATED');
  if (choice.finish_reason === 'refusal' || choice.finish_reason === 'content_filter') reasons.push('MODEL_DECLINED');
  if (choice.finish_reason === 'malformed') reasons.push('MALFORMED_RESPONSE');
  // An eligible, non-duplicate incident that was never queued is unfinished work.
  for (const [id, v] of context.verified) {
    const dup = context.history.get(id)?.duplicate;
    if (v.verdict.decision === 'eligible' && !v.notificationsOff && !dup && !context.queued.some((q) => q.candidateId === id)) reasons.push(`REQUIRED_NOTIFICATION_NOT_QUEUED:${id}`);
  }
  const status = reasons.length ? 'incomplete' : 'completed';
  return { status, reasons, finalText: choice.message?.content ?? null, steps: step, usage };
}

async function finalizeIncompleteRun({ reason, trace, usage, step, detail, error = null }) {
  await trace('decision_summary', { step, status: 'incomplete', reason, detail: detail ?? null });
  return { status: reason === 'PROVIDER_FAILED' ? 'failed' : 'incomplete', reasons: [reason], detail: detail ?? null, error, finalText: null, steps: step, usage };
}

export async function runAgent({ client, registry, trace, context, now = new Date(), maxSteps = 10, sessionBudgetMs, signal, secrets = [] }) {
  const messages = [
    { role: 'system', content: SYSTEM_PROMPT },
    { role: 'user', content: buildUserQuery(now) },
  ];
  const deadline = Date.now() + sessionBudgetMs;
  const usage = { calls: 0, prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 };

  for (let step = 1; step <= maxSteps; step++) {
    if (Date.now() >= deadline) return finalizeIncompleteRun({ reason: 'TIME_BUDGET_EXCEEDED', trace, usage, step });
    if (signal?.aborted) return finalizeIncompleteRun({ reason: 'RUN_CANCELLED', trace, usage, step });

    // Full, untruncated history goes to the model; the trace gets a redacted snapshot.
    await trace('llm_request', { step, provider: client.name, model: client.model, messageCount: messages.length, messages: redact(messages, secrets) });
    let response;
    try {
      const callSignal = AbortSignal.any([signal ?? new AbortController().signal, AbortSignal.timeout(Math.max(1, deadline - Date.now()))]);
      response = await client.complete({ messages, tools: registry.definitions }, { signal: callSignal });
    } catch (err) {
      const e = err instanceof LlmError ? err : new LlmError('PROVIDER_ERROR', 'LLM call failed');
      await trace('llm_error', { step, code: e.code, message: redact(e.message, secrets), retryAfterSeconds: e.retryAfterSeconds, quota: e.quota ?? null });
      return finalizeIncompleteRun({ reason: 'PROVIDER_FAILED', trace, usage, step, detail: `${e.code}: ${redact(e.message, secrets)}`,
        error: { code: e.code, retryAfterSeconds: e.retryAfterSeconds, quota: e.quota ?? null } });
    }

    const choice = response?.choices?.[0];
    if (!choice?.message || choice.message.role !== 'assistant') {
      await trace('llm_error', { step, code: 'MALFORMED_RESPONSE', message: 'Response had no assistant message' });
      return finalizeIncompleteRun({ reason: 'MALFORMED_RESPONSE', trace, usage, step });
    }
    usage.calls++;
    for (const k of ['prompt_tokens', 'completion_tokens', 'total_tokens']) usage[k] += response.usage?.[k] ?? 0;

    const toolCalls = normalizeToolCalls(choice.message, step);
    // Preserve assistant content and ALL tool call IDs, names and arguments
    // (plus provider-native content that must be replayed unchanged).
    const assistant = { role: 'assistant', content: choice.message.content ?? null,
      ...(toolCalls.length ? { tool_calls: toolCalls } : {}),
      ...(choice.message.provider_content ? { provider_content: choice.message.provider_content } : {}) };
    messages.push(assistant);
    await trace('llm_response', { step, finishReason: choice.finish_reason, message: redact(assistant, secrets), usage: response.usage ?? null, cumulativeUsage: { ...usage } });

    // Never run tools from a truncated, refused or filtered response.
    if (!toolCalls.length || ['length', 'refusal', 'content_filter', 'malformed'].includes(choice.finish_reason)) {
      const result = finalizeRun({ choice, context, trace, usage, step });
      await trace('decision_summary', { step, status: result.status, reasons: result.reasons, finalText: result.finalText, decisions: context.decisions, queued: context.queued });
      return result;
    }

    for (const call of toolCalls) {
      await trace('tool_call', { step, id: call.id, name: call.function?.name, arguments: redact(call.function?.arguments ?? '', secrets) });
      // dispatch validates JSON, schema and session rules and never throws.
      const result = await registry.dispatch(call, context);
      await trace('tool_result', { step, id: call.id, name: call.function?.name, result: redact(result, secrets) });
      messages.push({ role: 'tool', tool_call_id: call.id, content: JSON.stringify(result) });
    }
    // Next iteration sends all prior messages, including the new tool outputs.
  }
  return finalizeIncompleteRun({ reason: 'MAX_STEPS_EXCEEDED', trace, usage, step: maxSteps });
}

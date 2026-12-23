import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toOpenAIBody, toAnthropicMessages, fromAnthropicResponse, echoableAnthropicContent, toGeminiContents, fromGeminiResponse,
  createLlmClient, providerStatus, listModels, LlmError } from '../extension/core/llm.js';
import { redact } from '../extension/core/agent.js';
import { TOOL_DEFINITIONS } from '../extension/core/tools.js';
import { testConfig } from './helpers.js';

// A canonical history with two tool calls answered in order.
const history = [
  { role: 'system', content: 'SYS' },
  { role: 'user', content: 'Check advisories' },
  { role: 'assistant', content: 'Fetching.', tool_calls: [
    { id: 'c1', type: 'function', function: { name: 'fetch_security_advisories', arguments: '{"lookbackDays":7}' } },
    { id: 'c2', type: 'function', function: { name: 'verify_threat', arguments: '{"candidateId":"CVE-2099-1"}' } }] },
  { role: 'tool', tool_call_id: 'c1', content: '{"ok":true,"candidates":[]}' },
  { role: 'tool', tool_call_id: 'c2', content: '{"ok":false,"error":{"code":"INVALID_ARGUMENTS"}}' },
];

// Fake fetch that returns an SSE stream and records the request.
function sseFetch(events, { status = 200 } = {}) {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, init, body: init.body ? JSON.parse(init.body) : null });
    const text = events.map((e) => (typeof e === 'string' ? `data: ${e}\n\n` : `event: ${e.event}\ndata: ${JSON.stringify(e.data)}\n\n`)).join('');
    return new Response(text, { status, headers: { 'content-type': 'text/event-stream' } });
  };
  impl.calls = calls;
  return impl;
}
const config = testConfig();
const request = { messages: history, tools: TOOL_DEFINITIONS };

test('OpenAI body strips provider-native content and disables parallel calls', () => {
  const withNative = [...history, { role: 'assistant', content: 'x', provider_content: { provider: 'anthropic', content: [] } }];
  const body = toOpenAIBody({ messages: withNative, tools: TOOL_DEFINITIONS }, 'm');
  assert.ok(body.messages.every((m) => !('provider_content' in m)));
  assert.equal(body.parallel_tool_calls, false);
});

test('OpenAI stream: tool-call deltas are reassembled; key goes only to api.openai.com as a Bearer header', async () => {
  const f = sseFetch([
    JSON.stringify({ model: 'gpt-x', choices: [{ index: 0, delta: { role: 'assistant', tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: { name: 'verify_', arguments: '{"candid' } }] } }] }),
    JSON.stringify({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { name: 'threat', arguments: 'ateId":"CVE-2099-1"}' } }] }, finish_reason: 'tool_calls' }] }),
    JSON.stringify({ choices: [], usage: { prompt_tokens: 10, completion_tokens: 3, total_tokens: 13 } }),
    '[DONE]',
  ]);
  const client = createLlmClient('openai', { apiKey: 'sk-test-openai-0123456789', model: 'gpt-x', config, fetchImpl: f });
  const res = await client.complete(request);
  const call = res.choices[0].message.tool_calls[0];
  assert.deepEqual([call.id, call.function.name, JSON.parse(call.function.arguments)], ['call_1', 'verify_threat', { candidateId: 'CVE-2099-1' }]);
  assert.equal(res.choices[0].finish_reason, 'tool_calls');
  assert.equal(res.usage.total_tokens, 13);
  assert.equal(new URL(f.calls[0].url).origin, 'https://api.openai.com');
  assert.equal(f.calls[0].init.headers.authorization, 'Bearer sk-test-openai-0123456789');
  assert.equal(f.calls[0].init.credentials, 'omit');
  assert.equal(f.calls[0].init.redirect, 'error');
  assert.equal(f.calls[0].body.stream, true);
});

test('Anthropic: tool results grouped in one user turn, errors flagged, ids preserved', () => {
  const msgs = toAnthropicMessages(history);
  assert.deepEqual(msgs.map((m) => m.role), ['user', 'assistant', 'user']);
  assert.deepEqual(msgs[1].content.map((b) => b.type), ['text', 'tool_use', 'tool_use']);
  assert.deepEqual(msgs[2].content.map((b) => b.tool_use_id), ['c1', 'c2']);
  assert.equal(msgs[2].content[1].is_error, true);
});

test('Anthropic stream: thinking + signature + streamed tool input are rebuilt and replayed verbatim', async () => {
  const f = sseFetch([
    { event: 'message_start', data: { type: 'message_start', message: { model: 'claude-x', usage: { input_tokens: 20 } } } },
    { event: 'content_block_start', data: { type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } } },
    { event: 'content_block_delta', data: { type: 'content_block_delta', index: 0, delta: { type: 'signature_delta', signature: 'sig123' } } },
    { event: 'content_block_stop', data: { type: 'content_block_stop', index: 0 } },
    { event: 'content_block_start', data: { type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'tu_1', name: 'verify_threat', input: {} } } },
    { event: 'content_block_delta', data: { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '{"candidateId":' } } },
    { event: 'content_block_delta', data: { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '"CVE-2099-1"}' } } },
    { event: 'content_block_stop', data: { type: 'content_block_stop', index: 1 } },
    { event: 'message_delta', data: { type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 7 } } },
    { event: 'message_stop', data: { type: 'message_stop' } },
  ]);
  const client = createLlmClient('anthropic', { apiKey: 'sk-ant-test-0123456789abcd', model: 'claude-x', config, fetchImpl: f });
  const res = await client.complete(request);
  const msg = res.choices[0].message;
  assert.equal(res.choices[0].finish_reason, 'tool_calls');
  assert.equal(msg.tool_calls[0].id, 'tu_1');
  assert.deepEqual(JSON.parse(msg.tool_calls[0].function.arguments), { candidateId: 'CVE-2099-1' });
  assert.deepEqual(msg.provider_content.content, [{ type: 'thinking', thinking: '', signature: 'sig123' }, { type: 'tool_use', id: 'tu_1', name: 'verify_threat', input: { candidateId: 'CVE-2099-1' } }]);
  assert.equal(res.usage.total_tokens, 27);
  const h = f.calls[0].init.headers;
  assert.equal(new URL(f.calls[0].url).origin, 'https://api.anthropic.com');
  assert.equal(h['x-api-key'], 'sk-ant-test-0123456789abcd');
  assert.equal(h['anthropic-version'], '2023-06-01');
  assert.equal(h['anthropic-beta'], 'server-side-fallback-2026-07-01');
  assert.equal(f.calls[0].body.fallbacks, 'default');
  assert.deepEqual(f.calls[0].body.tool_choice, { type: 'auto', disable_parallel_tool_use: true });
  assert.ok(f.calls[0].body.tools.every((t) => t.eager_input_streaming === true));
  const replay = toAnthropicMessages([{ role: 'user', content: 'u' }, msg]);
  assert.deepEqual(replay[1].content, msg.provider_content.content);
  assert.equal(redact(msg).provider_content.content[0].signature, '[opaque provider signature]');
});

test('Anthropic stream: malformed streamed tool JSON reaches the registry verbatim (-> INVALID_JSON)', async () => {
  const f = sseFetch([
    { event: 'message_start', data: { type: 'message_start', message: { model: 'claude-x', usage: {} } } },
    { event: 'content_block_start', data: { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'tu_2', name: 'verify_threat', input: {} } } },
    { event: 'content_block_delta', data: { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: '{"candidateId": "CVE' } } },
    { event: 'message_delta', data: { type: 'message_delta', delta: { stop_reason: 'max_tokens' }, usage: { output_tokens: 1 } } },
  ]);
  const res = await createLlmClient('anthropic', { apiKey: 'sk-ant-test-0123456789abcd', model: 'claude-x', config, fetchImpl: f }).complete(request);
  assert.equal(res.choices[0].finish_reason, 'length');
  assert.equal(res.choices[0].message.tool_calls[0].function.arguments, '{"candidateId": "CVE');
  assert.deepEqual(res.choices[0].message.provider_content.content[0].input, {});
});

test('Anthropic: refusal maps to a non-success finish; fallback echo rules', () => {
  assert.equal(fromAnthropicResponse({ stop_reason: 'refusal', content: [] }).choices[0].finish_reason, 'refusal');
  const content = [{ type: 'thinking', thinking: '' }, { type: 'text', text: 'partial' }, { type: 'fallback', from: {}, to: {} }, { type: 'thinking', thinking: '' }, { type: 'text', text: 'final' }];
  assert.deepEqual(echoableAnthropicContent(content).map((b) => b.type), ['text', 'fallback', 'thinking', 'text']);
});

test('Gemini: functionCall/functionResponse translation keeps ids and names', () => {
  const contents = toGeminiContents(history);
  assert.deepEqual(contents.map((c) => c.role), ['user', 'model', 'user']);
  assert.deepEqual(contents[2].parts.map((p) => [p.functionResponse.id, p.functionResponse.name]), [['c1', 'fetch_security_advisories'], ['c2', 'verify_threat']]);
});

test('Gemini stream: parts kept with thought signatures; missing ids assigned; key in x-goog-api-key header only', async () => {
  const f = sseFetch([
    JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: 'thinking', thought: true }] } }] }),
    JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ functionCall: { name: 'verify_threat', args: { candidateId: 'X' } }, thoughtSignature: 'abc' }] }, finishReason: 'STOP' }],
      usageMetadata: { promptTokenCount: 3, candidatesTokenCount: 2, totalTokenCount: 5 }, modelVersion: 'gemini-x' }),
  ]);
  const client = createLlmClient('google', { apiKey: 'AIzaTESTtestTESTtest0123456789', model: 'gemini-3.5-flash-lite', config, fetchImpl: f });
  const res = await client.complete(request);
  const msg = res.choices[0].message;
  assert.equal(res.choices[0].finish_reason, 'tool_calls');
  assert.match(msg.tool_calls[0].id, /^call_gemini_/);
  assert.equal(msg.provider_content.content.parts[1].thoughtSignature, 'abc');
  assert.equal(msg.provider_content.content.parts[1].functionCall.id, msg.tool_calls[0].id);
  assert.equal(msg.content, null, 'thought text is not surfaced as the answer');
  const url = new URL(f.calls[0].url);
  assert.equal(url.origin, 'https://generativelanguage.googleapis.com');
  assert.equal(url.pathname, '/v1beta/models/gemini-3.5-flash-lite:streamGenerateContent');
  assert.ok(!url.search.includes('AIza'), 'key never in the URL');
  assert.equal(f.calls[0].init.headers['x-goog-api-key'], 'AIzaTESTtestTESTtest0123456789');
  const blocked = fromGeminiResponse({ promptFeedback: { blockReason: 'SAFETY' } }, { nextId: () => 'x' });
  assert.equal(blocked.choices[0].finish_reason, 'content_filter');
});

test('provider HTTP errors: auth vs transient, retried with backoff, never include the key', async () => {
  let n = 0;
  const flaky = async () => { n++; return n === 1 ? new Response(JSON.stringify({ error: { message: 'overloaded' } }), { status: 503 }) : new Response('data: [DONE]\n\n', { status: 200 }); };
  const ok = await createLlmClient('openai', { apiKey: 'sk-test-openai-0123456789', model: 'gpt-x', config, fetchImpl: flaky }).complete(request);
  assert.equal(n, 2);
  assert.equal(ok.choices[0].finish_reason, 'stop');
  const bad = async () => new Response(JSON.stringify({ error: { message: 'API key not valid. key=AIzaTESTtestTESTtest0123456789' } }), { status: 400 });
  await assert.rejects(createLlmClient('google', { apiKey: 'AIzaTESTtestTESTtest0123456789', model: 'gemini-x', config, fetchImpl: bad }).complete(request),
    (e) => e instanceof LlmError && e.code === 'AUTH_ERROR' && !e.message.includes('AIzaTEST'));
});

test('listModels parses each provider format (free key validation)', async () => {
  const j = (body) => async () => new Response(JSON.stringify(body), { status: 200 });
  assert.deepEqual(await listModels('openai', 'k', { fetchImpl: j({ data: [{ id: 'gpt-5' }, { id: 'whisper-1' }, { id: 'gpt-4o-audio' }] }) }), ['gpt-5']);
  assert.deepEqual(await listModels('anthropic', 'k', { fetchImpl: j({ data: [{ id: 'claude-opus-5-5' }], has_more: false }) }), ['claude-opus-5-5']);
  assert.deepEqual(await listModels('google', 'k', { fetchImpl: j({ models: [{ name: 'models/gemini-3.5-flash-lite', supportedGenerationMethods: ['generateContent'] }, { name: 'models/embedding-001', supportedGenerationMethods: ['embedContent'] }] }) }), ['gemini-3.5-flash-lite']);
});

test('provider status never exposes key material and rejects display names', () => {
  const status = providerStatus({ google: { hasKey: true, model: 'Gemini 3.5 Flash-Lite', keyHint: '…abcd' }, anthropic: { hasKey: true, model: 'claude-opus-5-5', keyHint: '…wxyz' } });
  assert.deepEqual(status.map((p) => [p.id, p.configured]), [['openai', false], ['anthropic', true], ['google', false]]);
  assert.match(status[2].problem, /model ID/);
  assert.throws(() => createLlmClient('google', { apiKey: '', model: 'x', config }), (e) => e.code === 'NOT_CONFIGURED');
});

test('SSE parser: last event without a trailing blank line, CRLF and bare CR line endings', async () => {
  const { readSse } = await import('../extension/core/llm.js');
  const collect = async (text) => { const out = []; for await (const e of readSse(new Response(text))) out.push(JSON.parse(e.data).a); return out; };
  assert.deepEqual(await collect('data:{"a":1}\n\ndata:{"a":2}'), [1, 2]);
  assert.deepEqual(await collect('data: {"a":1}\r\n\r\ndata: {"a":2}\r\r'), [1, 2]);
});

test('LLM timeouts: a slow but steady stream completes; a stalled stream fails as TIMEOUT and is not retried', async () => {
  const enc = new TextEncoder();
  const slow = (chunks, gapMs, stallAfter = Infinity) => {
    let n = 0;
    const impl = async () => { n++; return new Response(new ReadableStream({
      async start(c) {
        for (let i = 0; i < chunks.length; i++) {
          if (i >= stallAfter) return; // never closes
          await new Promise((r) => setTimeout(r, gapMs));
          c.enqueue(enc.encode(chunks[i]));
        }
        c.close();
      } })); };
    impl.count = () => n;
    return impl;
  };
  const cfg = testConfig({ limits: { ...testConfig().limits, llmTimeoutMs: 120 } });
  const chunk = (t) => `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: t } }] })}\n\n`;
  // Five chunks 60 ms apart = 300 ms total, longer than the 120 ms header timeout.
  const steady = slow([chunk('a'), chunk('b'), chunk('c'), chunk('d'), chunk('e'), 'data: [DONE]\n\n'], 60);
  const ok = await createLlmClient('openai', { apiKey: 'sk-test-openai-0123456789', model: 'gpt-x', config: cfg, fetchImpl: steady }).complete(request);
  assert.equal(ok.choices[0].message.content, 'abcde');

  const { readSse } = await import('../extension/core/llm.js');
  const stalled = await slow([chunk('a'), chunk('b')], 5, 1)();
  await assert.rejects(async () => { for await (const _ of readSse(stalled, { idleMs: 80 })) { /* drain */ } },
    (e) => e instanceof LlmError && e.code === 'TIMEOUT' && e.midStream === true);
});

test('Anthropic stream: an empty text block is not kept for replay', async () => {
  const { accumulateAnthropicStream } = await import('../extension/core/llm.js');
  async function* ev() {
    yield { data: JSON.stringify({ type: 'message_start', message: { model: 'm', usage: { input_tokens: 1 } } }) };
    yield { data: JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }) };
    yield { data: JSON.stringify({ type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 't1', name: 'fetch_security_advisories', input: {} } }) };
    yield { data: JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '{"lookbackDays":7}' } }) };
    yield { data: JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 3 } }) };
  }
  const r = await accumulateAnthropicStream(ev());
  assert.deepEqual(r.choices[0].message.provider_content.content.map((b) => b.type), ['tool_use']);
});

test('model lists and defaults: unusable OpenAI models are hidden; Claude defaults to Sonnet', async () => {
  const { pickDefaultModel } = await import('../extension/core/llm.js');
  const fake = async () => new Response(JSON.stringify({ data: ['gpt-5-mini', 'gpt-3.5-turbo-instruct', 'gpt-5-pro', 'gpt-5-codex', 'o4-mini', 'text-embedding-3'].map((id) => ({ id })) }));
  assert.deepEqual(await listModels('openai', 'sk-test-openai-0123456789', { fetchImpl: fake }), ['gpt-5-mini', 'o4-mini']);
  assert.equal(pickDefaultModel('anthropic', ['claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5']), 'claude-sonnet-5-5');
});

// Gemini puts its rate-limit details in the body (google.rpc.RetryInfo and
// QuotaFailure), not in a Retry-After header. A shape taken from live responses.
const gemini429 = (retryDelay, quotaId, extra = {}) => JSON.stringify({ error: { code: 429, status: 'RESOURCE_EXHAUSTED',
  message: 'You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.dev/gemini-api/docs/rate-limits.',
  details: [
    { '@type': 'type.googleapis.com/google.rpc.QuotaFailure', violations: [{ quotaMetric: 'generativelanguage.googleapis.com/generate_content_free_tier_requests', quotaId, quotaDimensions: { model: 'gemini-3.5-flash-lite', location: 'global' }, quotaValue: extra.quotaValue ?? '15' }] },
    ...(retryDelay ? [{ '@type': 'type.googleapis.com/google.rpc.RetryInfo', retryDelay }] : []),
  ] } });

test('Gemini 429: the body retry delay is honoured and the quota is named; a daily quota is not retried', async () => {
  const { retryDelayMs } = await import('../extension/core/llm.js');
  let n = 0;
  const perMinute = async () => { n++; return n === 1 ? new Response(gemini429('0.2s', 'GenerateRequestsPerMinutePerProjectPerModel-FreeTier'), { status: 429 })
    : new Response(`data: ${JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: 'ok' }] }, finishReason: 'STOP' }] })}\n\n`, { status: 200 }); };
  const client = createLlmClient('google', { apiKey: 'AIzaTESTtestTESTtest0123456789', model: 'gemini-3.5-flash-lite', config, fetchImpl: perMinute });
  const res = await client.complete(request);
  assert.equal(n, 2, 'retried once after the body retry delay');
  assert.equal(res.choices[0].message.content, 'ok');

  let m = 0;
  const perDay = async () => { m++; return new Response(gemini429('43200s', 'GenerateRequestsPerDayPerProjectPerModel-FreeTier', { quotaValue: '20' }), { status: 429 }); };
  await assert.rejects(createLlmClient('google', { apiKey: 'AIzaTESTtestTESTtest0123456789', model: 'gemini-3.5-flash-lite', config, fetchImpl: perDay }).complete(request),
    (e) => e instanceof LlmError && e.code === 'RATE_LIMITED' && e.quota?.perDay === true && /free tier.*20 requests per day.*gemini-3\.5-flash-lite/i.test(e.message) && !/AIza|head to/.test(e.message));
  assert.equal(m, 1, 'a daily quota is not retried: waiting a minute cannot help');

  // Delay policy: hinted delay + margin, capped at about a minute; hints beyond that give up.
  const err = (retryAfterSeconds, quota = null) => new LlmError('RATE_LIMITED', 'x', { retryAfterSeconds, quota });
  assert.equal(retryDelayMs(err(36), 1), 37_000);
  assert.equal(retryDelayMs(err(null), 1), 5_000);
  assert.equal(retryDelayMs(err(null), 3), 30_000);
  assert.equal(retryDelayMs(err(600), 1), null);
  assert.equal(retryDelayMs(err(10, { perDay: true }), 1), null);
  assert.equal(retryDelayMs(new LlmError('PROVIDER_ERROR', 'x', { status: 503 }), 2), 4_000);
});

test('a rate-limit wait is cut short when the call is aborted, and the provider error is what surfaces', async () => {
  const slow = async () => new Response(gemini429('30s', 'GenerateRequestsPerMinutePerProjectPerModel-FreeTier'), { status: 429 });
  const client = createLlmClient('google', { apiKey: 'AIzaTESTtestTESTtest0123456789', model: 'gemini-3.5-flash-lite', config, fetchImpl: slow });
  const started = Date.now();
  await assert.rejects(client.complete(request, { signal: AbortSignal.timeout(100) }), (e) => e instanceof LlmError && e.code === 'RATE_LIMITED');
  assert.ok(Date.now() - started < 5_000, 'did not sleep the full retry delay');
});

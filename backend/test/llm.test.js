import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toOpenAIBody, toAnthropicMessages, fromAnthropicResponse, echoableAnthropicContent, toGeminiContents, fromGeminiResponse,
  createLlmClient, providerStatus, LlmError } from '../src/llm.js';
import { redact } from '../src/agent.js';
import { TOOL_DEFINITIONS } from '../src/tools.js';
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

test('OpenAI body strips provider-native content and disables parallel calls', () => {
  const withNative = [...history, { role: 'assistant', content: 'x', provider_content: { provider: 'anthropic', content: [] } }];
  const body = toOpenAIBody({ messages: withNative, tools: TOOL_DEFINITIONS }, 'm');
  assert.ok(body.messages.every((m) => !('provider_content' in m)));
  assert.equal(body.parallel_tool_calls, false);
  assert.equal(body.messages.length, withNative.length);
});

test('Anthropic: tool results grouped in one user turn, errors flagged, ids preserved', () => {
  const msgs = toAnthropicMessages(history);
  assert.deepEqual(msgs.map((m) => m.role), ['user', 'assistant', 'user']);
  assert.deepEqual(msgs[1].content.map((b) => b.type), ['text', 'tool_use', 'tool_use']);
  assert.deepEqual(msgs[1].content[1].input, { lookbackDays: 7 });
  assert.deepEqual(msgs[2].content.map((b) => b.tool_use_id), ['c1', 'c2']);
  assert.equal(msgs[2].content[1].is_error, true);
  assert.equal(msgs[2].content[0].is_error, undefined);
});

test('Anthropic: native content (thinking blocks) is replayed verbatim', () => {
  const native = [{ type: 'thinking', thinking: '', signature: 'sig' }, { type: 'tool_use', id: 't1', name: 'verify_threat', input: { candidateId: 'X' } }];
  const res = fromAnthropicResponse({ model: 'claude-x', stop_reason: 'tool_use', content: native, usage: { input_tokens: 10, output_tokens: 5 } });
  const msg = res.choices[0].message;
  assert.equal(res.choices[0].finish_reason, 'tool_calls');
  assert.equal(msg.tool_calls[0].id, 't1');
  assert.equal(res.usage.total_tokens, 15);
  const replay = toAnthropicMessages([{ role: 'user', content: 'u' }, msg]);
  assert.deepEqual(replay[1].content, native);
  assert.equal(redact(msg).provider_content.content[0].signature, '[opaque provider signature]');
});

test('Anthropic: refusal and max_tokens map to non-success finishes; fallback echo rules', () => {
  assert.equal(fromAnthropicResponse({ stop_reason: 'refusal', content: [] }).choices[0].finish_reason, 'refusal');
  assert.equal(fromAnthropicResponse({ stop_reason: 'max_tokens', content: [] }).choices[0].finish_reason, 'length');
  const content = [{ type: 'thinking', thinking: '' }, { type: 'text', text: 'partial' }, { type: 'fallback', from: {}, to: {} }, { type: 'thinking', thinking: '' }, { type: 'text', text: 'final' }];
  assert.deepEqual(echoableAnthropicContent(content).map((b) => b.type), ['text', 'fallback', 'thinking', 'text']);
});

test('Gemini: functionCall/functionResponse translation keeps ids and names', () => {
  const contents = toGeminiContents(history);
  assert.deepEqual(contents.map((c) => c.role), ['user', 'model', 'user']);
  assert.equal(contents[1].parts[1].functionCall.id, 'c1');
  assert.deepEqual(contents[2].parts.map((p) => [p.functionResponse.id, p.functionResponse.name]), [['c1', 'fetch_security_advisories'], ['c2', 'verify_threat']]);
});

test('Gemini: missing call ids are assigned and stored for exact replay; thought signatures preserved', () => {
  let n = 0;
  const res = fromGeminiResponse({ candidates: [{ content: { role: 'model', parts: [{ functionCall: { name: 'verify_threat', args: { candidateId: 'X' } }, thoughtSignature: 'abc' }] }, finishReason: 'STOP' }],
    usageMetadata: { promptTokenCount: 3, candidatesTokenCount: 2, totalTokenCount: 5 } }, { nextId: () => `g${++n}` });
  const msg = res.choices[0].message;
  assert.equal(msg.tool_calls[0].id, 'g1');
  assert.equal(msg.provider_content.content.parts[0].functionCall.id, 'g1');
  assert.equal(msg.provider_content.content.parts[0].thoughtSignature, 'abc');
  const replay = toGeminiContents([{ role: 'user', content: 'u' }, msg, { role: 'tool', tool_call_id: 'g1', content: '{"ok":true}' }]);
  assert.equal(replay[2].parts[0].functionResponse.id, 'g1');
  assert.equal(replay[2].parts[0].functionResponse.name, 'verify_threat');
  const blocked = fromGeminiResponse({ promptFeedback: { blockReason: 'SAFETY' } }, { nextId: () => 'x' });
  assert.equal(blocked.choices[0].finish_reason, 'content_filter');
});

test('provider factory requires key + model and never exposes keys in status', () => {
  const config = testConfig({ anthropicApiKey: 'sk-ant-secretsecretsecret', anthropicModel: 'claude-opus-5-5', googleApiKey: '', googleModel: '' });
  assert.throws(() => createLlmClient('google', config), (e) => e instanceof LlmError && e.code === 'NOT_CONFIGURED');
  assert.throws(() => createLlmClient('other', config), (e) => e.code === 'NOT_CONFIGURED');
  assert.equal(createLlmClient('anthropic', config).name, 'anthropic');
  const status = providerStatus(config);
  assert.deepEqual(status.map((p) => [p.id, p.configured]), [['openai', false], ['anthropic', true], ['google', false]]);
  assert.ok(!JSON.stringify(status).includes('secret'));
});

test('display names are rejected as model IDs and provider errors keep a scrubbed reason', async () => {
  const config = testConfig({ googleApiKey: 'AIzaFAKEFAKEFAKEFAKEFAKEFAKEFAKE', googleModel: 'Gemini 3.5 Flash-Lite' });
  const g = providerStatus(config).find((p) => p.id === 'google');
  assert.equal(g.configured, false);
  assert.match(g.problem, /model ID/);
  assert.equal(providerStatus(testConfig({ googleApiKey: 'k', googleModel: 'gemini-3.5-flash-lite' })).find((p) => p.id === 'google').configured, true);
});

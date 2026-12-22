// The extension core must run in a browser: no Node built-ins, no SDKs, no
// eval-based libraries. Also checks the portable SHA-256 and schema validator.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { sha256Hex } from '../extension/core/sha256.js';
import { validate } from '../extension/core/schema.js';
import { TOOL_DEFINITIONS } from '../extension/core/tools.js';
import { EXT } from './helpers.js';

const walk = (dir) => readdirSync(dir).flatMap((f) => { const p = path.join(dir, f); return statSync(p).isDirectory() ? walk(p) : [p]; });

test('extension code has no Node built-ins, npm SDK imports, eval or remote imports', () => {
  for (const file of walk(EXT).filter((f) => f.endsWith('.js'))) {
    const src = readFileSync(file, 'utf8');
    const rel = path.relative(EXT, file);
    assert.ok(!/from ['"]node:|require\(|process\.env|Buffer\./.test(src), `${rel}: Node-only API`);
    assert.ok(!/from ['"](openai|ajv|express|@anthropic-ai|@google)/.test(src), `${rel}: npm SDK import`);
    assert.ok(!/\beval\(|new Function\(/.test(src), `${rel}: eval`);
    assert.ok(!/import\s[^;]*from\s+['"]https?:/.test(src), `${rel}: remote import`);
  }
});

test('sha256 matches node:crypto', () => {
  for (const s of ['', 'abc', 'x'.repeat(1000), 'émoji ✓ 🔐', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(64)]) {
    assert.equal(sha256Hex(s), createHash('sha256').update(s).digest('hex'));
  }
});

test('schema validator enforces the tool schemas', () => {
  const fetchSchema = TOOL_DEFINITIONS[0].function.parameters;
  assert.deepEqual(validate(fetchSchema, { lookbackDays: 7 }), []);
  assert.ok(validate(fetchSchema, { lookbackDays: 0 })[0].includes('>= 1'));
  assert.ok(validate(fetchSchema, { lookbackDays: 7.5 })[0].includes('integer'));
  assert.ok(validate(fetchSchema, {})[0].includes("required property 'lookbackDays'"));
  assert.ok(validate(fetchSchema, { lookbackDays: 7, url: 'x' })[0].includes("additional property 'url'"));
  const send = TOOL_DEFINITIONS[3].function.parameters;
  assert.ok(validate(send, { candidateId: 'x', summary: 'y'.repeat(401) })[0].includes('more than 400'));
  assert.ok(validate(send, { candidateId: 5, summary: 'y' })[0].includes('string'));
  assert.ok(validate({ type: 'array', uniqueItems: true, items: { enum: ['a', 'b'] } }, ['a', 'a'])[0].includes('duplicate'));
});

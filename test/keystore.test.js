import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createKeystore, memoryKv, memorySession, KeystoreError } from '../extension/core/keystore.js';

const KEY = 'AIzaREALLOOKINGkey0123456789abcdWXYZ';
const make = () => { const kv = memoryKv(); const session = memorySession(); return { kv, session, ks: createKeystore({ kv, session }) }; };
const dump = (kv) => JSON.stringify([...kv.raw.entries()].map(([k, v]) => [k, v instanceof CryptoKey ? '[CryptoKey]' : v]));

test('device mode: key is encrypted at rest, decrypts for use, status shows only a hint', async () => {
  const { kv, ks } = make();
  await ks.saveKey('google', KEY, 'gemini-3.5-flash-lite');
  assert.ok(!dump(kv).includes(KEY), 'plaintext key must never be stored');
  assert.ok(!dump(kv).includes(KEY.slice(0, 12)));
  assert.equal(await ks.getKey('google'), KEY);
  const status = await ks.status();
  assert.deepEqual(status.providers.google, { hasKey: true, model: 'gemini-3.5-flash-lite', keyHint: '…WXYZ', savedAt: status.providers.google.savedAt });
  assert.ok(!JSON.stringify(status).includes(KEY));
  assert.equal(status.mode, 'device');
  assert.equal(status.locked, false);
});

test('device key is a non-extractable AES-GCM CryptoKey', async () => {
  const { kv, ks } = make();
  await ks.saveKey('openai', 'sk-proj-abcdefghijklmnop0123456789');
  const deviceKey = kv.raw.get('keystore-device-key');
  assert.ok(deviceKey instanceof CryptoKey);
  assert.equal(deviceKey.extractable, false);
  assert.equal(deviceKey.algorithm.name, 'AES-GCM');
  await assert.rejects(crypto.subtle.exportKey('raw', deviceKey));
});

test('ciphertext is bound to its provider (swapping entries fails to decrypt)', async () => {
  const { kv, ks } = make();
  await ks.saveKey('openai', 'sk-proj-abcdefghijklmnop0123456789');
  await ks.saveKey('anthropic', 'sk-ant-abcdefghijklmnop0123456789');
  const state = kv.raw.get('keystore');
  [state.providers.openai.secret, state.providers.anthropic.secret] = [state.providers.anthropic.secret, state.providers.openai.secret];
  await assert.rejects(ks.getKey('openai'));
});

test('invalid key formats are rejected before storage', async () => {
  const { ks } = make();
  for (const bad of ['short', 'has spaces in the middle of it ok', 'x'.repeat(400)]) {
    await assert.rejects(ks.saveKey('google', bad), (e) => e instanceof KeystoreError && e.code === 'INVALID_KEY');
  }
});

test('passphrase mode: re-encrypts existing keys, locks, rejects wrong passphrase, unlocks, and can be removed', async () => {
  const { kv, session, ks } = make();
  await ks.saveKey('google', KEY, 'm');
  await assert.rejects(ks.enablePassphrase('short'), (e) => e.code === 'BAD_PASSPHRASE');
  await ks.enablePassphrase('correct horse battery');
  assert.equal(kv.raw.get('keystore').mode, 'passphrase');
  assert.equal(kv.raw.get('keystore').iterations, 600_000);
  assert.ok(!dump(kv).includes(KEY));
  assert.equal(await ks.getKey('google'), KEY);

  await ks.lock();
  assert.equal(session.raw.size, 0, 'nothing cached after lock');
  // A fresh worker (no memory cache) is locked too.
  const fresh = createKeystore({ kv, session });
  await assert.rejects(fresh.getKey('google'), (e) => e.code === 'LOCKED');
  assert.equal((await fresh.status()).locked, true);
  await assert.rejects(fresh.unlock('wrong passphrase!!'), (e) => e.code === 'BAD_PASSPHRASE');
  await fresh.unlock('correct horse battery');
  assert.equal(await fresh.getKey('google'), KEY);
  // Survives a worker restart within the browser session (memory-only session storage).
  assert.equal(await createKeystore({ kv, session }).getKey('google'), KEY);

  await fresh.disablePassphrase('correct horse battery');
  const back = createKeystore({ kv, session: memorySession() });
  assert.equal((await back.status()).mode, 'device');
  assert.equal(await back.getKey('google'), KEY);
});

test('removing a key deletes its ciphertext', async () => {
  const { kv, ks } = make();
  await ks.saveKey('anthropic', 'sk-ant-abcdefghijklmnop0123456789', 'claude-opus-5-5');
  await ks.removeKey('anthropic');
  assert.equal(await ks.getKey('anthropic'), null);
  assert.equal(kv.raw.get('keystore').providers.anthropic, undefined);
});

test('changing the passphrase requires the current one; concurrent saves are not lost', async () => {
  const { kv, ks } = make();
  await ks.saveKey('google', KEY, 'm');
  await ks.enablePassphrase('correct horse battery');
  await assert.rejects(ks.enablePassphrase('a brand new passphrase'), (e) => e.code === 'BAD_PASSPHRASE');
  await assert.rejects(ks.enablePassphrase('a brand new passphrase', 'wrong passphrase!!'), (e) => e.code === 'BAD_PASSPHRASE');
  // A key saved while the (slow) re-encryption runs must survive it.
  const KEY2 = 'sk-ant-test-0123456789abcdef';
  await Promise.all([ks.enablePassphrase('a brand new passphrase', 'correct horse battery'), ks.saveKey('anthropic', KEY2, 'claude-x')]);
  const fresh = createKeystore({ kv, session: memorySession() });
  await fresh.unlock('a brand new passphrase');
  assert.equal(await fresh.getKey('google'), KEY);
  assert.equal(await fresh.getKey('anthropic'), KEY2);
});

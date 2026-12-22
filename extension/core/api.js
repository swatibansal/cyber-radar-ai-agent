// In-extension API. Extension pages send { method, path, body } messages to
// the service worker, which dispatches them here. Same routes as the former
// local HTTP backend, minus the network: no listener, no CORS, no pairing
// token. The service worker only accepts messages from its own pages.
import { validate } from './schema.js';
import { SOURCES } from './sources/registry.js';
import { providerStatus, PROVIDERS, PROVIDER_ORIGINS, PROVIDER_LABELS, MODEL_ID, listModels, LlmError, pickDefaultModel } from './llm.js';
import { KeystoreError } from './keystore.js';

const settingsSchema = {
  type: 'object', additionalProperties: false, minProperties: 1,
  properties: {
    monitoringEnabled: { type: 'boolean' },
    notifications: { enum: ['critical', 'off'] },
    audiences: { type: 'array', uniqueItems: true, minItems: 1, items: { enum: ['consumer', 'enterprise', 'developer', 'cloud'] } },
    llmProvider: { enum: [...PROVIDERS, null] },
    scheduleMinutes: { enum: [60, 120, 240, 480, 720, 1440] },
  },
};
const keySchema = { type: 'object', additionalProperties: false, required: ['apiKey'], properties: { apiKey: { type: 'string', minLength: 16, maxLength: 300 }, model: { type: 'string', maxLength: 128 } } };
const modelSchema = { type: 'object', additionalProperties: false, required: ['model'], properties: { model: { type: 'string', minLength: 1, maxLength: 128 } } };
const reviewSchema = { type: 'object', additionalProperties: false, required: ['action'], properties: { action: { enum: ['dismiss', 'requeue'] }, note: { type: 'string', maxLength: 500 } } };
const passSchema = { type: 'object', additionalProperties: false, required: ['passphrase'], properties: { passphrase: { type: 'string', minLength: 1, maxLength: 200 } } };
const modeSchema = { type: 'object', additionalProperties: false, required: ['mode'], properties: { mode: { enum: ['demo', 'live'] } } };
const ID = /^[A-Za-z0-9_.:-]{1,200}$/;

const ok = (data) => ({ status: 200, data });
const err = (status, error, extra = {}) => ({ status, data: { error, ...extra } });

// ctx: { store(), config(), runner(), keystore, hasHostPermission(origin), setMode(mode),
//        getProvider(), setProvider(id|null), listModelsImpl }
// The chosen provider is global (shared by demo and live), like the keys.
export function createApiRouter(ctx) {
  const listModelsImpl = ctx.listModelsImpl ?? listModels;

  const runView = (r) => r && { id: r.id, trigger: r.trigger, mode: r.mode, status: r.status, startedAt: r.started_at, finishedAt: r.finished_at,
    summary: r.summary, error: r.error, sessions: r.sessions, llmCalls: r.llm_calls, usage: r.usage, coverage: r.coverage };
  const alertView = (a) => a && { id: a.id, incidentId: a.incident_id, revision: a.material_revision, kind: a.kind, mode: a.mode, title: a.title, message: a.message,
    details: a.details, createdAt: a.created_at, readAt: a.read_at, correctedAt: a.corrected_at, deliveryStatus: a.delivery_status, deliveryError: a.delivery_error ?? null };

  async function providers() {
    const ks = await ctx.keystore.status();
    return { list: providerStatus(ks.providers), keystore: { mode: ks.mode, locked: ks.locked } };
  }
  const llmFailure = (e) => {
    const code = e instanceof LlmError ? e.code : 'PROVIDER_ERROR';
    return code === 'AUTH_ERROR' ? err(400, 'The provider rejected this API key.', { code }) : err(502, `Could not reach the provider (${code}). Try again.`, { code });
  };
  // Settings as shown to pages: per-mode settings plus the global provider.
  const settingsView = async () => ({ ...ctx.store().getSettings(), llmProvider: (await ctx.getProvider()) ?? null });
  // After a key or model change: make sure a configured provider is selected.
  async function autoSelect(changed) {
    const list = (await providers()).list;
    const chosen = await ctx.getProvider();
    const current = list.find((p) => p.id === chosen);
    if (current?.configured) return;
    const pick = list.find((p) => p.id === changed && p.configured) ?? list.find((p) => p.configured);
    await ctx.setProvider(pick?.id ?? null);
  }
  const keystoreFailure = (e) => (e instanceof KeystoreError ? err(e.code === 'LOCKED' ? 423 : 400, e.message, { code: e.code }) : null);

  const routes = [
    ['GET', /^\/api\/status$/, async () => {
      const store = ctx.store();
      const p = await providers();
      return ok({ mode: ctx.config().mode, settings: await settingsView(), activeRunId: store.activeRun(), lastRun: runView(store.listRuns(1)[0]),
        latestAlert: alertView(store.listAlerts(1)[0]), unread: store.unreadCount(), providers: p.list, keystore: p.keystore,
        lastScheduledRun: runView(store.lastRunByTrigger('scheduled')), checkIntervalMinutes: ctx.config().checkIntervalMinutes,
        storageError: ctx.storageError?.() ?? null });
    }],
    ['POST', /^\/api\/runs$/, async (body) => {
      const store = ctx.store();
      const trigger = body?.trigger === 'scheduled' ? 'scheduled' : 'manual';
      if (trigger === 'scheduled' && !store.getSettings().monitoringEnabled) return err(409, 'Monitoring is paused');
      const { conflict, runId } = ctx.runner().startRun({ trigger });
      return conflict ? err(409, 'A run is already active', { runId }) : { status: 202, data: { runId } };
    }],
    ['GET', /^\/api\/runs$/, async () => ok({ runs: ctx.store().listRuns(20).map(runView) })],
    ['GET', /^\/api\/runs\/([^/]+)$/, async (_b, [id]) => {
      if (!ID.test(id)) return err(400, 'Invalid run id');
      const run = ctx.store().getRun(id);
      return run ? ok({ run: runView(run), trace: ctx.store().getTrace(id) }) : err(404, 'Run not found');
    }],
    ['GET', /^\/api\/sources$/, async () => {
      const rows = Object.fromEntries(ctx.store().listSources().map((s) => [s.id, s]));
      return ok({ sources: SOURCES.map((s) => ({ id: s.id, enabled: s.enabled !== false, owner: s.owner, scope: s.scope, mode: s.mode, entry: s.entry, knownGaps: s.knownGaps ?? null,
        status: rows[s.id]?.status ?? 'not_run', lastSuccessAt: rows[s.id]?.last_success_at ?? null, lastError: rows[s.id]?.last_error ?? null,
        records: rows[s.id]?.record_count ?? 0, lagSeconds: rows[s.id]?.lag_seconds ?? null, gap: Boolean(rows[s.id]?.gap_detected) })) });
    }],
    ['GET', /^\/api\/alerts$/, async () => ok({ alerts: ctx.store().listAlerts(50).map(alertView), unread: ctx.store().unreadCount() })],
    ['GET', /^\/api\/alerts\/([^/]+)$/, async (_b, [id]) => {
      if (!ID.test(id)) return err(400, 'Invalid alert id');
      const a = ctx.store().getAlert(id);
      return a ? ok({ alert: alertView(a) }) : err(404, 'Alert not found');
    }],
    ['POST', /^\/api\/alerts\/([^/]+)\/read$/, async (_b, [id]) => (ID.test(id) && ctx.store().markAlertRead(id) ? ok({ ok: true, unread: ctx.store().unreadCount() }) : err(404, 'Alert not found'))],
    ['GET', /^\/api\/review$/, async () => ok({ incidents: ctx.store().reviewQueue().map((i) => ({ id: i.id, type: i.type, title: i.title, revision: i.material_revision,
      reasonCodes: i.verdict?.reasonCodes ?? [], sourceUrls: i.verdict?.sourceUrls ?? [], updatedAt: i.updated_at })) })],
    ['POST', /^\/api\/review\/([^/]+)$/, async (body, [id]) => {
      if (!ID.test(id)) return err(400, 'Invalid incident id');
      if (validate(reviewSchema, body ?? {}).length) return err(400, 'action must be dismiss or requeue; note up to 500 characters');
      const out = ctx.store().reviewIncident(id, body.action, { note: body.note });
      return out ? ok({ ...out, history: ctx.store().reviewHistory(id) }) : err(409, 'Incident is not awaiting review');
    }],
    ['GET', /^\/api\/settings$/, async () => ok({ settings: await settingsView(), providers: (await providers()).list })],
    ['PATCH', /^\/api\/settings$/, async (body) => {
      const problems = validate(settingsSchema, body ?? {});
      if (problems.length) return err(400, `Invalid settings: ${problems.join('; ')}`);
      const { llmProvider, ...rest } = body;
      if (llmProvider !== undefined) {
        if (llmProvider && !(await providers()).list.find((p) => p.id === llmProvider)?.configured) {
          return err(400, `Add an API key and choose a model for ${PROVIDER_LABELS[llmProvider]} first.`);
        }
        await ctx.setProvider(llmProvider);
      }
      if (Object.keys(rest).length) ctx.store().patchSettings(rest);
      return ok({ settings: await settingsView() });
    }],
    ['POST', /^\/api\/mode$/, async (body) => {
      if (validate(modeSchema, body ?? {}).length) return err(400, 'mode must be demo or live');
      if (ctx.store().activeRun()) return err(409, 'Wait for the running check to finish.');
      await ctx.setMode(body.mode);
      return ok({ mode: ctx.config().mode });
    }],

    // --- BYOK credentials (write-only) ---------------------------------------
    ['GET', /^\/api\/credentials$/, async () => { const p = await providers(); return ok({ providers: p.list, keystore: p.keystore }); }],
    ['POST', /^\/api\/credentials\/([a-z]+)$/, async (body, [provider]) => {
      if (!PROVIDERS.includes(provider)) return err(404, 'Unknown provider');
      if (validate(keySchema, body ?? {}).length) return err(400, 'That does not look like an API key (16–300 printable characters, no spaces).');
      if (!(await ctx.hasHostPermission(PROVIDER_ORIGINS[provider]))) return err(403, `Allow access to ${PROVIDER_ORIGINS[provider]} first.`, { code: 'PERMISSION_REQUIRED' });
      const apiKey = body.apiKey.trim();
      let models;
      try { models = await listModelsImpl(provider, apiKey); } catch (e) { return llmFailure(e); }
      if (body.model && !models.includes(body.model)) return err(400, `Model ${body.model} is not available for this key.`, { models });
      // Keep a still-valid model, else pick a sensible default the user can change.
      const current = await ctx.keystore.getModel(provider);
      const model = body.model ?? (models.includes(current) ? current : pickDefaultModel(provider, models));
      try { await ctx.keystore.saveKey(provider, apiKey, model, { fallbackModel: pickDefaultModel(provider, models) }); }
      catch (e) { return keystoreFailure(e) ?? err(500, 'Could not store the key.'); }
      await autoSelect(provider);
      return ok({ provider: (await providers()).list.find((p) => p.id === provider), models, selected: await ctx.getProvider() });
    }],
    ['GET', /^\/api\/credentials\/([a-z]+)\/models$/, async (_b, [provider]) => {
      if (!PROVIDERS.includes(provider)) return err(404, 'Unknown provider');
      let key;
      try { key = await ctx.keystore.getKey(provider); } catch (e) { return keystoreFailure(e); }
      if (!key) return err(409, 'Add an API key first.');
      try { return ok({ models: await listModelsImpl(provider, key) }); } catch (e) { return llmFailure(e); }
    }],
    ['PATCH', /^\/api\/credentials\/([a-z]+)$/, async (body, [provider]) => {
      if (!PROVIDERS.includes(provider)) return err(404, 'Unknown provider');
      if (validate(modelSchema, body ?? {}).length || !MODEL_ID.test(body.model)) return err(400, 'Choose a model ID from the list.');
      let key;
      try { key = await ctx.keystore.getKey(provider); } catch (e) { return keystoreFailure(e); }
      if (!key) return err(409, 'Add an API key first.');
      let models;
      try { models = await listModelsImpl(provider, key); } catch (e) { return llmFailure(e); }
      if (!models.includes(body.model)) return err(400, `Model ${body.model} is not available for this key.`, { models });
      await ctx.keystore.setModel(provider, body.model);
      await autoSelect(provider);
      return ok({ provider: (await providers()).list.find((p) => p.id === provider), selected: await ctx.getProvider() });
    }],
    ['DELETE', /^\/api\/credentials\/([a-z]+)$/, async (_b, [provider]) => {
      if (!PROVIDERS.includes(provider)) return err(404, 'Unknown provider');
      await ctx.keystore.removeKey(provider);
      if ((await ctx.getProvider()) === provider) { await ctx.setProvider(null); await autoSelect(null); }
      return ok({ provider: (await providers()).list.find((p) => p.id === provider) });
    }],
    ['POST', /^\/api\/keystore\/passphrase$/, async (body) => {
      const schema = { ...passSchema, properties: { ...passSchema.properties, currentPassphrase: passSchema.properties.passphrase } };
      if (validate(schema, body ?? {}).length) return err(400, 'Enter a passphrase.');
      try { await ctx.keystore.enablePassphrase(body.passphrase, body.currentPassphrase); } catch (e) { return keystoreFailure(e) ?? err(500, 'Could not enable the passphrase.'); }
      return ok({ keystore: (await providers()).keystore });
    }],
    ['DELETE', /^\/api\/keystore\/passphrase$/, async (body) => {
      if (validate(passSchema, body ?? {}).length) return err(400, 'Enter your current passphrase.');
      try { await ctx.keystore.disablePassphrase(body.passphrase); } catch (e) { return keystoreFailure(e) ?? err(500, 'Could not change protection.'); }
      return ok({ keystore: (await providers()).keystore });
    }],
    ['POST', /^\/api\/keystore\/unlock$/, async (body) => {
      if (validate(passSchema, body ?? {}).length) return err(400, 'Enter your passphrase.');
      try { await ctx.keystore.unlock(body.passphrase); } catch (e) { return keystoreFailure(e) ?? err(500, 'Could not unlock.'); }
      return ok({ keystore: (await providers()).keystore });
    }],
    ['POST', /^\/api\/keystore\/lock$/, async () => { await ctx.keystore.lock(); return ok({ keystore: (await providers()).keystore }); }],
  ];

  return async function handle({ method = 'GET', path = '', body = null } = {}) {
    for (const [m, re, fn] of routes) {
      const match = re.exec(String(path));
      if (m === method && match) {
        try { return await fn(body, match.slice(1).map(decodeURIComponent)); }
        catch (e) { console.error('[csa] api error', path, e?.message); return err(500, 'Internal error'); }
      }
    }
    return err(404, 'Not found');
  };
}

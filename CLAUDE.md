# CLAUDE.md — Cyber Radar (standalone BYOK Chrome extension)

Guidance for anyone, human or AI agent, changing this repository. Read it with `README.md` before editing. Inspect the code before changing anything; keep changes small, readable and tested.

## 1. What this is

A self-contained Chrome Manifest V3 extension that checks official cybersecurity sources on a schedule and shows a Chrome notification **only** for a new, verified, actionable critical risk. Users bring their own LLM key (Google Gemini, Anthropic Claude or OpenAI). There is no backend, account, telemetry or content script. It is also a teaching codebase for building an LLM agent from scratch, so the agent loop must stay explicit and explainable.

Not a 24/7 service: it runs only while Chrome is open. Not antivirus: it never scans the user's devices.

## 2. Non-negotiables

- **Explicit loop.** `extension/core/agent.js` calls the model repeatedly inside a plain JavaScript loop. Every call sends the complete accumulated history for that session (system, user, assistant messages with tool calls, tool results, in order). Never truncate a session's history; limits end the session instead.
- **Four tools, native function calling.** `fetch_security_advisories`, `verify_threat`, `check_alert_history`, `send_notification`. The model chooses the tools; the runtime never hardcodes the business workflow as a fixed sequence of calls. Each tool has a JSON Schema with `additionalProperties: false`, validated arguments and structured, actionable errors. Exactly one tool result per tool call ID, even on failure.
- **Policy, not the model, approves alerts.** The model summarizes and selects; server-owned evidence and the deterministic policy in `core/policy.js` decide eligibility. Never accept a URL, source claim, severity override or recipient from the model. Source text is untrusted data.
- **Honest status.** A run is `completed` only when source coverage is complete, nothing was truncated and every required notification was queued. Otherwise it is `incomplete` (backlog kept) or `failed`. Never report an all-clear over degraded sources.
- **Full execution trace.** Every model request (redacted full messages), response, tool call, tool result, decision summary and run result is persisted and shown on the Trace page. Show observable actions and evidence-based reasons, never invented reasoning.
- **No frameworks.** No LangChain/LangGraph, agent SDKs, automatic tool runners, vector databases, bundlers or remotely hosted code. Plain ESM that runs unmodified in the service worker and in Node tests.
- **No secrets anywhere visible.** Keys are encrypted at rest (Section 4), sent only to their provider's origin, and never appear in storage sync, URLs, logs, traces, tool results or notifications. Traces are redacted before they are stored.
- **Demo mode never alerts about the real world.** Fixtures use fictional IDs (`CVE-2099-*`, `IC3-PSA99*`), alerts are labelled `[DEMO]` and stored in a separate database.

## 3. Architecture and layout

```
popup / options / trace / alert pages ──runtime messages──► background.js (module service worker)
  chrome.alarms (default 240 min) ───────────────────────►  ├─ core/api.js       in-extension router ({method, path, body})
                                                            ├─ core/runner.js    source prefetch → bounded agent sessions → terminal status
                                                            │    └─ core/agent.js explicit loop ⇄ core/llm.js (streamed fetch per provider)
                                                            ├─ core/tools.js     registry, schema validation, handlers, policy gate
                                                            ├─ core/store.js     SQLite (vendored sql.js WASM) persisted to IndexedDB (core/db.js)
                                                            ├─ core/keystore.js  AES-256-GCM, device key or passphrase (PBKDF2)
                                                            └─ chrome.notifications: claim → show → acknowledge
```

```text
extension/              the product; load unpacked from here
  manifest.json background.js api.js popup.* options.* trace.* alert.* privacy.html styles.css icons/
  vendor/               sql.js build (MIT), refreshed by scripts/vendor-sqljs.js
  core/                 agent, tools, policy, evidence, llm, runner, store/db, keystore, controller, config, schema, sha256
  core/sources/         registry, adapters/, safe http, parsers, ingest
  core/scenarios/       demo fixtures (critical, noncritical, source-failure, campaign, adversarial)
test/                   node --test; runs the same core with the same sql.js build, offline
scripts/                cli (one run in the terminal), smoke (live sources), e2e (real LLM), package (Web Store zip), vendor
docs/demo/              video recording kit and the automated draft recorder
```

Constraints that shaped the code: the extension CSP forbids `new Function` (so a small schema validator instead of Ajv), `crypto.subtle` is async (so a small sync SHA-256), Chrome stops a worker whose fetch response takes over 30 s to start (so LLM calls stream and the worker pings an extension API every 20 s during a run), and browsers cannot do DNS lookups (so sources use fixed HTTPS host allowlists, final-URL checks and `redirect: 'error'` for requests carrying secrets).

## 4. Keys (BYOK)

Keys are entered in password fields on the Settings page, passed to the worker by in-process message, validated by listing the provider's models (free), encrypted with AES-256-GCM bound to the provider, and stored in IndexedDB. **Device mode** (default) uses a non-extractable WebCrypto key so scheduled checks run unattended. **Passphrase mode** derives the key with PBKDF2-SHA-256 (600,000 iterations), keeps it only in `chrome.storage.session` after unlock, and pauses scheduled checks while locked (`KEYS_LOCKED`). Each provider origin is an `optional_host_permission`, requested on key save and removed on key removal. The UI shows only the last four characters.

## 5. Runs, sessions and limits

A run (manual button and alarm use the same path) does a deterministic prefetch of every enabled source into a shared inbox, then up to `maxSessionsPerRun` agent sessions, each with a fresh untruncated history and at most `maxStepsPerSession` model calls (`core/config.js`). Candidates are offered in small batches; the next batch is withheld until the current one is verified. Unprocessed candidates stay in the inbox for the next check. When the chosen model is busy, rate limited or silent, the run switches once to the provider's recommended model. Rate-limit retries honour the provider's hint (Gemini puts it in the 429 body), wait up to about a minute per call, and fail fast on a daily quota with the quota named.

Canonical demo sequence (five model calls): fetch → verify → check history → send → final answer, with message counts 2, 4, 6, 8, 10. Tests assert that each request is an unchanged prefix of the next and that every tool result matches its call ID.

## 6. Tool contracts (summary; see `core/tools.js`)

| Tool | Arguments | Success | Error codes |
|---|---|---|---|
| `fetch_security_advisories` | `{lookbackDays: 1..7}` (hint only) | bounded batch of `{candidateId,type,title,sourceIds,publishedAt,updatedAt}`, `hasMore`, per-source `coverage` | `SOURCE_UNAVAILABLE`, `INVALID_ARGUMENTS` (unverified batch) |
| `verify_threat` | `{candidateId}` from this session | evidence IDs, source URLs, CVSS (when applicable), exploitation status, audience, mitigation, `policyDecision`, `reasonCodes` | `EVIDENCE_INCOMPLETE` (needs review) |
| `check_alert_history` | `{candidateId}` verified in this session | `duplicate` and status for the current material revision | `HISTORY_UNAVAILABLE` |
| `send_notification` | `{candidateId, summary ≤400}` | `{queued:true, alertId, channel:'chrome', status:'pending'}` after a transactional re-check of evidence, policy, history and settings | `POLICY_BLOCKED`, `PERSISTENCE_ERROR` |

Shared envelope: `{ok:false, error:{code, message, retryable}}`. Also `UNKNOWN_TOOL`, `INVALID_JSON`, `TIMEOUT`, `RATE_LIMITED`. Tool results are bounded in size and never contain credentials, raw HTML or provider exceptions.

## 7. Sources, policy and state

**Sources** (`core/sources/registry.js`): CISA KEV, NIST NVD (enrichment, not exploitation proof), CISA advisories, NSA (registered, disabled: blocks automated access), NIST PQC, FBI IC3, FTC, SEC Investor.gov, Treasury OFAC, Apple, Google Chrome, Android, Microsoft MSRC (RSS + CVRF), AWS, GitHub Advisory Database. One adapter contract `fetchUpdates({cursor, since, until, signal})`, normalized records with provenance and evidence hashes, per-source watermarks, conditional requests, bounded catch-up, size and parser limits, and health status (`healthy/stale/rate_limited/failed/disabled`). A source counts as covered only with fixture tests and a passing `npm run smoke`. Never mark an unimplemented or failing adapter healthy. No general crawler, social media or paid search.

**Policy** (`core/policy.js`, versioned): paths `ACTIVE_EXPLOIT`, `URGENT_VENDOR_PATCH`, `CONFIRMED_CAMPAIGN`, `CRYPTO_CRITICAL`, `CRYPTOGRAPHY_CRITICAL`. Each needs a fresh or materially updated official statement, an identifiable affected product or audience the user selected, a concrete protective action and a new incident revision. Missing or conflicting evidence → `needs_review` (review queue, no alert). Confirmed but not urgent → `high`/`informational`, recorded only. Routine PQC news, NVD-only scores, speculation, stale and duplicate items never alert. Evidence extraction from free text is deterministic and negation-aware; the model's confidence is never a policy override.

**State** (`core/store.js`): SQLite with migrations, transactions, unique constraints and a run lease. Incidents carry aliases (CVE/GHSA/advisory IDs) and material revisions; corrections and withdrawals invalidate pending alerts visibly. Delivery key `(incidentId, materialRevision, channel, subscriptionId)`; alert and outbox row are written atomically; deliveries go pending → dispatching → accepted/failed/uncertain and are reconciled after a worker restart, never re-shown blindly. Fail closed on a corrupt database.

## 8. Extension rules

Permissions: `alarms`, `notifications`, `storage`; host permissions only for the fixed source hosts; LLM origins optional. CSP `script-src 'self' 'wasm-unsafe-eval'`. No content scripts, no `externally_connectable`, no remote code. Listeners registered at the top level of the worker. Notifications use stable IDs and open only the local alert page. Render tool output and source text as text, never HTML. Settings values are validated (interval 60–1440 min). Pages are thin and own no state.

## 9. Development

```bash
npm install && npm test                 # offline tests, same core and sql.js build as the extension
npm run run:cli -- --scenario campaign  # one demo run with its trace in the terminal
npm run run:cli -- --provider google --live
npm run smoke                           # live source check
npm run e2e -- --provider google        # real LLM against fixtures (costs tokens)
npm run package                         # tests + checks → dist/cyber-radar-<version>.zip
```

Live-provider scripts read keys from a gitignored `.env`; the extension never reads files or environment variables. Load `extension/` unpacked from `chrome://extensions` (Chrome 120+). It starts in Demo mode.

Working agreement: implement in small runnable increments with tests; use fixtures and the mock LLM first, live integrations second; do not refactor unrelated code; do not add dependencies to the extension; bump `version` in both `package.json` and `extension/manifest.json` together. Before claiming a change works, run `npm test`, and for LLM changes also `npm run e2e` with a real provider. Report what was actually run.

## 10. Acceptance checks that must keep passing

- The canonical critical fixture takes five model calls and all four tools; the trace proves full-history replay and call-ID matching. Re-running it queues no duplicate. A non-critical fixture ends without an alert.
- Source failure or a missing score yields incomplete coverage, never an all-clear. Non-CVE campaigns can alert without CVSS; routine PQC news, unsupported reports, stale, duplicate and speculative items cannot.
- Bad arguments, unknown tools, malformed JSON, unsupported call types and tool exceptions return structured errors; step, time and run budgets end cleanly with the backlog retained.
- Adversarial fixture text cannot bypass policy, call arbitrary tools, choose URLs or expose keys. Concurrent triggers cannot start two runs or duplicate an outbox row. A worker restart keeps pending work and never re-shows a notification blindly.
- No key material in code, storage, traces, tool results or the repository. `npm test` passes offline on a clean checkout.

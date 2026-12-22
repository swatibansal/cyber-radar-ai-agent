# Progress — Cyber Radar (Cybersecurity Intelligence Agent)

Last updated: 2026-12-21 (v0.3.0 review pass). Read this with `CLAUDE.md` at the start of each session.

## Current architecture (2026-12-22): standalone BYOK Chrome extension

There's no backend. The agent loop, tools, policy, 15 source adapters, SQLite store
(sql.js WebAssembly, persisted to IndexedDB) and keystore all run in the MV3
service worker. Users bring their own Gemini, Claude or OpenAI key. See CLAUDE.md §3.

| Area | Status |
|---|---|
| Phase 1 core (loop, tools, policy, sources, dedup, review queue) | Done, unchanged design |
| Standalone runtime (module SW, sql.js + IndexedDB, in-extension API router) | Done; tested in Node against a simulated Chrome |
| Streaming fetch adapters (OpenAI, Claude, Gemini) | Done; **Gemini verified live end to end** (`npm run e2e -- --provider google`: all 5 scenarios pass, 31 calls) |
| BYOK key storage (AES-GCM device key or PBKDF2 passphrase, optional host permissions) | Done; tested |
| Settings / popup / trace / alerts UI | Done; **not yet loaded in real Chrome** |
| Live sources | 14/14 enabled pass `npm run smoke` (NSA disabled), re-run after the v0.3.0 parser fixes |
| Public-release prep (v0.3.0) | LICENSE (MIT), in-extension privacy page, first-install welcome, `npm run package` (validated zip) — see "Review pass" below |

## Tests

`npm test` → **111 passing, 0 failing** (offline; ~10 s; uses the same vendored sql.js build as the extension).

| File | Covers |
|---|---|
| `agent.test.js` | canonical 5-call fixture, full-history prefix replay, call-ID matching, dedup on re-run, non-critical, partial and total outage, non-CVE/crypto/PQC, bad args/unknown tool/malformed JSON/unsupported call type, max steps, provider failure, malformed/truncated output, eligible-not-sent, time budget, prompt injection + key redaction (model echoes the key), concurrent triggers |
| `policy.test.js` | five alert paths, NVD as enrichment, stale, withdrawn, conflicts, audiences, fingerprint, negation-aware extraction |
| `tools.test.js` | strict schemas, server-enforced ordering, notifications off, duplicate re-offer, evidence changed after verify, bounded batches |
| `store.test.js` | restart via exported bytes, commit hooks persist only committed work, schema upgrade, corrupt DB fails closed, rollback, leases, outbox uniqueness/atomic claim, recovery, backup/restore, aliases, escalation, withdrawal/correction, trace pruning, record retention |
| `sources.test.js` | all adapter parsers, catch-up (CISA index, AWS archive), MSRC CVRF, 304, pagination, parser-change detection, URL allowlist, SSRF redirects (Node mode), browser follow-mode final-URL check, `redirect: 'error'` with secrets, `credentials: 'omit'`, size caps, Retry-After, empty-body handling, watermarks |
| `llm.test.js` | streamed reassembly for OpenAI tool deltas, Claude thinking/signature/partial JSON (incl. malformed → INVALID_JSON), Gemini thought signatures and generated IDs; provider origins and auth headers; key never in URL or errors; retry on 503; model listing |
| `keystore.test.js` | no plaintext at rest, non-extractable device key, provider-bound ciphertext, invalid keys rejected, passphrase enable/lock/unlock/wrong/remove, session-only cache, key removal |
| `controller.test.js` | real SW controller in a simulated Chrome: single alarm, alarm → run → one notification → ack → badge, persistence across worker restart, interval/pause/test mode, blocked notifications, reconciliation, demo/live separation, BYOK permission gate, locked keys pause runs, API validation, manifest/CSP/permission checks |
| `portable.test.js` | no Node built-ins, SDKs, eval or remote imports anywhere in `extension/`; SHA-256 matches node:crypto; schema validator |

### End-to-end with a real LLM (`npm run e2e`)

| Date | Provider / model | Path | Result |
|---|---|---|---|
| 2026-12-21 | Gemini `gemini-3.5-flash-lite` | old backend + SDK | all 5 scenarios passed |
| 2026-12-22 | Gemini `gemini-3.5-flash-lite` | **standalone core: BYOK keystore + streaming fetch** | **all 5 scenarios passed**; key validated (42 models), never stored in plaintext, never in a trace; ~36k input / ~1k output tokens |
| 2026-12-21 | Gemini `gemini-3.5-flash-lite` | v0.3.0 after review fixes | all 5 scenarios passed (campaign needed the new pre-stream timeout retry once; 2 parallel tool calls handled) |
| — | Claude, OpenAI | — | not run yet (no keys configured). The Claude request uses `output_config.effort`, `eager_input_streaming` and the server-side fallback beta: **run e2e before relying on Claude** |

## Source coverage

A source counts as **covered** only after fixture tests AND a passing live
smoke check (`npm run smoke`). Live smoke: 2026-12-22 (re-run after the standalone restructure: 14/14 pass).
**14/14 enabled sources covered** (NSA disabled by owner decision, 2026-12-22).

| Source | Fixture tests | Live smoke 2026-12-22 | Notes |
|---|---|---|---|
| cisa-kev | pass | PASS (35) | |
| nist-nvd | pass | PASS (156) | enrichment only; one request took **20.6 s**. The extension's 25 s timeout (under Chrome's 30 s fetch limit) would mark NVD degraded on a slower day |
| cisa-advisories | pass | PASS (30), no gap | RSS keeps ~30 items (~3 days); **index-page catch-up** (≤5 pages, ≤6 details) recovers older items. Stable record IDs (AA id or link) |
| nsa | pass | **DISABLED** | HTTP 200 with empty body (automated-access protection); disabled by owner decision. Joint advisories arrive via cisa-advisories |
| nist-pqc | pass | PASS (0) | verified: 25 dated items parsed, none PQC in window |
| fbi-ic3 | pass | PASS (1) | |
| ftc | pass | PASS (3) | |
| sec | pass | PASS (0) | verified: 25 dated items, newest Dec 8. Fixed: navigation links filtered |
| treasury-ofac | pass | PASS (1) | **fixed**: live page uses unquoted attributes; now reads `<time datetime>` |
| apple | pass | PASS (6, partial) | 6-detail-page cap per refresh; backlog continues next run |
| google-chrome | pass | PASS (2) | |
| google-android | pass | PASS (0) | **fixed**: page was served in Russian (geo locale); now forces `hl=en` + Accept-Language. Verified 12 dated rows, newest Dec 7 |
| microsoft | pass | PASS (163) | RSS + **CVRF** (`Exploited:Yes`, MSRC severity, CVSS, KB fix), downloaded only when a recent monthly doc changes. Verified over 30 days: 4 exploited CVEs → 2 eligible, 2 needs_review (no customer fix) |
| aws | pass | PASS (20) | RSS + **archive catch-up** from embedded bulletin JSON when RSS retention is short |
| github | pass | PASS (40) | |

## Decisions

- **Standalone BYOK extension** (2026-12-22, owner decision). The backend was removed and the core moved into `extension/core/`. Express, the provider SDKs, Ajv and the Node SQLite driver were replaced by streaming `fetch`, a small schema validator, a sync SHA-256 and vendored sql.js. Each replacement is forced by MV3 constraints (no bundler, CSP forbids `new Function`, Chrome's 30 s fetch rule).
- **Key storage choice:** default **device protection** (AES-256-GCM with a non-extractable WebCrypto key in IndexedDB). It is safe against copied profile data, sync and other extensions, and compatible with unattended scheduled checks. Optional **passphrase protection** (PBKDF2-SHA-256 600k) for users who accept unlocking once per browser session. Rejected: `chrome.storage.sync` (uploads to Google), plaintext `chrome.storage.local`, session-only storage as the default (would break schedules after every restart).
- **Least privilege:** LLM origins are `optional_host_permissions`, requested on key save and removed on key removal. Source hosts are fixed. No content scripts and no `externally_connectable`.
- **Demo mode** replaces `MOCK_MODE`: fixtures and mock LLM, a separate database, `[DEMO]` labels. A fresh install starts in Demo.
- Automatic-check interval is configurable (1–24 h, default 4 h). Settings page has a scheduler test mode (alarm every minute for 10 min).
- Canonical message history uses the OpenAI Chat Completions shape; Claude and
  Gemini adapters translate the full history on every call. Provider-native
  assistant content is kept in `provider_content` and replayed verbatim.
- Claude defaults: `claude-opus-5-5`, effort `medium`, `disable_parallel_tool_use`,
  server-side refusal fallback (`fallbacks: "default"`), on by default (`anthropicFallbacks` in `core/config.js`).
- A deterministic pre-screen at ingest settles clearly non-actionable records
  (NVD-only, stale, routine vendor critical, PQC news, unsupported campaign
  categories) without LLM cost. Everything else, including borderline `high`, goes to the agent.
- Material revision increments only after an incident was processed; evidence
  that arrives before processing refines the pending revision.

## Review pass (2026-12-21, v0.3.0)

Three parallel code reviews, then fixes with regression tests:

- **Agent/runner:** an eligible incident that wasn't sent (e.g. notifications off) stayed in the inbox and was re-verified in every session and run, which cost tokens and starved new work. Now it isn't re-offered within a run, and with notifications off it is recorded as `high`. `ctx.queued` is updated only after COMMIT. A ROLLBACK error no longer masks the original. Duplicate tool-call IDs are made unique without colliding. There's an in-memory run guard on top of the lease, and post-run delivery errors are caught.
- **Persistence:** a delivery claim is flushed to IndexedDB *before* the notification is shown, so a restart can't re-show it. Failed saves are surfaced as `storageError` in status and in the popup. Trace retention is "older than 30 days OR beyond 20 runs" (previously AND). Old run rows and evidence not backing an alert are pruned. Record pruning keeps the newest record per (incident, source).
- **LLM:** the 25 s limit applies to response headers only. After that, a 25 s idle timeout applies per chunk, so long Claude/GPT replies no longer fail and get retried (each attempt was billed). Mid-stream failures are not retried, except an explicit overload. Pre-stream timeouts are retried. The SSE parser handles a final event without a blank line, and CR line endings. Empty Claude text blocks are not replayed. The OpenAI model list hides instruct/pro/codex models. The Claude default is Sonnet 5.5 rather than Opus (users pay).
- **Keystore:** operations are serialized (a key saved during PBKDF2 was lost). The device key is created once even under concurrent first use. Unlock uses the stored iteration count. Changing a passphrase requires the current one, and there's now UI for it.
- **Sources:** HTML stripping no longer deletes text like `< 2.1 … >` (affected versions). FTC times use EST/EDT correctly. Zoneless dates are no longer read in the user's local time. Resuming beyond the 30-day clamp is reported as a gap. Body-read timeouts are reported as `TIMEOUT`. The GitHub watermark advances when the page cap is hit.
- **UI:** 409 errors are no longer shown as success (mode switch during a run, review, model change). The popup polls while a check runs. Every handler has error handling. "Remove key" keeps host access if the delete failed. The Alerts page sections load independently and explain cross-mode alert links. Source links must use an https host from the manifest. Branding is consistent. Dark-mode form controls, aria-live and labels were added.
- **Release:** `LICENSE` (MIT); `privacy.html` (data flows, key storage, retention, deletion), linked from the popup and Settings; a welcome card opens on first install; `homepage_url`, `short_name` and `default_title` added; `npm run package` runs the tests, checks versions, referenced files and key-like strings, and writes `dist/cyber-radar-<version>.zip`. The e2e harness was fixed: it lacked the global-provider hooks.

## First live Chrome run (2026-12-21) and fixes

The user's live run ended `MAX_STEPS_EXCEEDED` with 39 candidates untouched, and google-android was `SOURCE_UNAVAILABLE: Network error`. Both were reproduced in Node with `npm run run:cli -- --provider google --live` (new flag: real sources, extension fetch mode).
- **Agent paging loop:** the fetch tool's description said "call again while hasMore is true", so the model fetched 10 batches and verified none. Now the server withholds the next batch until every candidate in the current one is verified; the description and prompt say verify, then continue. `maxSessionsPerRun` went from 3 to 5. Result on the same backlog: 32 of 39 settled in one run, about 10 per session.
- **Run status:** a provider error (for example the Gemini free-tier rate limit) after productive sessions is now `incomplete`, not `failed`.
- **Android:** with a browser User-Agent, source.android.com redirects to a Google sign-in flow on accounts.google.com, which an extension fetch can't follow. The adapter now requests `auto_signin=false` (the URL that flow ends at). All 14 sources were re-checked with browser-like headers: no cross-host redirects remain.
- **Fallback model (second live run, `TIMEOUT` after 25 s × 3 on the saved model):** when the chosen model is overloaded, rate limited or silent, the run switches once to the provider's recommended model (stored when the key is saved; filled in once for older keys) and continues. The failure summary now names the provider and model. A page-flow test drives every popup/settings/trace/alerts message and route against the simulated controller.
- **Cost note:** the first live run works through the 7-day baseline backlog (about 100k tokens on Gemini flash-lite); later runs only see new items.

## Known limitations

- NSA disabled (automated-access protection). Catch-up for CISA/AWS is bounded (5 index pages / archive page, ≤6/≤4 detail fetches per run). Live LLM validated with Gemini only (fixture sources); Claude and OpenAI not yet run.
- Browser fetch cannot check DNS answers, so private-address SSRF checks apply only in Node scripts. The extension relies on fixed HTTPS allowlists, final-URL validation and no redirects for requests with secrets.
- Device-protection mode does not defend against an attacker with full control of the user's OS account (passphrase mode raises the bar).
- NVD can approach the 25 s per-request limit; a slow day shows NVD as degraded for that run. NVD discovery queries `cvssV3Severity=CRITICAL`, so CVEs with only a CVSS v4 score are found via KEV/vendor sources, not NVD discovery.
- Chrome host-permission paths are ignored for access, so `https://aws.amazon.com/*` stays host-wide; the adapter itself only requests `/security/security-bulletins/` paths.
- The MSRC CVRF document (~25 MB) is parsed in the service worker; it's only downloaded when a recent monthly document changes.
- Chrome alarms are best-effort; nothing runs while Chrome/backend/host is off.
- Operator review can dismiss/requeue `needs_review` items (audited) but cannot approve an alert; that is intentional.
- Phase 2 (Telegram) and the public-release gate (§10A) are not started.

## Remaining work (in order)

1. **Load the extension in Chrome** (Chrome 120+). Check: demo run → notification → trace; switch to Live, add the Gemini key, run now; scheduler test mode; passphrase lock/unlock; worker restart (chrome://extensions → service worker → stop) keeps data.
2. `npm run e2e -- --provider anthropic` / `openai` once those keys are available.
3. Revisit Phase 2 (Telegram) under the BYOK model (see CLAUDE.md §10 note).
4. Web Store submission per CLAUDE.md §10A: host the privacy text (from `extension/privacy.html`) at a public URL for the listing, write a justification for each of the 13 hosts and for `'wasm-unsafe-eval'` (sql.js), screenshots, then a small opt-in pilot. Nothing has been submitted.

Local leftovers from the old backend (gitignored, safe to delete when no longer needed): `backend/.env`, `backend/data/`. The e2e/smoke scripts still read keys from `backend/.env` as a fallback.

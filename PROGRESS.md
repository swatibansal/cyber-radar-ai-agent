# Progress — Cybersecurity Intelligence Agent

Last updated: 2026-12-21. Read this with `CLAUDE.md` at the start of each session.

## Milestones (CLAUDE.md §9)

| # | Milestone | Status |
|---|---|---|
| 1 | Mock LLM + explicit loop + 4 tools + history-growth tests | Done |
| 2 | KEV/NVD adapters, schema validation, SQLite migrations, policy + dedup | Done |
| 3 | Backend run API (202), persisted trace, outbox | Done; validated end to end with live Gemini (`npm run e2e`) |
| 4 | Chrome popup, alarms, trace page, native notifications | Code done; **not yet loaded in Chrome** (manual check pending) |
| 5 | All 15 registry adapters + non-CVE policy + correction handling | Done: 14/14 enabled sources pass live smoke; NSA disabled (owner decision) |
| 6 | Docs, runbook, observed results, production-core checklist | Done (README, this file); Chrome manual check pending |

Extra (user request, 2026-12-21): **multi-provider LLM support** (OpenAI,
Anthropic Claude, Google Gemini) selectable from the extension popup; keys stay
in `backend/.env`.

## Tests

`cd backend && npm test` → **95 passing, 0 failing** (offline, mocks only, ~2 s).

| File | Covers |
|---|---|
| `agent.test.js` | canonical 5-call fixture, full-history prefix replay, call-ID matching, duplicate run, non-critical, partial and total outage, non-CVE/crypto/PQC, bad args/unknown tool/malformed JSON/unsupported call type, max steps, provider failure, malformed and truncated output, eligible-not-sent, time budget, prompt injection + secret redaction, concurrent triggers |
| `policy.test.js` | all five alert paths, NVD-as-enrichment, stale, withdrawn, conflicting claims, audience selection, material fingerprint, negation-aware extraction |
| `tools.test.js` | strict schemas, server-enforced ordering, notifications-off, re-offer duplicate, evidence changed after verify, bounded batches |
| `store.test.js` | migrations on restart, corrupt DB fails closed, rollback, lease expiry, outbox uniqueness + atomic claim, restart recovery, backup/restore, cross-source aliases, material escalation, withdrawal → cancel + correction, trace pruning keeps dedup |
| `sources.test.js` | every adapter's parser fixture, 304 handling, NVD + GitHub pagination, detail-page bounds, parser-change detection, URL allowlist, private-IP/redirect SSRF, cross-origin secret stripping, size cap, Retry-After, 403 not bypassed, watermark/overlap idempotency, per-source failure isolation |
| `llm.test.js` | OpenAI/Claude/Gemini history translation, tool-result grouping, native-content replay (thinking blocks, thought signatures), refusal/max-token mapping, fallback echo rules, generated Gemini call IDs, provider config status |
| `extension.test.js` | real service worker in a simulated Chrome: single 4-hour alarm, scheduled trigger, polling start/stop, claim→show→ack with stable IDs, interval change and pause, scheduler test mode, offline backend, blocked notifications, restart reconciliation, no key persistence, minimal permissions |
| `server.test.js` | token auth, origin allowlist + CORS, Host check, 202/409, atomic claim over HTTP, ack, settings and provider validation, malformed JSON, sources endpoint |

### End-to-end with a real LLM (`npm run e2e`)

Drives the real HTTP API like the extension (start → poll → claim → ack → re-run)
with a real provider and the demo source fixtures. It checks full-history replay,
call-ID pairing, the policy-only alert set, demo labels, atomic claims, dedup on
re-run and secret redaction.

| Date | Provider / model | Result |
|---|---|---|
| 2026-12-21 | mock (harness self-check) | all checks passed, 30 calls |
| 2026-12-21 | Google Gemini `gemini-3.5-flash-lite` | **all 5 scenarios passed** (critical: canonical 5 calls; campaign: 8 calls, 2 non-CVE alerts; adversarial: no alert). One transient HTTP 503 overload on the first try was correctly reported as `failed` and passed on re-run. ~36k input / ~1k output tokens in total |
| — | Anthropic Claude | not run yet |
| — | OpenAI | not run yet |

Note: `GOOGLE_MODEL` must be the API model ID (`gemini-3.5-flash-lite`), not the
display name. Invalid IDs now show as "not configured", with a hint.

## Source coverage

A source counts as **covered** only after fixture tests AND a passing live
smoke check (`npm run smoke`). Live smoke: 2026-12-22, run from the user's machine.
**14/14 enabled sources covered** (NSA disabled by owner decision, 2026-12-22).

| Source | Fixture tests | Live smoke 2026-12-22 | Notes |
|---|---|---|---|
| cisa-kev | pass | PASS (35) | |
| nist-nvd | pass | PASS (154) | enrichment only; includes old CVEs modified recently (screened) |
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

- **LLM keys entered in the extension** (2026-12-22): captured in a password field on the settings page and sent once over the authenticated loopback API. They are stored backend-side in `data/credentials.json` (0600, gitignored), never in `chrome.storage`, never returned (masked hint only) and redacted from traces. The key is validated by listing models, which is free, so models are chosen from a real list. This keeps CLAUDE.md's rule that keys stay on the backend and are never in the extension.
- Automatic-check interval is configurable (1–24 h, default 4 h). Settings page has a scheduler test mode (alarm every minute for 10 min).

- Canonical message history uses the OpenAI Chat Completions shape; Claude and
  Gemini adapters translate the full history on every call. Provider-native
  assistant content is kept in `provider_content` and replayed verbatim.
- Claude defaults: `claude-opus-5-5`, effort `medium`, `disable_parallel_tool_use`,
  server-side refusal fallback (`fallbacks: "default"`), which can be turned off with `ANTHROPIC_FALLBACKS=off`.
- A deterministic pre-screen at ingest settles clearly non-actionable records
  (NVD-only, stale, routine vendor critical, PQC news, unsupported campaign
  categories) without LLM cost. Everything else, including borderline `high`, goes to the agent.
- Material revision increments only after an incident was processed; evidence
  that arrives before processing refines the pending revision.
- Node's built-in `node:sqlite` (no native deps). Prints an experimental
  warning on Node 23; prefer Node 24 LTS.

## Known limitations

- NSA disabled (automated-access protection). Catch-up for CISA/AWS is bounded (5 index pages / archive page, ≤6/≤4 detail fetches per run). Live LLM validated with Gemini only (fixture sources); Claude and OpenAI not yet run.
- DNS rebinding window: DNS is checked before connecting, but `fetch` resolves again.
- Chrome alarms are best-effort; nothing runs while Chrome/backend/host is off.
- `node:sqlite` is experimental in Node 23.
- Operator review can dismiss/requeue `needs_review` items (audited) but cannot approve an alert; that is intentional.
- Phase 2 (Telegram) and the public-release gate (§10A) are not started.

## Remaining work (in order)

1. Load the extension; enter a key in Settings; run the scheduler test mode; verify notification, click-through, badge and the review queue.
2. One live `MOCK_MODE=false` run with Gemini; record calls, tokens and outcome here.
3. `npm run e2e -- --provider anthropic` / `openai` once those keys are configured.
4. Phase 2 (Telegram) and the public-release gate (§10A) when explicitly requested.

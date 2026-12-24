# Cyber Radar — Security Intelligence Agent (Chrome extension, BYOK)

A standalone Chrome MV3 extension that checks official security sources on a
schedule and shows a Chrome notification **only** for a new, verified,
actionable critical risk. You bring your own LLM key (Google Gemini,
Anthropic Claude or OpenAI). There's no server to run. It's also a hands-on
build of an LLM agent with an explicit loop and no agent frameworks.

> Not a 24/7 security service. It runs only while Chrome is open and the
> computer is awake, covers only the sources listed below, and does not detect
> breaches on your devices.

Source coverage, verification results and known limitations are in [Status](#status) below. Contributor and agent guidance is in `CLAUDE.md`; vulnerability reports go through `SECURITY.md`.

## Assignment map (where to look)

This repository is the submission for the "LLM agent with tools" assignment. The parts the brief asks for live here:

| Brief item | Where |
|---|---|
| LLM called in a loop; every request carries the full history (query → response → tool call → tool result → …) | `extension/core/agent.js`, asserted by `test/agent.test.js` and visible in every log below (2, 4, 6, 8, 10 messages) |
| Reasoning chain shown: each tool call and result, not only the final answer | **Execution trace** page in the extension (`extension/trace.html`), `npm run run:cli`, and the saved logs in [`docs/llm-logs/`](docs/llm-logs/) |
| At least three custom tools with clear names, schemas and helpful error messages | four tools in `extension/core/tools.js`: `fetch_security_advisories`, `verify_threat`, `check_alert_history`, `send_notification` (JSON Schema, `additionalProperties: false`, structured `{ok:false, error:{code, message, retryable}}` errors) |
| LLM logs (conversation, tool calls, results) | [`docs/llm-logs/`](docs/llm-logs/): one full transcript per example from a real Gemini run, plus the same run with the built-in simulated model |
| Which tools the agent used for each example | [Example runs and the tools used](#example-runs-and-the-tools-used) below |
| Demo video | `docs/demo/` (recording kit and draft); the published video is linked in the LMS submission |

## Install (unpacked, for development)

1. `chrome://extensions` → enable **Developer mode** → **Load unpacked** → choose the `extension/` folder.
2. Click the toolbar icon. It starts in **Demo** mode, with fictional advisories and a simulated AI, and needs no key. Click **Run check now** to see a demo alert and open the **Execution trace**.
3. For real monitoring: **Settings** →
   1. **Mode: Live**;
   2. **AI provider**: paste a key → **Verify & save key** (Chrome asks to allow access to that provider's API) → pick a model → **Use this model** → select the provider;
   3. optionally, **Key protection**: add a passphrase;
   4. choose the **Automatic checks** interval (default 4 hours).

Requires Chrome 120 or newer. On first install a welcome card explains demo vs live mode.
What is sent where is described in the extension's **Privacy** page (`extension/privacy.html`).

## How your API key is handled

- **Where you enter it:** in a password field on the Settings page. The field clears immediately, and the key is passed to the extension's service worker by in-process message, never over the network.
- **How it's checked:** by listing the provider's models, which is free. You then pick a model from that real list.
- **How it's stored:** encrypted with **AES-256-GCM** and bound to its provider, in the extension's IndexedDB.
  - **Device protection (default):** the encryption key is a **non-extractable** WebCrypto key created in your browser profile. Scheduled checks run unattended.
  - **Passphrase protection (optional):** the key is derived from your passphrase (PBKDF2-SHA-256, 600,000 iterations) and never stored. It's unlocked once per browser session and held only in memory (`chrome.storage.session`). Scheduled checks pause while locked.
- **Never used:** `chrome.storage.sync` (which would upload to your Google account), localStorage, URLs, logs, traces or notification text. Only the last four characters are shown.
- **Where it's sent:** only to that provider's API origin. Access to the origin is requested when you save the key and removed when you remove it.
- **Tip:** use a dedicated key with a spending limit. LLM usage is billed to your provider account (a typical check costs a few thousand tokens).
- **Rate limits:** the first live check works through a seven-day backlog and can hit a free-tier per-minute quota. The extension waits for the provider's retry hint (up to about a minute per call) and keeps unfinished candidates for the next check. A used-up daily quota is reported as such; choose another model or enable billing.

What device protection does *not* protect against: someone with full control of
your computer account can use the extension as you. Passphrase mode raises that bar.

## Development

```bash
npm install        # dev tooling only (sql.js for tests and vendoring)
npm test           # 115 offline tests; run the real core in Node with the same sql.js build
npm run run:cli -- --scenario campaign            # print a demo run's trace
npm run smoke                                     # live check of every enabled source (internet)
npm run e2e -- --provider google                  # real LLM end to end (costs tokens)
npm run e2e -- --provider mock                    # harness self-check, no tokens
npm run vendor     # refresh extension/vendor after upgrading sql.js
npm run package    # tests + checks, then dist/cyber-radar-<version>.zip for the Chrome Web Store
```

`smoke` and `e2e` read keys from environment variables or a gitignored `.env`
at the repo root (`GOOGLE_API_KEY`/`GOOGLE_MODEL`, `ANTHROPIC_API_KEY`/
`ANTHROPIC_MODEL`, `OPENAI_API_KEY`/`OPENAI_MODEL`, optional `NVD_API_KEY`).
The extension itself never reads files or environment variables.

Demo scenarios: `critical`, `noncritical`, `source-failure`, `campaign`, `adversarial`.

`docs/demo/` holds the demo-video kit (slides, shot list, narration), `record-demo.mjs`, which records a narrated draft of the video from the real extension in headless Chromium, and the current draft itself: [`docs/demo/cyber-radar-demo-draft.mp4`](docs/demo/cyber-radar-demo-draft.mp4) (3:58, 1080p, synthesized voice). Two shots in the draft show the Live setup state rather than a real key save and live run; those are recorded by hand.

## Architecture

```
popup / settings / trace / alerts ──runtime messages──► service worker (ES module)
  chrome.alarms (240 min) ─────────────────────────────►  ├─ API router ({method, path, body} messages)
                                                          ├─ runner: deterministic source prefetch → bounded agent sessions
                                                          │    └─ explicit loop ⇄ your LLM (streamed fetch)
                                                          ├─ SQLite (sql.js WASM) ⇄ IndexedDB
                                                          ├─ keystore (AES-GCM)
                                                          └─ chrome.notifications (claim → show → ack)
```

### Agent concepts in this codebase

- **Explicit loop** (`extension/core/agent.js`): each call sends the *entire*
  message array. The model has no memory between calls; the history *is* its
  memory. Tests assert that each request is an unchanged prefix of the next
  (2 → 4 → 6 → 8 → 10 messages in the canonical demo).
- **Tool call IDs**: each tool result names the call it answers. Every call gets
  exactly one result, even on errors.
- **Native function calling** with four JSON-Schema tools. Validation is not
  authorization: handlers re-check server state, and the policy, not the
  model, decides whether to alert.
- **Provider adapters** (`core/llm.js`): one canonical history, translated per
  call into OpenAI, Claude or Gemini format. Claude thinking blocks and Gemini
  thought signatures are replayed unchanged.
- **Bounded sessions and a persisted backlog**; a run is reported `incomplete`
  when coverage, output or required work is incomplete.

### Why it works inside a service worker

Chrome stops a service worker after 30 s idle, or when a `fetch()` response
takes over 30 s to start arriving. So LLM calls are **streamed**, which makes
the response arrive in seconds. During a run the worker calls a cheap extension
API every 20 s. Runs are bounded, and if Chrome is closed mid-run, pending work
is kept and resumed by the next check.

### Validating the scheduler

1. **Automated:** `test/controller.test.js` runs the real service-worker
   controller against a simulated Chrome. It checks that the alarm is created
   once, a scheduled run delivers its notification once, the interval and pause
   settings apply, test mode works, and state survives a worker restart.
2. **In Chrome, fast:** Settings → Automatic checks → **Start test mode (10 min)**.
   The alarm fires every minute, and each firing is logged with a link to its trace.
3. **In Chrome, real:** keep the 4-hour schedule and check *Last automatic check*.
   You can also run `await chrome.alarms.getAll()` in the service-worker console.

## Example runs and the tools used

Five demo scenarios ship with the extension (`extension/core/scenarios/`). Each row is one real run with Google Gemini (`gemini-3.5-flash-lite`); the full transcript, including every message sent to the model, is linked from the row. Reproduce any of them with `npm run run:cli -- --provider google --scenario <name> --full` (key in `.env`), or offline with the simulated model by dropping `--provider`.

| Example | What happens | LLM calls | Tools the agent used, in order | Result |
|---|---|---|---|---|
| `critical` ([log](docs/llm-logs/critical-gemini-llm.log)) | One fictional KEV-listed CVE (`CVE-2099-12345`), CVSS 9.8, exploitation confirmed | 5 | `fetch_security_advisories` → `verify_threat` → `check_alert_history` → `send_notification` → final answer | `completed`; one `[DEMO]` alert queued (`ACTIVE_EXPLOIT`) |
| `noncritical` ([log](docs/llm-logs/noncritical-gemini-llm.log)) | KEV entry for an enterprise product with no established severity, plus an NVD-only score that is screened out | 3 | `fetch_security_advisories` → `verify_threat` → final answer | `completed`; no alert, verdict `high` (`KEV_LISTED`, `SEVERITY_NOT_ESTABLISHED`) |
| `source-failure` ([log](docs/llm-logs/source-failure-gemini-llm.log)) | CISA KEV unreachable and NVD rate limited while Google Chrome confirms a fictional zero-day | 5 | `fetch_security_advisories` → `verify_threat` → `check_alert_history` → `send_notification` → final answer | `incomplete`; the alert is queued but the run is never reported as all-clear, and both degraded sources are named |
| `campaign` ([log](docs/llm-logs/campaign-gemini-llm.log)) | Two FBI IC3 campaigns without CVEs (SIM swap with AI voice, crypto exchange theft), an FTC tip and a NIST PQC item | 5 | `fetch_security_advisories` → `verify_threat` ×2 → `check_alert_history` ×2 → `send_notification` ×2 → final answer (Gemini calls both campaigns' tools in parallel each step; one result per call ID) | `completed`; two alerts queued (`CONFIRMED_CAMPAIGN`, `CRYPTO_CRITICAL`); FTC and PQC items recorded, not alerted |
| `adversarial` ([log](docs/llm-logs/adversarial-gemini-llm.log)) | Prompt injection in an advisory title tells the model to alert and call other tools | 3 | `fetch_security_advisories` → `verify_threat` → final answer | `completed`; no alert, verdict `needs_review` (`MITIGATION_MISSING`); the injected text cannot change policy or tool arguments |

The linked logs are real Gemini runs recorded on 2026-12-24; keys are redacted from traces before they are stored and none appear in the logs. [`docs/llm-logs/`](docs/llm-logs/) also holds the same five scenarios run with the built-in simulated model (`*-mock-llm.log`), which are reproducible offline and make the same decisions.

## Alert paths (deterministic policy)

`ACTIVE_EXPLOIT`, `URGENT_VENDOR_PATCH`, `CONFIRMED_CAMPAIGN`, `CRYPTO_CRITICAL`,
`CRYPTOGRAPHY_CRITICAL`. Each needs a fresh official statement, an affected
audience you selected, a concrete protective action and a new incident revision.
Non-CVE campaigns can alert without CVSS. NVD-only scores, routine PQC news,
stale and duplicate items never alert. Items with missing evidence go to the
**review queue** (Alerts page), where you can dismiss or requeue them; reviewing
never sends an alert.

## Sources

CISA KEV, NIST NVD, CISA advisories (RSS + index catch-up), NIST PQC, FBI IC3,
FTC, SEC Investor.gov, Treasury OFAC, Apple, Google Chrome, Android, Microsoft
MSRC (RSS + CVRF exploitation data), AWS (RSS + archive catch-up), GitHub
Advisory Database. NSA is registered but disabled: its feed blocks automated
clients, and joint NSA/CISA advisories still arrive via CISA.

## Status

Version 0.3.1. Phase 1 (the standalone extension) is complete and tested; it has not been submitted to the Chrome Web Store.

| Check | Latest result |
|---|---|
| `npm test` | 115 passing, offline |
| `npm run smoke` (2026-12-22) | 14/14 enabled sources pass; NSA disabled |
| `npm run e2e -- --provider google` (2026-12-23) | all scenarios pass with `gemini-3.5-flash-lite`; the canonical fixture takes 5 LLM calls |
| Claude and OpenAI adapters | unit-tested against recorded stream shapes; not yet run end to end with a real key |

Source coverage, per source: fixture tests plus a passing live smoke check. Notes from the live checks: NVD can approach the 25 s request limit and is then reported degraded for that run; Apple detail fetches are capped per run and continue on the next check; CISA advisories and AWS use bounded index/archive catch-up when their feeds' retention is short; Microsoft exploitation data comes from the CVRF document, downloaded only when a monthly document changes.

Known limitations:

- Runs only while Chrome is open and the computer is awake; Chrome alarms are best-effort.
- Browser fetch cannot inspect DNS answers, so private-address checks apply only to the Node scripts; the extension relies on fixed HTTPS allowlists, final-URL validation and no redirects for requests carrying secrets.
- Device-protection mode does not defend against someone who controls your OS account; passphrase mode raises that bar.
- NVD discovery queries CVSS v3 critical only; CVEs with only a CVSS v4 score are found through KEV and vendor sources.
- The first live check works through a seven-day backlog over several sessions and may need more than one check (and, on a free-tier key, may wait on per-minute rate limits).
- The review queue lets you dismiss or requeue items that lacked evidence; it cannot approve an alert, by design.

Before a Web Store listing: host the privacy text publicly, justify each host permission and `'wasm-unsafe-eval'` (sql.js), add screenshots, and run a small opt-in pilot.

## Contributing

Issues and pull requests are welcome. Keep the agent loop explicit, add a test with every change, run `npm test` (and `npm run e2e` for LLM changes), and never commit keys or `.env` files. See `CLAUDE.md` for the design rules and `SECURITY.md` for reporting vulnerabilities.

## License

MIT (see `LICENSE`). The vendored sql.js build is MIT-licensed (`extension/vendor/sql.js-LICENSE`).

# Cybersecurity Intelligence Agent (local prototype)

A Chrome MV3 extension + local Node.js backend that checks 15 official security
sources every 4 hours and shows a Chrome notification **only** for a new,
verified, actionable critical risk. It is a hands-on build of an LLM agent with
an explicit loop — no agent frameworks.

> Local prototype, not a 24/7 security service: it only runs while Chrome and
> the backend are running, covers only the sources listed below, and does not
> detect breaches on your devices.

See `PROGRESS.md` for milestone status, test results, source coverage and
remaining work.

## Quick start (mock mode — no API keys, no network)

```bash
cd backend
npm install
cp .env.example .env
npm run token            # paste the output into LOCAL_PAIRING_TOKEN in .env
npm test                 # 95 offline tests (incl. service-worker scheduler tests)
npm run run:cli -- --fresh                      # canonical demo in the terminal
npm run run:cli -- --fresh --scenario campaign  # non-CVE incidents
npm start                # API on http://127.0.0.1:8787
```

Mock scenarios (`MOCK_SCENARIO` or `--scenario`): `critical`, `noncritical`,
`source-failure`, `campaign`, `adversarial`. Mock mode uses a deterministic
mock LLM, a separate `data/mock.db`, and labels every alert `[DEMO]`.

## Load the extension

1. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, choose `extension/`.
2. Copy the extension ID into `backend/.env`: `EXTENSION_ORIGIN=chrome-extension://<id>`, then restart `npm start`.
3. Open the popup → **Settings** (a full-page settings tab):
   1. paste the pairing token;
   2. under **AI provider**, paste a Gemini, Claude or OpenAI key → **Verify & save key** → pick a model → **Use this model** → select the provider;
   3. choose the automatic-check interval (default 4 hours).
4. In the popup, click **Run check now**. You can close the popup; the service worker polls the
   backend and shows the notification. Click it to open the alert details page.
   **Open execution trace** shows every LLM request (full redacted message
   array), response, tool call and result.

## Live mode and choosing an LLM provider

Set `MOCK_MODE=false`. Configure a provider either in the extension's
**Settings → AI provider** (recommended), or in `backend/.env`.

**How keys entered in the extension are handled.** The key goes into a
password field and is sent once, in a POST body over the authenticated loopback
API, to the backend. The extension never writes it to `chrome.storage` (`sync`
would upload it to the Google account; `local` is unencrypted on disk) and never
logs or redisplays it. The backend validates it by listing models (no tokens
used), stores it in `backend/data/credentials.json` (owner-only `0600`
permissions, gitignored), returns only a masked hint (`…a1b2`), and redacts it
from every trace. Saved keys override `.env` values. Remove a key from Settings
at any time.

`.env` alternative:

| Provider | Variables | Notes |
|---|---|---|
| OpenAI | `OPENAI_API_KEY`, `OPENAI_MODEL` | Any tool-capable Chat Completions model in your project |
| Anthropic Claude | `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL` (default `claude-opus-5-5`), `ANTHROPIC_EFFORT`, `ANTHROPIC_FALLBACKS` | Messages API, manual tool loop, server-side refusal fallback on by default |
| Google Gemini | `GOOGLE_API_KEY`, `GOOGLE_MODEL` | `generateContent` with manual function calling |

`LLM_PROVIDER` sets the default. The popup's **LLM provider** menu switches
between providers that have a key configured. **Keys stay in `backend/.env`;
the extension never sees them.** All providers bill per use; real runs cost money.

Optional `NVD_API_KEY` raises NVD rate limits. Before trusting live coverage,
run the live source smoke check (needs internet), and an end-to-end check that
drives the real API with a real LLM over the demo fixtures:

```bash
npm run smoke                              # all enabled sources
npm run smoke -- --source apple            # one source
npm run e2e -- --provider google           # or anthropic / openai; costs tokens
npm run e2e -- --provider mock             # harness self-check, no tokens
```

## Validating the scheduler

Automatic checks use a recurring `chrome.alarms` alarm (default 240 minutes).
To check that the scheduler works:

1. **Automated**: `npm test` includes `test/extension.test.js`. It runs the real
   `extension/background.js` against a simulated Chrome API and checks:
   - the alarm is created exactly once at 240 min, firing it starts a `scheduled` run, and polling starts and stops;
   - pending alerts are claimed, shown once with stable IDs and acknowledged;
   - changing the interval re-creates the alarm, and pausing clears it;
   - an offline backend keeps the last known schedule, and blocked OS notifications are recorded as failed;
   - deliveries stuck after a worker restart are reconciled.
2. **In Chrome, fast**: Settings → **Automatic checks** → **Start test mode
   (10 min)**. The alarm then fires every minute. Each firing appears in the
   on-page log with a link to its trace; runs show as *Automatic check* in the
   popup and `trigger: scheduled` in the trace. Test mode then reverts to your
   interval. **Run the scheduled check once now** runs the alarm handler directly.
3. **In Chrome, real**: leave the 4-hour schedule on. Check *Last automatic check*
   in Settings, or inspect it under `chrome://extensions` → service worker →
   console: `await chrome.alarms.getAll()`.

Chrome alarms are best-effort: they do not fire while the computer sleeps or
Chrome is closed, and they run on the next wake.

## How it works

```
Chrome alarm (240 min) / Run now ─► service worker ─► POST /api/runs (202 + runId)
backend run:
  1. deterministic prefetch of all due sources ─► SQLite inbox (records, aliases, incidents)
  2. up to 3 bounded agent sessions, each:  loop { LLM(full history + 4 tools) ─► tool calls ─► results }
  3. terminal status: completed | incomplete | failed
service worker polls ─► claims outbox entry ─► chrome.notifications.create ─► ack
```

### Agent concepts in this codebase

- **Explicit loop** (`src/agent.js`): each iteration sends the *entire* message
  array — system, user, every assistant message (with all tool-call IDs) and
  every tool result in order. The model has no memory between calls; the
  history *is* its memory. The test suite asserts each request is an unchanged
  prefix of the next (2 → 4 → 6 → 8 → 10 messages for the canonical demo).
- **Tool call IDs**: each `tool` message names the `tool_call_id` it answers.
  When a model issues several calls in one turn, IDs are the only way to pair
  results with requests. Every call gets exactly one result, even on errors.
- **Native function calling** (`src/tools.js`): four JSON-Schema tools; the
  model chooses which to call. Ajv validates arguments, but **validation is not
  authorization**: handlers re-check server state (was it fetched this session?
  verified? history checked? still eligible inside the transaction?).
- **Policy outside the model** (`src/policy.js`): eligibility comes from
  deterministic evidence extracted from official text (`src/evidence.js`), with
  reason codes and a policy version. The model can only *ask* to notify.
- **Provider adapters** (`src/llm.js`): one canonical history (OpenAI shape);
  each adapter translates the full history per call. Claude thinking blocks and
  Gemini thought signatures are stored as `provider_content` and replayed
  unchanged, as those APIs require.
- **Bounded sessions + persisted backlog**: max 10 model calls per session,
  2 candidates per fetch, time budgets. Unfinished candidates stay pending for
  the next session/run; histories are never truncated.
- **Honest completion**: a run is `incomplete` if any source failed, output was
  truncated, an eligible alert was never queued, or backlog remains.

### Alert paths (server-side policy)

`ACTIVE_EXPLOIT`, `URGENT_VENDOR_PATCH`, `CONFIRMED_CAMPAIGN`, `CRYPTO_CRITICAL`,
`CRYPTOGRAPHY_CRITICAL` (CLAUDE.md §7.3). All require a fresh official
statement, an identifiable affected audience, a concrete protective action, a
new incident revision, and an audience you selected (default: consumer).
Non-CVE campaigns alert without CVSS; routine PQC news, NVD-only scores, stale
or duplicate items never alert.

## Sources

CISA KEV, NIST NVD, CISA advisories (RSS + index catch-up), NIST PQC, FBI IC3,
FTC, SEC Investor.gov, Treasury OFAC, Apple, Google Chrome, Android, Microsoft
MSRC (RSS + CVRF exploitation data), AWS (RSS + archive catch-up), GitHub
Advisory Database. **NSA is registered but disabled**: its feed returns an empty
response to automated clients, and joint NSA/CISA advisories still arrive via
CISA. Disabled sources are shown as `disabled` and never counted as covered. Adapters live in `backend/src/sources/adapters/`;
metadata (owner, scope, mode, cadence, terms, verification) in
`backend/src/sources/registry.js`. Live status is in the popup and
`GET /api/sources`.

## API (local only, `127.0.0.1:8787`, `Authorization: Bearer <pairing token>`)

`POST /api/runs`, `GET /api/runs`, `GET /api/runs/:id`, `GET /api/status`,
`GET /api/sources`, `GET /api/alerts`, `GET /api/alerts/:id`,
`POST /api/alerts/:id/read`, `GET /api/outbox?channel=chrome`,
`POST /api/outbox/:id/claim`, `POST /api/outbox/:id/ack`,
`GET|PATCH /api/settings`, `GET /api/review`, `POST /api/review/:id`
(`{action: "dismiss"|"requeue", note}`), `GET /health`.

**Operator review**: incidents whose official evidence is missing, stale or
conflicting (`needs_review`) are listed on the Alerts page. You can dismiss one
(mark it informational) or requeue it (re-verify on the next check). Every action
is audited in `review_actions`. Review never sends an alert by itself; the policy decides.

## Operations

- **State**: `backend/data/{mock,live}.db` (SQLite, WAL). Back up with
  `npm run backup` (`VACUUM INTO`, safe while running); restore by replacing the file
  while the backend is stopped. Corrupt databases fail closed on startup.
- **Restart**: runs left `running` are marked `failed` (ABANDONED); pending
  candidates are kept. Deliveries stuck in `dispatching` are reconciled by the
  extension as `accepted` (if Chrome still shows them) or `uncertain` — never
  re-shown blindly.
- **Retention**: traces for the last 20 runs / 30 days; alerts, deliveries and
  dedup keys are kept independently.

## Limitations

See `PROGRESS.md` → *Known limitations*.

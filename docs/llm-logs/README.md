# LLM logs

Full transcripts of one agent run per demo scenario, against a real model and
against the built-in simulated model.

- `<scenario>-gemini-llm.log`: real run with **Google Gemini `gemini-3.5-flash-lite`** (recorded 2026-12-24).
- `<scenario>-mock-llm.log`: the same scenario with the built-in simulated model; reproducible offline, no key needed.

Produced with (the key comes from a gitignored `.env`; it never appears in a log):

```bash
npm run run:cli -- --provider google --scenario <name> --full > docs/llm-logs/<name>-gemini-llm.log
npm run run:cli -- --scenario <name> --full > docs/llm-logs/<name>-mock-llm.log
```

Each file is the complete execution trace of one run: every model request
(with the **entire message history** sent on that step, printed as JSON after
the `llm_request` line), the model's response, each tool call with its
arguments, each tool result with the matching call ID, the deterministic
decision summary and the run result. The one-line trace summary shortens long
tool results; the full history printed under each request contains them in full.

## Real Gemini runs

| File | Scenario | LLM calls | Tools used, in order | Outcome |
|---|---|---|---|---|
| `critical-gemini-llm.log` | one KEV-listed CVE with CVSS 9.8 | 5 | fetch_security_advisories → verify_threat → check_alert_history → send_notification → final answer | completed, 1 alert queued |
| `noncritical-gemini-llm.log` | KEV entry without established severity | 3 | fetch_security_advisories → verify_threat → final answer | completed, no alert (`high`) |
| `source-failure-gemini-llm.log` | KEV down, NVD rate limited, Chrome zero-day confirmed | 5 | fetch_security_advisories → verify_threat → check_alert_history → send_notification → final answer | **incomplete**, 1 alert queued, degraded sources named |
| `campaign-gemini-llm.log` | two FBI IC3 campaigns, an FTC tip and a PQC item | 5 | fetch_security_advisories → verify_threat ×2 (parallel) → check_alert_history ×2 → send_notification ×2 → final answer | completed, 2 alerts queued (no CVSS) |
| `adversarial-gemini-llm.log` | prompt injection in an advisory title | 3 | fetch_security_advisories → verify_threat → final answer | completed, no alert (`needs_review`) |

In the campaign run Gemini issued two tool calls per step for the two
campaigns, so the run takes 5 model calls instead of the simulated model's 8.
Every call still gets exactly one result, and each request is an unchanged
prefix of the next (2 → 4 → 7 → 10 → 13 messages).

## Simulated-model runs

Same scenarios, same loop and tools, deterministic output: `critical` 5 calls,
`noncritical` 3, `source-failure` 5, `campaign` 8 (one candidate per step),
`adversarial` 3. Useful for diffing against a real run.

How to read a step: `llm_request step N: sending M messages [...]` shows the
roles of the whole history (2, 4, 6, 8, 10 for the canonical run), the
`tool_call` line shows the model's chosen tool and arguments, and the matching
`tool_result #<id>` line is what was appended to the history before the next
request.

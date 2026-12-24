# LLM logs

Full transcripts of one agent run per demo scenario, produced with:

```bash
npm run run:cli -- --scenario <name> --full > docs/llm-logs/<name>-mock-llm.log
```

Each file is the complete execution trace of one run: every model request
(with the **entire message history** sent on that step, printed as JSON after
the `llm_request` line), the model's response, each tool call with its
arguments, each tool result with the matching call ID, the deterministic
decision summary and the run result. Nothing is truncated except long tool
results on the one-line trace summary; the full history below each request
contains them in full.

These runs use the built-in simulated model (`llm: mock`), which exercises the
same loop, tools, policy and trace as a real provider. They are reproducible
offline and contain no key material. A live run produces the same log format
with `--provider google|anthropic|openai` and a key in `.env`.

| File | Scenario | LLM calls | Tools used, in order | Outcome |
|---|---|---|---|---|
| `critical-mock-llm.log` | one KEV-listed CVE with CVSS 9.8 | 5 | fetch_security_advisories → verify_threat → check_alert_history → send_notification | completed, 1 alert queued |
| `noncritical-mock-llm.log` | KEV entry without established severity | 3 | fetch_security_advisories → verify_threat | completed, no alert (`high`) |
| `source-failure-mock-llm.log` | KEV down, NVD rate limited, Chrome zero-day confirmed | 5 | fetch_security_advisories → verify_threat → check_alert_history → send_notification | **incomplete**, 1 alert queued, degraded sources named |
| `campaign-mock-llm.log` | two FBI IC3 campaigns, an FTC tip and a PQC item | 8 | fetch → verify → history → send, then verify → history → send | completed, 2 alerts queued (no CVSS) |
| `adversarial-mock-llm.log` | prompt injection in an advisory title | 3 | fetch_security_advisories → verify_threat | completed, no alert (`needs_review`) |

How to read a step: `llm_request step N: sending M messages [...]` shows the
roles of the whole history (2, 4, 6, 8, 10 for the canonical run), the
`tool_call` line shows the model's chosen tool and arguments, and the matching
`tool_result #<id>` line is what was appended to the history before the next
request.

# Security policy

Cyber Radar runs entirely inside your Chrome profile and holds one sensitive thing: the LLM API key you give it. Reports about key handling, permission scope, prompt injection through advisory text, or anything that could make the extension send an unverified alert are especially welcome.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting on this repository ("Report a vulnerability" under the Security tab). Include the extension version (`chrome://extensions`), steps to reproduce, and what you expected to happen. You should hear back within a week.

## Scope

In scope: everything under `extension/` as packaged by `npm run package`, including key storage (`core/keystore.js`), source fetching (`core/sources/`), the LLM adapters (`core/llm.js`), the policy gate (`core/policy.js`, `core/tools.js`) and the extension pages.

Out of scope: the third-party sources and LLM providers themselves, and issues that require an attacker who already controls the user's operating-system account (device-protection mode does not defend against that; passphrase mode raises the bar, as the README explains).

## What the extension does not do

It has no backend, account, analytics or content scripts, and it never sends your key anywhere except the provider's own API origin. Advisory text is treated as untrusted data; the model cannot choose URLs, recipients or severity, and a deterministic policy decides whether a notification is sent.

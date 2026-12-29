# AGENTS.md

Operational guardrails for `website-prober`:

1. **No sensitive data or raw artifacts in git**: Never commit real target URLs, cookies, tokens, credentials, or raw run artifacts (`runs/`, `*.local.*`, `.env`). Only placeholder/non-routable example configs (e.g. `.invalid` domains) belong in version control.
2. **Always enforce request and timeout caps**: Every probe run MUST enforce `caps.maxRequests` and `caps.timeoutMs` (via `AbortController`), as well as `abortOnChallenge` and `abortOnRateLimit` safety stops.
3. **Keep `runner_hints.json` schema-versioned**: Always include an explicit `schemaVersion` field in `runner_hints.json` and bump it on breaking structural changes so downstream Suwatte source runners can parse hints safely.
4. **No live external site probes in tests or CI**: All automated tests and CI checks MUST run strictly offline against local loopback mocks (`127.0.0.1`). Never send live requests to external websites during tests or CI.

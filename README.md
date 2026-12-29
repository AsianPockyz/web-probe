# web-probe (`website-prober`)

Standalone HTTP & edge-behavior prober for fingerprinting anti-scraping, Cloudflare/WAF gating, session/cookie behavior, and rate limits to inform downstream Suwatte source runners.

## Requirements

- Node.js `>= 22.0.0`

## Quick Start

```bash
npm ci
npm run typecheck
npm run validate:targets
npm test
```

> On Windows PowerShell 5.1, invoke `npm.cmd` instead of `npm` if script execution policy blocks `npm.ps1`.

### CLI Commands

```bash
# Run a probe against a target config (writes runs/<targetId>/<timestamp>/{observations,runner_hints}.json)
npm run probe -- <path-to-target-config.json>

# Compare two run directories (add --json for machine-readable output)
npm run probe -- diff <runDirA> <runDirB> [--json]

# Validate a runner_hints.json artifact against the versioned runner contract (1.0.0 / 1.1.0)
npm run probe -- validate-hints <path-to-runner_hints.json>

# Validate one or more target configuration files offline
npm run probe -- validate-targets targets/_template.json targets/comix.example.json
```

---

## `runner_hints.json` Contract (`1.0.0` / `1.1.0`)

Every probe run emits a schema-versioned `runner_hints.json` artifact alongside `observations.json`. Downstream consumers and `validateRunnerHints()` (`src/contract.ts`) accept both **`1.0.0`** and **`1.1.0`**:

- **`1.0.0`** (legacy): Core required fields only. Validated with a non-fatal legacy-version warning.
- **`1.1.0`** (current, `RUNNER_HINTS_SCHEMA_VERSION`): Adds optional additive fields for session warmup, cookie metadata, and redirect visibility.
- Unsupported versions (e.g., `2.0.0`) are rejected with an explicit version compatibility error.

### Fields

| Field | Type | Version | Description |
| --- | --- | --- | --- |
| `schemaVersion` | `"1.0.0" \| "1.1.0"` | `1.0.0+` | Contract version used to validate compatibility. |
| `targetId` | `string` | `1.0.0+` | Target identifier from the probe config. |
| `generatedAt` | `string` (ISO-8601) | `1.0.0+` | UTC timestamp when hints were derived. |
| `needsWebviewOrSession` | `boolean` | `1.0.0+` | `true` if anti-bot/Cloudflare challenge signals were observed. |
| `requiresBrowserHeaders` | `boolean` | `1.0.0+` | `true` if browser-like headers unblocked routes that failed under `baseline`. |
| `rateLimited` | `boolean` | `1.0.0+` | `true` if HTTP `429` (`rate_limit`) was observed. |
| `suggestedMinDelayMs` | `number` (int `>= 0`) | `1.0.0+` | Conservative minimum delay between requests derived from pacing and `Retry-After`. |
| `notes` | `string[]` | `1.0.0+` | Concise diagnostic notes summarizing counts, edge headers, and transitions. |
| `requiresSessionWarmup` | `boolean` *(optional)* | `1.1.0` | `true` if landing-page cookie warmup unblocked routes that failed cold. |
| `observedCookieNames` | `string[]` *(optional)* | `1.1.0` | Sorted unique `Set-Cookie` names observed (never values). |
| `observedCookieDomains` | `string[]` *(optional)* | `1.1.0` | Sorted unique `Set-Cookie` domains observed. |
| `redirectedRoutes` | `string[]` *(optional)* | `1.1.0` | Sorted route keys that returned `3xx` redirects with a `Location` header. |

---

## Mapping Hints to Suwatte Source Runners

Use `runner_hints.json` to select the minimal runner strategy needed for a target:

- **`needsWebviewOrSession: true`**: Plan a webview-backed or persisted-session runner (e.g., challenge clearance via webview + shared cookie jar) rather than plain stateless HTTP.
- **`requiresBrowserHeaders: true`**: Attach realistic browser request headers (`User-Agent`, `Accept`, `Accept-Language`, `Sec-Fetch-*`) on runner requests; if this alone unlocks all routes, a stateless HTTP runner is sufficient.
- **`requiresSessionWarmup: true`**: Perform an initial landing-route fetch into a session cookie jar before requesting catalog/API/asset routes. Check `observedCookieNames` and `observedCookieDomains` to confirm cookie scope across subdomains.
- **`rateLimited: true`**: Enable strict request throttling and backoff respecting `Retry-After` headers; avoid concurrent burst fetches.
- **`suggestedMinDelayMs`**: Use as the runner's baseline per-request pacing floor (or raise further if the target shows intermittent `429`/`403` under load).

For controlled local probe execution and triage criteria, see [`docs/milestone-3-runbook.md`](docs/milestone-3-runbook.md).

---

## Local vs. CI Hygiene

- **No sensitive data or raw artifacts in git**: Real target URLs, cookies, tokens, credentials, `targets/comix.local.json`, `*.local.*`, `.env`, and `runs/` are gitignored and must never be committed.
- **Placeholder example configs only**: Tracked configs (`targets/_template.json`, `targets/comix.example.json`) use non-routable `.invalid` domains and are validated offline by `npm run validate:targets`.
- **Redaction guarantees**: `observations.json` and `runner_hints.json` store only structured `Set-Cookie` metadata (name, domain, path, flags) and never persist raw cookie values, tokens, or secrets.
- **Strictly offline CI**: `.github/workflows/ci.yml` runs `npm run typecheck`, `npm run validate:targets`, and `npm test` (using local `127.0.0.1` loopback mocks only). No live external network requests are ever made in tests or CI.

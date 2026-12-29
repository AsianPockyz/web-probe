# Milestone 3 Runbook — First Controlled Comix Probe (Local Only)

This runbook governs the first local-only controlled probe against a real Comix target using `website-prober`.

> **Safety reminder:** Never commit `targets/comix.local.json`, real target URLs, cookies, tokens, or `runs/` artifacts. All of these are excluded by `.gitignore`.

---

## 1. Prepare `targets/comix.local.json` Locally

1. Verify `targets/comix.local.json` exists locally (or copy it from `targets/comix.example.json` if starting fresh).
2. Replace the placeholder `baseUrl` (`https://example-comix.invalid`) with the real target origin locally. Adjust `routes` only if needed for the target's home/catalog paths.
3. Keep the ultra-conservative baseline caps intact for the first pass:
   - `caps.maxRequests`: `6`
   - `caps.timeoutMs`: `10000`
   - `caps.abortOnChallenge`: `true`
   - `caps.abortOnRateLimit`: `true`
   - `cookieJarMode`: `"stateless"`
   - `warmLandingFirst`: `false`
   - `pacingLadder`: small, generous delays (`2500ms`–`4000ms`)

---

## 2. Run One Baseline Pass (`residential-home`)

Ensure `networkLabel` in `targets/comix.local.json` is set to `"residential-home"`, then execute a single probe pass (use `npm.cmd` in Windows PowerShell 5.1):

```powershell
npm.cmd run probe -- targets/comix.local.json
```

Note the output directory under `runs/comix-local/<timestamp>/` containing `observations.json` and `runner_hints.json`.

### Immediate Stop Conditions

- `abortOnChallenge: true` and `abortOnRateLimit: true` will automatically halt the run on `challenge` or HTTP `429` (`rate_limit`).
- **Stop immediately** if the output or `observations.json` shows HTTP `403` (`forbidden_or_waf`), HTTP `429` (`rate_limit`), or `challenge`.
- Do **not** retry in a loop, increase `maxRequests`, or shorten `pacingLadder` delays after a block signal. Review `observations.json` and `runner_hints.json` first.

---

## 3. Optional Secondary-Network Pass & Run Diff

Only if you want to test whether edge behavior differs by egress network:

1. Switch to your secondary network egress.
2. Update `networkLabel` in `targets/comix.local.json` to a distinct tag (for example, `"secondary-egress"`).
3. Run one controlled pass with the same conservative caps:

```powershell
npm.cmd run probe -- targets/comix.local.json
```

4. Compare the baseline run (`<runA>`) and secondary-network run (`<runB>`):

```powershell
npm.cmd run probe -- diff <runA> <runB>
```

Add `--json` for structured output:

```powershell
npm.cmd run probe -- diff <runA> <runB> --json
```

Review `Runner Hint Changes`, `Classification Transitions`, `Cookie Changes (metadata only)`, and `Observation Deltas` (`status`, `cf-ray`, `cf-cache-status`, `location`, `bodySha256`, `bytes`).

---

## 4. Triage Rubric

Use `runner_hints.json` (and the diff report, if run) to classify the target for downstream Suwatte source runner design:

| Outcome | Signals in `runner_hints.json` / `observations.json` | Next Step |
| --- | --- | --- |
| **Standard HTTP runner** | All probed routes are `open`, `needsWebviewOrSession: false`, `rateLimited: false`, and no `403`/`429`/`challenge` (or `requiresBrowserHeaders: true` alone unlocks all routes). | Proceed with a standard stateless HTTP runner honoring `suggestedMinDelayMs`. |
| **Hybrid / session-backed runner** | `needsWebviewOrSession: true`, `requiresSessionWarmup: true`, or cold `403`/`challenge` that clears with browser headers plus landing-page cookie warmup (and remains stable at conservative pacing). | Plan a hybrid or session-backed runner (e.g., landing-page warmup or webview-acquired session cookies). |
| **Deferred** | Persistent `challenge` or `403` (`forbidden_or_waf`) across profiles/networks, `429` (`rate_limit`) even at `2500ms`–`4000ms` pacing, or repeated `unreachable` / `5xx` failures. | Defer integration; do not escalate probe traffic. |

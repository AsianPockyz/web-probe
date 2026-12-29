import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, rmdir, writeFile } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { classifyResponse, deriveRunnerHints } from "./classify.js";
import { runCli } from "./index.js";
import { parseSetCookieMetadata, runProbe } from "./probe.js";
import {
  RUNNER_HINTS_SCHEMA_VERSION,
  TargetConfigSchema,
  type ProbeObservation,
  type RunnerHints,
  type TargetConfig,
} from "./types.js";

describe("website-prober local mock smoke tests", () => {
  let server: http.Server;
  let apiServer: http.Server;
  let baseUrl: string;
  let apiBaseUrl: string;
  let rateLimitHits = 0;

  before(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");

      if (url.pathname === "/open") {
        const body = JSON.stringify({ ok: true, route: "open" });
        res.writeHead(200, {
          "Content-Type": "application/json",
          Server: "mock-edge/1.0",
          "Cache-Control": "public, max-age=60",
          "CF-Cache-Status": "HIT",
          "CF-Ray": "8a1b2c3d4e5f-MOCK",
        });
        res.end(body);
        return;
      }

      if (url.pathname === "/cookies") {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          Server: "mock-edge/1.0",
          "Set-Cookie": [
            "session_id=SUPER_SECRET_TOKEN_12345; Domain=.example.invalid; Path=/; HttpOnly; Secure; SameSite=Lax",
            "__cf_bm=SECRET_CF_VAL_999; Path=/; HttpOnly; SameSite=None",
          ],
        });
        res.end("<html><body>cookie page</body></html>");
        return;
      }

      if (url.pathname === "/landing") {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          Server: "mock-edge/1.0",
          "Set-Cookie": "sid=WARM_SECRET_VALUE_XYZ; Path=/; HttpOnly",
        });
        res.end("<html><body>landing page</body></html>");
        return;
      }

      if (url.pathname === "/session-gated") {
        const cookieHeader = req.headers["cookie"] ?? "";
        if (cookieHeader.includes("sid=WARM_SECRET_VALUE_XYZ")) {
          res.writeHead(200, {
            "Content-Type": "application/json",
            Server: "mock-edge/1.0",
          });
          res.end(JSON.stringify({ unlocked: true }));
          return;
        }
        res.writeHead(403, {
          "Content-Type": "text/plain",
          Server: "mock-waf",
        });
        res.end("Forbidden: session cookie required");
        return;
      }

      if (url.pathname === "/redirect") {
        res.writeHead(302, {
          Location: "/open",
          Server: "mock-edge/1.0",
        });
        res.end();
        return;
      }

      if (url.pathname === "/forbidden") {
        res.writeHead(403, {
          "Content-Type": "text/html; charset=utf-8",
          Server: "mock-waf",
        });
        res.end("<html><body>Access Denied by WAF</body></html>");
        return;
      }

      if (url.pathname === "/browser-only") {
        const ua = req.headers["user-agent"] ?? "";
        const acceptLang = req.headers["accept-language"] ?? "";
        if (!ua.includes("Mozilla/5.0") || !acceptLang.includes("en-US")) {
          res.writeHead(403, {
            "Content-Type": "text/plain",
            Server: "mock-waf",
          });
          res.end("Forbidden: missing browser headers");
          return;
        }
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          Server: "mock-edge/1.0",
        });
        res.end("<html><body>Welcome browser</body></html>");
        return;
      }

      if (url.pathname === "/ratelimit") {
        rateLimitHits += 1;
        // First 2 requests succeed (matrix pass), 3rd request (first pacing request) triggers 429
        if (rateLimitHits <= 2) {
          res.writeHead(200, {
            "Content-Type": "text/plain",
            Server: "mock-edge/1.0",
          });
          res.end(`ok #${rateLimitHits}`);
          return;
        }
        res.writeHead(429, {
          "Content-Type": "text/plain",
          "Retry-After": "3",
          Server: "mock-edge/1.0",
        });
        res.end("Too Many Requests");
        return;
      }

      if (url.pathname === "/cf-challenge-header") {
        res.writeHead(403, {
          "Content-Type": "text/html; charset=utf-8",
          Server: "cloudflare",
          "CF-Mitigated": "challenge",
          "CF-Ray": "9f8e7d6c5b4a-MOCK",
        });
        res.end("<html><title>Just a moment...</title></html>");
        return;
      }

      if (url.pathname === "/cf-challenge-body") {
        res.writeHead(503, {
          "Content-Type": "text/html; charset=utf-8",
          Server: "cloudflare",
        });
        res.end(
          "<html><body><script>window.__cf_chl_opt={};</script><div id='challenge-platform'>turnstile</div></body></html>",
        );
        return;
      }

      if (url.pathname === "/slow") {
        const timer = setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200, { "Content-Type": "text/plain" });
            res.end("slow response");
          }
        }, 500);
        req.on("close", () => clearTimeout(timer));
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not Found");
    });

    apiServer = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/v1/feed") {
        res.writeHead(200, {
          "Content-Type": "application/json",
          Server: "mock-api/2.0",
          "CF-Cache-Status": "DYNAMIC",
        });
        res.end(JSON.stringify({ items: [1, 2, 3] }));
        return;
      }
      if (url.pathname === "/cdn/cover.webp") {
        res.writeHead(200, {
          "Content-Type": "image/webp",
          Server: "mock-cdn/1.0",
          "CF-Cache-Status": "MISS",
        });
        res.end("MOCK_WEBP_BYTES");
        return;
      }
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not Found");
    });

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    await new Promise<void>((resolve) => {
      apiServer.listen(0, "127.0.0.1", () => resolve());
    });

    const address = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;
    const apiAddress = apiServer.address() as AddressInfo;
    apiBaseUrl = `http://127.0.0.1:${apiAddress.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    await new Promise<void>((resolve, reject) => {
      apiServer.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it("validates bundled example target configs against TargetConfigSchema", async () => {
    for (const relPath of [
      "targets/_template.json",
      "targets/comix.example.json",
    ]) {
      const text = await readFile(path.resolve(process.cwd(), relPath), "utf-8");
      const parsed = TargetConfigSchema.parse(JSON.parse(text));
      assert.ok(parsed.baseUrl.includes(".invalid"));
      assert.equal(parsed.networkLabel, "residential-home");
      assert.equal(parsed.caps.maxRequests, 16);
      assert.equal(parsed.caps.timeoutMs, 12000);
    }
  });

  it("handles 200 open responses and manual redirects without following", async () => {
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-open",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/open",
        redirect: "/redirect",
      },
      profiles: [
        { name: "baseline", headers: { "User-Agent": "probe-test/1.0" } },
      ],
      pacingLadder: [{ delayMs: 10, count: 1 }],
    });

    const observations = await runProbe(config);
    assert.equal(observations.length, 3);

    const openObs = observations[0];
    assert.equal(openObs.status, 200);
    assert.equal(openObs.classification, "open");
    assert.equal(openObs.headers["server"], "mock-edge/1.0");
    assert.equal(openObs.headers["cf-cache-status"], "HIT");
    assert.equal(openObs.headers["cf-ray"], "8a1b2c3d4e5f-MOCK");
    assert.ok(openObs.byteLength > 0);
    assert.ok(openObs.durationMs >= 0);

    const redirectObs = observations[1];
    assert.equal(redirectObs.status, 302);
    assert.equal(redirectObs.classification, "open");
    assert.equal(redirectObs.headers["location"], "/open");

    const hints = deriveRunnerHints(config.id, observations);
    assert.equal(hints.schemaVersion, RUNNER_HINTS_SCHEMA_VERSION);
    assert.equal(hints.needsWebviewOrSession, false);
    assert.equal(hints.requiresBrowserHeaders, false);
    assert.equal(hints.rateLimited, false);
  });

  it("classifies 403 forbidden/WAF and detects requiresBrowserHeaders", async () => {
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-waf",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        waf: "/forbidden",
        gated: "/browser-only",
      },
      profiles: [
        { name: "baseline", headers: { "User-Agent": "probe-test/1.0" } },
        {
          name: "browser_headers",
          headers: {
            "User-Agent": "Mozilla/5.0",
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Fetch-Mode": "navigate",
          },
        },
      ],
      pacingLadder: [],
    });

    const observations = await runProbe(config);
    assert.equal(observations.length, 4);

    const wafBaseline = observations.find(
      (o) => o.profile === "baseline" && o.route === "waf",
    );
    assert.equal(wafBaseline?.status, 403);
    assert.equal(wafBaseline?.classification, "forbidden_or_waf");

    const gatedBaseline = observations.find(
      (o) => o.profile === "baseline" && o.route === "gated",
    );
    assert.equal(gatedBaseline?.classification, "forbidden_or_waf");

    const gatedBrowser = observations.find(
      (o) => o.profile === "browser_headers" && o.route === "gated",
    );
    assert.equal(gatedBrowser?.status, 200);
    assert.equal(gatedBrowser?.classification, "open");

    const hints = deriveRunnerHints(config.id, observations);
    assert.equal(hints.requiresBrowserHeaders, true);
    assert.equal(hints.needsWebviewOrSession, false);
  });

  it("aborts pacing ladder early on 429 with Retry-After when abortOnRateLimit is true", async () => {
    rateLimitHits = 0;
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-ratelimit",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 16,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/ratelimit",
      },
      profiles: [
        { name: "baseline", headers: {} },
        { name: "browser_headers", headers: { "Accept-Language": "en-US" } },
      ],
      pacingLadder: [
        { delayMs: 10, count: 4 },
        { delayMs: 20, count: 4 },
      ],
    });

    const observations = await runProbe(config);
    // 2 matrix requests (200) + 1 pacing request (429) -> aborts immediately instead of running 8 pacing requests
    assert.equal(observations.length, 3);
    assert.equal(observations[2].phase, "pacing");
    assert.equal(observations[2].status, 429);
    assert.equal(observations[2].classification, "rate_limit");
    assert.equal(observations[2].headers["retry-after"], "3");

    const hints = deriveRunnerHints(config.id, observations);
    assert.equal(hints.rateLimited, true);
    assert.ok(hints.suggestedMinDelayMs >= 3000);
  });

  it("aborts early on Cloudflare challenge and sets needsWebviewOrSession", async () => {
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-cf-challenge",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 16,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        challenged: "/cf-challenge-header",
        secondRoute: "/open",
      },
      profiles: [
        { name: "baseline", headers: {} },
        { name: "browser_headers", headers: { "Accept-Language": "en-US" } },
      ],
      pacingLadder: [{ delayMs: 10, count: 3 }],
    });

    const observations = await runProbe(config);
    assert.equal(observations.length, 1);
    assert.equal(observations[0].classification, "challenge");
    assert.equal(observations[0].headers["cf-mitigated"], "challenge");

    const hints = deriveRunnerHints(config.id, observations);
    assert.equal(hints.needsWebviewOrSession, true);

    // Also verify HTML-marker-only challenge detection (e.g., 503 + __cf_chl_opt / challenge-platform)
    const bodyChallengeConfig: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-cf-body",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 6,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/cf-challenge-body",
        other: "/open",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    const bodyObs = await runProbe(bodyChallengeConfig);
    assert.equal(bodyObs.length, 1);
    assert.equal(bodyObs[0].classification, "challenge");
    const bodyHints = deriveRunnerHints(bodyChallengeConfig.id, bodyObs);
    assert.equal(bodyHints.needsWebviewOrSession, true);
  });

  it("enforces maxRequests and timeoutMs caps", async () => {
    const capConfig: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-caps",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 2,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        a: "/open",
        b: "/open",
        c: "/open",
      },
      profiles: [
        { name: "baseline", headers: {} },
        { name: "browser_headers", headers: {} },
      ],
      pacingLadder: [{ delayMs: 5, count: 5 }],
    });

    const cappedObs = await runProbe(capConfig);
    assert.equal(cappedObs.length, 2);

    const timeoutConfig: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-timeout",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 2,
        timeoutMs: 120,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        slow: "/slow",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    const timeoutObs = await runProbe(timeoutConfig);
    assert.equal(timeoutObs.length, 1);
    assert.equal(timeoutObs[0].status, null);
    assert.equal(timeoutObs[0].classification, "unreachable");
    assert.ok(timeoutObs[0].error);
  });

  it("covers classifyResponse edge cases directly", () => {
    assert.equal(classifyResponse(502, {}, "Bad Gateway"), "server_error");
    assert.equal(classifyResponse(401, {}, "Unauthorized"), "forbidden_or_waf");
    assert.equal(
      classifyResponse(200, {}, "<html>Just a moment...</html>"),
      "challenge",
    );
    assert.equal(
      classifyResponse(200, {}, "", new Error("ECONNRESET")),
      "unreachable",
    );
  });

  it("writes observations.json and runner_hints.json via CLI and cleans up", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "website-prober-"));
    const targetId = "smoke-cli-run";
    const configPath = path.join(tmpDir, "target.json");
    const runsRoot = path.resolve(process.cwd(), "runs");

    const config: TargetConfig = TargetConfigSchema.parse({
      id: targetId,
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 4,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/open",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    await writeFile(configPath, JSON.stringify(config, null, 2), "utf-8");

    try {
      const result = await runCli(configPath, runsRoot);
      const writtenObs = JSON.parse(
        await readFile(result.observationsPath, "utf-8"),
      ) as ProbeObservation[];
      const writtenHints = JSON.parse(
        await readFile(result.hintsPath, "utf-8"),
      ) as RunnerHints;

      assert.equal(writtenObs.length, 1);
      assert.equal(writtenObs[0].classification, "open");
      assert.equal(writtenHints.targetId, targetId);
      assert.equal(writtenHints.schemaVersion, RUNNER_HINTS_SCHEMA_VERSION);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
      await rm(path.join(runsRoot, targetId), { recursive: true, force: true });
      // Remove runs/ itself only if it is now empty
      await rmdir(runsRoot).catch(() => {});
    }
  });

  it("extracts Set-Cookie metadata without leaking values and captures bodySha256 and redirect location", async () => {
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-signal-fidelity",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        open: "/open",
        redirect: "/redirect",
        cookies: "/cookies",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    const observations = await runProbe(config);
    assert.equal(observations.length, 3);

    const openObs = observations[0];
    const expectedOpenBody = JSON.stringify({ ok: true, route: "open" });
    const expectedSha = createHash("sha256")
      .update(expectedOpenBody)
      .digest("hex");
    assert.equal(openObs.bodySha256, expectedSha);
    assert.equal(openObs.bytes, Buffer.byteLength(expectedOpenBody));
    assert.equal(openObs.byteLength, openObs.bytes);
    assert.equal(openObs.finalOrRedirectLocation, `${baseUrl}/open`);

    const redirectObs = observations[1];
    assert.equal(redirectObs.status, 302);
    assert.equal(redirectObs.location, "/open");
    assert.equal(redirectObs.finalOrRedirectLocation, `${baseUrl}/open`);

    const cookieObs = observations[2];
    assert.equal(cookieObs.cookies.length, 2);
    assert.deepEqual(cookieObs.cookies[0], {
      name: "session_id",
      domain: ".example.invalid",
      path: "/",
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
    });
    assert.deepEqual(cookieObs.cookies[1], {
      name: "__cf_bm",
      path: "/",
      httpOnly: true,
      sameSite: "None",
    });

    const hints = deriveRunnerHints(config.id, observations);
    assert.deepEqual(hints.observedCookieNames, ["__cf_bm", "session_id"]);
    assert.deepEqual(hints.observedCookieDomains, [".example.invalid"]);
    assert.deepEqual(hints.redirectedRoutes, ["redirect"]);

    // Ensure raw cookie values NEVER appear anywhere in observations or hints
    const serialized = JSON.stringify({ observations, hints });
    assert.ok(!serialized.includes("SUPER_SECRET_TOKEN_12345"));
    assert.ok(!serialized.includes("SECRET_CF_VAL_999"));

    // Direct unit check on parseSetCookieMetadata
    const directParsed = parseSetCookieMetadata([
      "token=DO_NOT_LEAK_ME; Domain=.test.invalid; Path=/api; Secure",
    ]);
    assert.deepEqual(directParsed, [
      { name: "token", domain: ".test.invalid", path: "/api", secure: true },
    ]);
    assert.ok(!JSON.stringify(directParsed).includes("DO_NOT_LEAK_ME"));
  });

  it("supports host-split probing across HTML, API, and CDN origins", async () => {
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-host-split",
      baseUrl,
      hosts: {
        html: baseUrl,
        api: apiBaseUrl,
        cdn: apiBaseUrl,
      },
      hostOverrides: {
        apiFeed: "api",
      },
      networkLabel: "local-mock",
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/open",
        apiFeed: "/v1/feed",
        coverAsset: { path: "/cdn/cover.webp", host: "cdn" },
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    const observations = await runProbe(config);
    assert.equal(observations.length, 3);

    const homeObs = observations.find((o) => o.route === "home");
    assert.equal(homeObs?.hostKey, "default");
    assert.equal(homeObs?.url, `${baseUrl}/open`);
    assert.equal(homeObs?.headers["server"], "mock-edge/1.0");

    const apiObs = observations.find((o) => o.route === "apiFeed");
    assert.equal(apiObs?.hostKey, "api");
    assert.equal(apiObs?.url, `${apiBaseUrl}/v1/feed`);
    assert.equal(apiObs?.headers["server"], "mock-api/2.0");

    const cdnObs = observations.find((o) => o.route === "coverAsset");
    assert.equal(cdnObs?.hostKey, "cdn");
    assert.equal(cdnObs?.url, `${apiBaseUrl}/cdn/cover.webp`);
    assert.equal(cdnObs?.headers["cf-cache-status"], "MISS");
  });

  it("supports opt-in cookie-jar landing-page ordering and cold-vs-warm transitions without leaking values", async () => {
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "smoke-cookie-jar",
      baseUrl,
      networkLabel: "local-mock",
      cookieJarMode: "session",
      warmLandingFirst: true,
      landingRoute: "home",
      compareColdVsWarm: true,
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        // Intentionally list gated before home to verify landing-page ordering
        gated: "/session-gated",
        home: "/landing",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [{ delayMs: 5, count: 1 }],
    });

    const observations = await runProbe(config);
    // 1 cold (gated -> 403) + 1 landing (home -> 200, sets sid) + 1 warm (gated -> 200) + 1 pacing (gated -> 200 with jar)
    assert.equal(observations.length, 4);

    assert.equal(observations[0].route, "gated");
    assert.equal(observations[0].sessionStage, "cold");
    assert.equal(observations[0].status, 403);
    assert.equal(observations[0].classification, "forbidden_or_waf");
    assert.equal(observations[0].sentCookieNames, undefined);

    assert.equal(observations[1].route, "home");
    assert.equal(observations[1].sessionStage, "landing");
    assert.equal(observations[1].status, 200);
    assert.deepEqual(observations[1].cookies, [
      { name: "sid", path: "/", httpOnly: true },
    ]);

    assert.equal(observations[2].route, "gated");
    assert.equal(observations[2].sessionStage, "warm");
    assert.equal(observations[2].status, 200);
    assert.equal(observations[2].classification, "open");
    assert.deepEqual(observations[2].sentCookieNames, ["sid"]);

    assert.equal(observations[3].phase, "pacing");
    assert.equal(observations[3].sessionStage, "warm");
    assert.equal(observations[3].status, 200);
    assert.deepEqual(observations[3].sentCookieNames, ["sid"]);

    const hints = deriveRunnerHints(config.id, observations);
    assert.equal(hints.requiresSessionWarmup, true);
    assert.ok(
      hints.notes.some((n) => n.includes("Landing-page session warmup")),
    );

    const serialized = JSON.stringify({ observations, hints });
    assert.ok(!serialized.includes("WARM_SECRET_VALUE_XYZ"));

    // Verify maxRequests cap is still strictly enforced in session mode
    const cappedSessionConfig: TargetConfig = TargetConfigSchema.parse({
      ...config,
      id: "smoke-cookie-jar-capped",
      caps: { ...config.caps, maxRequests: 2 },
    });
    const cappedObs = await runProbe(cappedSessionConfig);
    assert.equal(cappedObs.length, 2);
  });
});

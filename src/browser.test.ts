import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import {
  detectBrowserCapability,
  sanitizeCookieMetadata,
  type BrowserDifferentialAdapter,
  type BrowserNavigationRequest,
  type BrowserNavigationResult,
} from "./browser.js";
import { deriveRunnerHints } from "./classify.js";
import {
  RUNNER_HINTS_SCHEMA_VERSION,
  validateRunnerHints,
} from "./contract.js";
import { runCli, runDiffCli } from "./index.js";
import { runProbe } from "./probe.js";
import { TargetConfigSchema, type TargetConfig } from "./types.js";

describe("opt-in browser differential check (offline capability & mocks)", () => {
  let server: http.Server;
  let baseUrl: string;

  before(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");

      if (url.pathname === "/home") {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Set-Cookie":
            "fetch_sid=FETCH_SECRET_DO_NOT_LEAK; Path=/; HttpOnly",
        });
        res.end("<html><body><h1>Home</h1></body></html>");
        return;
      }

      if (url.pathname === "/challenge-route") {
        res.writeHead(403, {
          "Content-Type": "text/html; charset=utf-8",
          Server: "cloudflare",
          "CF-Mitigated": "challenge",
        });
        res.end("<html><title>Just a moment...</title></html>");
        return;
      }

      if (url.pathname === "/route3") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("route-3");
        return;
      }

      if (url.pathname === "/route4") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("route-4");
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not Found");
    });

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const address = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it("defaults browserCheck.enabled to false and makes zero browser calls", async () => {
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "browser-default-disabled",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/home",
        route3: "/route3",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    assert.equal(config.browserCheck.enabled, false);
    assert.equal(config.browserCheck.maxRoutes, 2);
    assert.equal(config.browserCheck.provider, "auto");

    let detectCalled = false;
    let navigateCalled = false;
    const mockAdapter: BrowserDifferentialAdapter = {
      provider: "mock",
      async navigate(): Promise<BrowserNavigationResult> {
        navigateCalled = true;
        throw new Error("Should not be called when disabled");
      },
      async close(): Promise<void> {
        // no-op
      },
    };

    const observations = await runProbe(config, {
      browserAdapter: mockAdapter,
      detectBrowser: async () => {
        detectCalled = true;
        return { available: false, provider: "none", reason: "mock" };
      },
    });

    assert.equal(detectCalled, false);
    assert.equal(navigateCalled, false);
    assert.equal(observations.length, 2);
    assert.ok(observations.every((o) => o.transport === "fetch"));
    assert.ok(observations.every((o) => o.browserDiff === undefined));
  });

  it("degrades gracefully when no browser/CDP runtime is available without throwing", async () => {
    const cap = await detectBrowserCapability({ provider: "cdp" });
    assert.equal(cap.available, false);
    assert.equal(cap.provider, "none");
    assert.ok(cap.reason.length > 0);

    const config: TargetConfig = TargetConfigSchema.parse({
      id: "browser-unavailable-fallback",
      baseUrl,
      networkLabel: "local-mock",
      browserCheck: {
        enabled: true,
        maxRoutes: 2,
        timeoutMs: 3000,
        provider: "auto",
      },
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/home",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    const observations = await runProbe(config, {
      detectBrowser: async () => ({
        available: false,
        provider: "none",
        reason: "No Playwright or CDP runtime available in offline environment.",
      }),
    });

    assert.equal(observations.length, 1);
    assert.equal(observations[0].transport, "fetch");
    assert.ok(
      observations[0].browserCheckDiagnostic?.includes(
        "No Playwright or CDP runtime available",
      ),
    );

    const hints = deriveRunnerHints(config.id, observations);
    assert.ok(
      hints.notes.some((n) => n.includes("Browser differential check skipped")),
    );
    const validation = validateRunnerHints(hints);
    assert.equal(validation.valid, true);
    if (validation.valid) {
      assert.equal(validation.schemaVersion, RUNNER_HINTS_SCHEMA_VERSION);
    }
  });

  it("enforces maxRoutes <= 2, maxRequests, cookie-value redaction, and transport tagging with mocked adapter", async () => {
    // Schema rejects maxRoutes > 2
    const invalidMaxRoutes = TargetConfigSchema.safeParse({
      id: "too-many-browser-routes",
      baseUrl,
      networkLabel: "local-mock",
      browserCheck: { enabled: true, maxRoutes: 3 },
      caps: { maxRequests: 10, timeoutMs: 3000 },
      routes: { home: "/home" },
      profiles: [{ name: "baseline", headers: {} }],
    });
    assert.equal(invalidMaxRoutes.success, false);

    // Runtime also hard-caps maxRoutes <= 2 even if bypassed programmatically
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "browser-mock-exec",
      baseUrl,
      networkLabel: "local-mock",
      browserCheck: {
        enabled: true,
        maxRoutes: 2,
        timeoutMs: 3000,
        provider: "auto",
      },
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: false,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/home",
        challenge: "/challenge-route",
        route3: "/route3",
        route4: "/route4",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });
    (config.browserCheck as { maxRoutes: number }).maxRoutes = 5;

    const navigatedRoutes: string[] = [];
    let closed = false;

    const mockAdapter: BrowserDifferentialAdapter = {
      provider: "mock",
      async navigate(
        req: BrowserNavigationRequest,
      ): Promise<BrowserNavigationResult> {
        navigatedRoutes.push(req.route);
        if (req.route === "challenge") {
          const body = Buffer.from("<html><body>Unlocked in browser</body></html>");
          return {
            status: 200,
            finalUrl: `${baseUrl}/challenge-route?verified=1`,
            headers: {
              "content-type": "text/html; charset=utf-8",
              "x-secret-header": "SHOULD_NOT_BE_CAPTURED",
            },
            bodySnippet: body.toString("utf-8"),
            bodyBytes: new Uint8Array(body),
            byteLength: body.byteLength,
            bodySha256: createHash("sha256").update(body).digest("hex"),
            // Intentionally inject a raw cookie value to verify sanitizer strips it
            cookies: [
              {
                name: "cf_clearance",
                domain: ".example.invalid",
                path: "/",
                httpOnly: true,
                secure: true,
                value: "SUPER_SECRET_BROWSER_TOKEN_DO_NOT_LEAK",
              } as unknown as { name: string },
            ],
            durationMs: 25,
          };
        }

        const body = Buffer.from("<html><body><h1>Home</h1></body></html>");
        return {
          status: 200,
          finalUrl: req.url,
          headers: { "content-type": "text/html; charset=utf-8" },
          bodySnippet: body.toString("utf-8"),
          bodyBytes: new Uint8Array(body),
          byteLength: body.byteLength,
          bodySha256: createHash("sha256").update(body).digest("hex"),
          cookies: [{ name: "fetch_sid", path: "/", httpOnly: true }],
          durationMs: 12,
        };
      },
      async close(): Promise<void> {
        closed = true;
      },
    };

    const observations = await runProbe(config, {
      browserAdapter: mockAdapter,
    });

    assert.equal(closed, true);
    assert.deepEqual(navigatedRoutes, ["home", "challenge"]);

    const fetchObs = observations.filter((o) => o.transport === "fetch");
    const browserObs = observations.filter((o) => o.transport === "browser");
    assert.equal(fetchObs.length, 4);
    assert.equal(browserObs.length, 2);

    const homeBrowser = browserObs.find((o) => o.route === "home");
    assert.ok(homeBrowser?.browserDiff);
    assert.equal(homeBrowser.browserDiff.hasMismatch, false);

    const challengeBrowser = browserObs.find((o) => o.route === "challenge");
    assert.ok(challengeBrowser?.browserDiff);
    assert.equal(challengeBrowser.browserDiff.hasMismatch, true);
    assert.equal(challengeBrowser.browserDiff.statusDelta, true);
    assert.equal(challengeBrowser.browserDiff.fetchStatus, 403);
    assert.equal(challengeBrowser.browserDiff.browserStatus, 200);
    assert.equal(challengeBrowser.browserDiff.redirectDelta, true);
    assert.equal(challengeBrowser.browserDiff.challengeDiscrepancy, true);
    assert.deepEqual(challengeBrowser.browserDiff.cookieNamesAddedInBrowser, [
      "cf_clearance",
    ]);

    // Verify raw secrets and non-allowlisted headers never appear anywhere
    const serializedObs = JSON.stringify(observations);
    assert.ok(!serializedObs.includes("SUPER_SECRET_BROWSER_TOKEN_DO_NOT_LEAK"));
    assert.ok(!serializedObs.includes("FETCH_SECRET_DO_NOT_LEAK"));
    assert.ok(!serializedObs.includes("SHOULD_NOT_BE_CAPTURED"));

    // Verify sanitizeCookieMetadata directly
    const sanitized = sanitizeCookieMetadata([
      {
        name: "sid",
        domain: ".example.invalid",
        value: "RAW_SECRET",
      },
    ]);
    assert.deepEqual(sanitized, [{ name: "sid", domain: ".example.invalid" }]);

    const hints = deriveRunnerHints(config.id, observations);
    assert.equal(hints.browserDifferentialMismatch, true);
    assert.equal(hints.needsWebviewOrSession, true);
    assert.ok(hints.observedCookieNames?.includes("cf_clearance"));
    const validation = validateRunnerHints(hints);
    assert.equal(validation.valid, true);
    if (validation.valid) {
      assert.equal(validation.schemaVersion, "1.2.0");
      assert.equal(validation.warnings.length, 0);
    }

    // Verify caps.maxRequests stops browser pass early
    const cappedConfig: TargetConfig = TargetConfigSchema.parse({
      id: "browser-max-requests-cap",
      baseUrl,
      networkLabel: "local-mock",
      browserCheck: { enabled: true, maxRoutes: 2, timeoutMs: 3000 },
      caps: {
        maxRequests: 3, // 2 HTTP routes + at most 1 browser route
        timeoutMs: 3000,
        abortOnChallenge: false,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/home",
        challenge: "/challenge-route",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    navigatedRoutes.length = 0;
    const cappedObs = await runProbe(cappedConfig, {
      browserAdapter: mockAdapter,
    });
    assert.equal(cappedObs.length, 3);
    assert.equal(navigatedRoutes.length, 1);
  });

  it("surfaces browserDiffs and transportMismatches in diff text and --json and cleans up temp runs/", async () => {
    const tmpDir = await mkdtemp(
      path.join(os.tmpdir(), "website-prober-browser-diff-"),
    );
    const runsRoot = path.join(tmpDir, "runs");
    const configPath = path.join(tmpDir, "target.json");

    const config: TargetConfig = TargetConfigSchema.parse({
      id: "browser-diff-target",
      baseUrl,
      networkLabel: "local-mock",
      browserCheck: {
        enabled: true,
        maxRoutes: 2,
        timeoutMs: 3000,
        provider: "auto",
      },
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: false,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/home",
        challenge: "/challenge-route",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    await writeFile(configPath, JSON.stringify(config, null, 2), "utf-8");

    const makeAdapter = (
      unlockChallenge: boolean,
    ): BrowserDifferentialAdapter => ({
      provider: "mock",
      async navigate(
        req: BrowserNavigationRequest,
      ): Promise<BrowserNavigationResult> {
        if (req.route === "challenge" && !unlockChallenge) {
          const body = Buffer.from(
            "<html><title>Just a moment...</title></html>",
          );
          return {
            status: 403,
            finalUrl: req.url,
            headers: {
              "content-type": "text/html; charset=utf-8",
              "cf-mitigated": "challenge",
            },
            bodySnippet: body.toString("utf-8"),
            bodyBytes: new Uint8Array(body),
            byteLength: body.byteLength,
            bodySha256: createHash("sha256").update(body).digest("hex"),
            cookies: [],
            durationMs: 15,
          };
        }
        if (req.route === "challenge" && unlockChallenge) {
          const body = Buffer.from("<html><body>Browser OK</body></html>");
          return {
            status: 200,
            finalUrl: `${baseUrl}/challenge-route?passed=1`,
            headers: { "content-type": "text/html; charset=utf-8" },
            bodySnippet: body.toString("utf-8"),
            bodyBytes: new Uint8Array(body),
            byteLength: body.byteLength,
            bodySha256: createHash("sha256").update(body).digest("hex"),
            cookies: [
              {
                name: "cf_clearance",
                domain: ".example.invalid",
                value: "NEVER_LEAK_DIFF_SECRET",
              } as unknown as { name: string },
            ],
            durationMs: 20,
          };
        }

        const body = Buffer.from("<html><body><h1>Home</h1></body></html>");
        return {
          status: 200,
          finalUrl: req.url,
          headers: { "content-type": "text/html; charset=utf-8" },
          bodySnippet: body.toString("utf-8"),
          bodyBytes: new Uint8Array(body),
          byteLength: body.byteLength,
          bodySha256: createHash("sha256").update(body).digest("hex"),
          cookies: [{ name: "fetch_sid", path: "/", httpOnly: true }],
          durationMs: 10,
        };
      },
      async close(): Promise<void> {
        // no-op
      },
    });

    try {
      const runA = await runCli(configPath, runsRoot, {
        browserAdapter: makeAdapter(false),
      });
      await new Promise((r) => setTimeout(r, 15));
      const runB = await runCli(configPath, runsRoot, {
        browserAdapter: makeAdapter(true),
      });

      const rawObsB = await readFile(runB.observationsPath, "utf-8");
      assert.ok(!rawObsB.includes("NEVER_LEAK_DIFF_SECRET"));

      const textDiff = await runDiffCli(runA.runDir, runB.runDir, {
        json: false,
      });
      const jsonDiff = await runDiffCli(runA.runDir, runB.runDir, {
        json: true,
      });

      assert.equal(textDiff.report.hasChanges, true);
      assert.ok(textDiff.report.browserDiffs);
      assert.ok(textDiff.report.browserDiffs.length > 0);
      assert.ok(textDiff.report.transportMismatches);
      assert.equal(textDiff.report.transportMismatches.length, 1);
      assert.equal(textDiff.report.transportMismatches[0].run, "B");
      assert.equal(textDiff.report.transportMismatches[0].route, "challenge");
      assert.equal(
        textDiff.report.transportMismatches[0].challengeDiscrepancy,
        true,
      );
      assert.deepEqual(
        textDiff.report.transportMismatches[0].cookieNamesAddedInBrowser,
        ["cf_clearance"],
      );

      assert.ok(textDiff.output.includes("Browser Differential Changes:"));
      assert.ok(
        textDiff.output.includes("Transport Mismatches (fetch vs. browser):"),
      );
      assert.ok(textDiff.output.includes("challengeDiscrepancy"));
      assert.ok(!textDiff.output.includes("NEVER_LEAK_DIFF_SECRET"));

      const parsedJson = JSON.parse(jsonDiff.output) as {
        browserDiffs?: unknown[];
        transportMismatches?: unknown[];
      };
      assert.ok(Array.isArray(parsedJson.browserDiffs));
      assert.ok(Array.isArray(parsedJson.transportMismatches));
      assert.ok(!jsonDiff.output.includes("NEVER_LEAK_DIFF_SECRET"));
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});

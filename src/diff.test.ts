import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { diffRuns, formatDiffReport } from "./diff.js";
import { runCli, runDiffCli } from "./index.js";
import { TargetConfigSchema, type TargetConfig } from "./types.js";

describe("website-prober diff subcommand tests", () => {
  let server: http.Server;
  let baseUrl: string;
  let mode: "baseline" | "degraded" = "baseline";

  before(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");

      if (url.pathname === "/home") {
        if (mode === "baseline") {
          res.writeHead(200, {
            "Content-Type": "text/html; charset=utf-8",
            "CF-Cache-Status": "HIT",
            "CF-Ray": "ray-a1-MOCK",
            "Set-Cookie":
              "old_cookie=SECRET_A_DO_NOT_LEAK; Domain=.example.invalid; Path=/; HttpOnly",
          });
          res.end("<html><body>v1-home</body></html>");
          return;
        }
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "CF-Cache-Status": "MISS",
          "CF-Ray": "ray-b1-MOCK",
          "Set-Cookie":
            "new_cookie=SECRET_B_DO_NOT_LEAK; Domain=.api.invalid; Path=/; Secure",
        });
        res.end("<html><body>v2-home-updated-content</body></html>");
        return;
      }

      if (url.pathname === "/redirect") {
        res.writeHead(302, {
          Location: mode === "baseline" ? "/v1" : "/v2",
        });
        res.end();
        return;
      }

      if (url.pathname === "/api") {
        if (mode === "baseline") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(403, {
          "Content-Type": "text/html; charset=utf-8",
          Server: "cloudflare",
          "CF-Mitigated": "challenge",
          "CF-Ray": "ray-chal-MOCK",
        });
        res.end("<html><title>Just a moment...</title></html>");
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

  it("detects classification, hash, status, header, redirect, cookie, and hint changes between two runs", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "website-prober-diff-"));
    const runsRoot = path.join(tmpDir, "runs");
    const configPath = path.join(tmpDir, "target.json");

    const config: TargetConfig = TargetConfigSchema.parse({
      id: "diff-target",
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
        redirect: "/redirect",
        api: "/api",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    await writeFile(configPath, JSON.stringify(config, null, 2), "utf-8");

    try {
      mode = "baseline";
      const runA = await runCli(configPath, runsRoot);

      // Brief pause so timestamps differ in folder names
      await new Promise((r) => setTimeout(r, 15));

      mode = "degraded";
      const runB = await runCli(configPath, runsRoot);

      const report = await diffRuns(runA.runDir, runB.runDir);
      assert.equal(report.hasChanges, true);
      assert.equal(report.targetIdA, "diff-target");
      assert.equal(report.targetIdB, "diff-target");

      // Classification transition: api open -> challenge
      assert.equal(report.classificationTransitions.length, 1);
      assert.equal(report.classificationTransitions[0].route, "api");
      assert.equal(report.classificationTransitions[0].before, "open");
      assert.equal(report.classificationTransitions[0].after, "challenge");

      // Hint flag changes
      const webviewChange = report.hintChanges.find(
        (c) => c.field === "needsWebviewOrSession",
      );
      assert.deepEqual(webviewChange, {
        field: "needsWebviewOrSession",
        before: false,
        after: true,
      });
      const delayChange = report.hintChanges.find(
        (c) => c.field === "suggestedMinDelayMs",
      );
      assert.deepEqual(delayChange, {
        field: "suggestedMinDelayMs",
        before: 500,
        after: 1000,
      });

      // Home route deltas: bodySha256, bytes, cf-cache-status, cf-ray, cookies
      const homeDiff = report.observationDiffs.find((d) => d.route === "home");
      assert.ok(homeDiff);
      assert.ok(homeDiff.bodySha256);
      assert.notEqual(homeDiff.bodySha256.before, homeDiff.bodySha256.after);
      assert.ok(homeDiff.bytes && homeDiff.bytes.delta > 0);
      assert.deepEqual(homeDiff.cfCacheStatus, {
        before: "HIT",
        after: "MISS",
      });
      assert.deepEqual(homeDiff.cfRay, {
        before: "ray-a1-MOCK",
        after: "ray-b1-MOCK",
      });
      assert.deepEqual(homeDiff.cookiesAdded, ["new_cookie@.api.invalid"]);
      assert.deepEqual(homeDiff.cookiesRemoved, [
        "old_cookie@.example.invalid",
      ]);

      // Redirect location delta
      const redirectDiff = report.observationDiffs.find(
        (d) => d.route === "redirect",
      );
      assert.ok(redirectDiff);
      assert.deepEqual(redirectDiff.location, {
        before: "/v1",
        after: "/v2",
      });

      // Run-wide cookie summary (metadata only)
      assert.deepEqual(report.cookieSummary.added, ["new_cookie@.api.invalid"]);
      assert.deepEqual(report.cookieSummary.removed, [
        "old_cookie@.example.invalid",
      ]);

      // Verify both text and JSON CLI outputs work and contain zero cookie values
      const textRes = await runDiffCli(runA.runDir, runB.runDir, {
        json: false,
      });
      assert.ok(textRes.output.includes("open -> challenge"));
      assert.ok(textRes.output.includes("needsWebviewOrSession: false -> true"));
      assert.ok(textRes.output.includes("new_cookie@.api.invalid"));
      assert.ok(!textRes.output.includes("SECRET_A_DO_NOT_LEAK"));
      assert.ok(!textRes.output.includes("SECRET_B_DO_NOT_LEAK"));

      const jsonRes = await runDiffCli(runA.runDir, runB.runDir, {
        json: true,
      });
      const parsedJson = JSON.parse(jsonRes.output);
      assert.equal(parsedJson.hasChanges, true);
      assert.ok(!jsonRes.output.includes("SECRET_A_DO_NOT_LEAK"));
      assert.ok(!jsonRes.output.includes("SECRET_B_DO_NOT_LEAK"));

      // Verify identical run diff reports no changes
      const sameReport = await diffRuns(runA.runDir, runA.runDir);
      assert.equal(sameReport.hasChanges, false);
      assert.ok(
        formatDiffReport(sameReport).includes(
          "No differences detected between runs.",
        ),
      );
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});

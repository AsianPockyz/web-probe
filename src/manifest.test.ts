import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { deriveRunnerHints } from "./classify.js";
import { validateRunnerHints } from "./contract.js";
import { diffRuns, formatDiffReport } from "./diff.js";
import { runCli, runDiffCli } from "./index.js";
import { fingerprintJsonValue, inspectManifestBuffer } from "./manifest.js";
import { runProbe } from "./probe.js";
import { TargetConfigSchema, type TargetConfig } from "./types.js";

describe("manifest structural fingerprinting (unit)", () => {
  it("captures envelope, top-level keys, nested paths, array shapes, and never stores raw values/tokens", () => {
    const payloadA = {
      status: "ok",
      authToken: "SUPER_SECRET_BEARER_TOKEN_ABC123",
      meta: { page: 1, total: 50 },
      items: [
        { id: "m-1", title: "Series One", chapters: 12 },
        { id: "m-2", title: "Series Two", chapters: 34 },
      ],
    };

    const payloadB = {
      status: "ok",
      authToken: "DIFFERENT_SECRET_TOKEN_XYZ999",
      meta: { page: 2, total: 80 },
      items: [
        { id: "m-3", title: "Series Three", chapters: 5 },
      ],
    };

    const fpA = fingerprintJsonValue(payloadA);
    const fpB = fingerprintJsonValue(payloadB);

    assert.equal(fpA.envelopeShape, "object");
    assert.deepEqual(fpA.topLevelKeys, ["authToken", "items", "meta", "status"]);
    assert.ok(fpA.nestedKeyPaths.includes("meta.page"));
    assert.ok(fpA.nestedKeyPaths.includes("items[].id"));
    assert.ok(fpA.nestedKeyPaths.includes("items[].title"));

    const itemsArr = fpA.arrays.find((a) => a.path === "items");
    assert.ok(itemsArr);
    assert.equal(itemsArr.length, 2);
    assert.deepEqual(itemsArr.itemTypes, ["object"]);
    assert.deepEqual(itemsArr.itemKeys, ["chapters", "id", "title"]);

    // Same schema with different values & pagination count produces identical structuralHash
    assert.equal(fpA.structuralHash, fpB.structuralHash);

    // Raw payload values and secrets must NEVER appear in serialized fingerprint
    const serialized = JSON.stringify(fpA);
    assert.ok(!serialized.includes("SUPER_SECRET_BEARER_TOKEN_ABC123"));
    assert.ok(!serialized.includes("Series One"));
  });

  it("changes structuralHash when API schema keys, types, or envelope drift", () => {
    const v1 = fingerprintJsonValue({
      items: [{ id: 1, slug: "a", pages: ["p1.jpg"] }],
    });
    const v2 = fingerprintJsonValue({
      data: { results: [{ mangaId: "1", slug: "a", pages: ["p1.jpg"] }] },
    });

    assert.notEqual(v1.structuralHash, v2.structuralHash);

    const arrEnvelope = fingerprintJsonValue([{ chapterId: "c1", number: 1 }]);
    assert.equal(arrEnvelope.envelopeShape, "array");
    assert.deepEqual(arrEnvelope.topLevelKeys, []);
    assert.equal(arrEnvelope.arrays[0]?.path, "$");
    assert.deepEqual(arrEnvelope.arrays[0]?.itemKeys, ["chapterId", "number"]);
  });

  it("handles JSON buffers, non-JSON buffers, and malformed JSON safely", () => {
    const jsonBytes = new TextEncoder().encode(
      JSON.stringify({ chapters: [{ id: 1 }] }),
    );
    const fp = inspectManifestBuffer({
      bytes: jsonBytes,
      contentType: "application/json; charset=utf-8",
    });
    assert.ok(fp);
    assert.equal(fp.envelopeShape, "object");

    // Works even if content-type is generic text/plain when body is valid JSON
    const fpNoCt = inspectManifestBuffer({
      bytes: jsonBytes,
      contentType: "text/plain",
    });
    assert.ok(fpNoCt);
    assert.equal(fpNoCt.structuralHash, fp.structuralHash);

    // Ignores HTML and malformed JSON
    assert.equal(
      inspectManifestBuffer({
        bytes: new TextEncoder().encode("<html><body>hi</body></html>"),
        contentType: "text/html",
      }),
      undefined,
    );
    assert.equal(
      inspectManifestBuffer({
        bytes: new TextEncoder().encode("{broken json"),
        contentType: "application/json",
      }),
      undefined,
    );
    assert.equal(
      inspectManifestBuffer({
        bytes: new Uint8Array(0),
        contentType: "application/json",
      }),
      undefined,
    );
  });
});

describe("API drift, referer/cold-jar traps, and JS/WASM bundle tracking (local mock HTTP)", () => {
  let server: http.Server;
  let baseUrl: string;
  let apiVersion: "v1" | "v2" = "v1";
  let bundleVersion: "v1" | "v2" = "v1";
  let requestCounter = 0;

  before(async () => {
    server = http.createServer((req, res) => {
      requestCounter += 1;
      const url = new URL(req.url ?? "/", "http://127.0.0.1");

      if (url.pathname === "/landing") {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Set-Cookie": "session_tok=DO_NOT_LEAK_SESSION_VALUE; Path=/; HttpOnly",
        });
        res.end(
          `<!doctype html><html><head>` +
            `<script src="/static/reader.js?sig=SECRET_QUERY_SIG"></script>` +
            `<script src="https://third-party.invalid/analytics.js"></script>` +
            `</head><body><script>const w = "/static/descramble.wasm?t=99";</script></body></html>`,
        );
        return;
      }

      if (url.pathname === "/api/catalog") {
        res.writeHead(200, { "Content-Type": "application/json" });
        if (apiVersion === "v1") {
          res.end(
            JSON.stringify({
              ok: true,
              secretToken: "RAW_TOKEN_SHOULD_NOT_APPEAR",
              items: [
                { id: "101", title: "Alpha", chapterCount: 42 },
                { id: "102", title: "Beta", chapterCount: 15 },
              ],
            }),
          );
          return;
        }
        // v2: structural drift (items -> entries, added cursor, renamed chapterCount -> totalChapters)
        res.end(
          JSON.stringify({
            ok: true,
            cursor: "next-page-2",
            entries: [
              { id: "101", title: "Alpha", totalChapters: 43 },
            ],
          }),
        );
        return;
      }

      if (url.pathname === "/api/referer-gated") {
        const referer = req.headers["referer"] ?? "";
        if (referer.startsWith(baseUrl)) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ pages: ["1.webp", "2.webp"] }));
          return;
        }
        res.writeHead(403, { "Content-Type": "text/plain" });
        res.end("Forbidden: valid Referer required");
        return;
      }

      if (url.pathname === "/api/cookie-gated") {
        const cookie = req.headers["cookie"] ?? "";
        if (cookie.includes("session_tok=DO_NOT_LEAK_SESSION_VALUE")) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ chapters: [{ id: "ch1", num: 1 }] }));
          return;
        }
        res.writeHead(403, { "Content-Type": "text/plain" });
        res.end("Forbidden: warm session cookie required");
        return;
      }

      if (url.pathname === "/static/reader.js") {
        res.writeHead(200, { "Content-Type": "application/javascript" });
        res.end(
          bundleVersion === "v1"
            ? "/* reader v1 */ export const READER_VER = 1;"
            : "/* reader v2 */ export const READER_VER = 2; console.log('updated');",
        );
        return;
      }

      if (url.pathname === "/static/descramble.wasm") {
        res.writeHead(200, { "Content-Type": "application/wasm" });
        const wasmBytes =
          bundleVersion === "v1"
            ? Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            : Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04]);
        res.end(wasmBytes);
        return;
      }

      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not Found");
    });

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it("detects manifest drift and JS/WASM bundle hash shifts across two runs in diff text and --json", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "web-probe-p2-diff-"));
    const runsRoot = path.join(tmpDir, "runs");
    const configPath = path.join(tmpDir, "target.json");

    const config: TargetConfig = TargetConfigSchema.parse({
      id: "p2-drift-target",
      baseUrl,
      networkLabel: "local-mock",
      trackBundles: true,
      maxBundlesPerRun: 5,
      caps: {
        maxRequests: 12,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/landing",
        catalog: "/api/catalog",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    await writeFile(configPath, JSON.stringify(config, null, 2), "utf-8");

    try {
      apiVersion = "v1";
      bundleVersion = "v1";
      const runA = await runCli(configPath, runsRoot);

      // Verify manifest fingerprint & bundle hashes on Run A
      const catalogA = runA.observations.find((o) => o.route === "catalog");
      assert.ok(catalogA?.manifestFingerprint);
      assert.deepEqual(catalogA.manifestFingerprint.topLevelKeys, [
        "items",
        "ok",
        "secretToken",
      ]);

      const homeA = runA.observations.find((o) => o.route === "home");
      assert.ok(homeA?.bundles);
      assert.equal(homeA.bundles.length, 2);
      assert.deepEqual(
        homeA.bundles.map((b) => b.path).sort(),
        ["/static/descramble.wasm", "/static/reader.js"],
      );
      // Third-party script ignored, query string secrets stripped, bundle source never persisted
      const serializedA = JSON.stringify(runA);
      assert.ok(!serializedA.includes("third-party.invalid"));
      assert.ok(!serializedA.includes("SECRET_QUERY_SIG"));
      assert.ok(!serializedA.includes("RAW_TOKEN_SHOULD_NOT_APPEAR"));
      assert.ok(!serializedA.includes("READER_VER"));
      assert.ok(!serializedA.includes("DO_NOT_LEAK_SESSION_VALUE"));

      // Contract 1.2.0 validation
      const validation = validateRunnerHints(runA.hints);
      assert.equal(validation.valid, true);
      if (validation.valid) {
        assert.equal(validation.schemaVersion, "1.2.0");
        assert.ok(validation.hints.apiFingerprintSummary?.catalog);
      }

      await new Promise((r) => setTimeout(r, 15));

      apiVersion = "v2";
      bundleVersion = "v2";
      const runB = await runCli(configPath, runsRoot);

      const report = await diffRuns(runA.runDir, runB.runDir);
      assert.equal(report.hasChanges, true);
      assert.equal(report.manifestDriftDetected, true);
      assert.equal(report.manifestChanges.length, 1);
      assert.equal(report.manifestChanges[0].route, "catalog");
      assert.deepEqual(report.manifestChanges[0].addedKeys, [
        "cursor",
        "entries",
      ]);
      assert.deepEqual(report.manifestChanges[0].removedKeys, [
        "items",
        "secretToken",
      ]);

      assert.equal(report.bundleChurnDetected, true);
      assert.equal(report.bundleChanges.length, 2);
      assert.deepEqual(
        report.bundleChanges.map((b) => b.path).sort(),
        ["/static/descramble.wasm", "/static/reader.js"],
      );

      // Text & --json CLI diff output
      const textRes = await runDiffCli(runA.runDir, runB.runDir, {
        json: false,
      });
      assert.ok(textRes.output.includes("Manifest Fingerprint Changes:"));
      assert.ok(textRes.output.includes("+keys=[cursor, entries]"));
      assert.ok(textRes.output.includes("JS/WASM Bundle Hash Changes:"));
      assert.ok(textRes.output.includes("/static/reader.js"));
      assert.ok(textRes.output.includes("/static/descramble.wasm"));

      const jsonRes = await runDiffCli(runA.runDir, runB.runDir, {
        json: true,
      });
      const parsedJson = JSON.parse(jsonRes.output);
      assert.equal(parsedJson.manifestDriftDetected, true);
      assert.equal(parsedJson.bundleChurnDetected, true);
      assert.equal(parsedJson.bundleChanges.length, 2);

      // Identical run diff reports no drift or churn
      const sameReport = await diffRuns(runA.runDir, runA.runDir);
      assert.equal(sameReport.hasChanges, false);
      assert.equal(sameReport.manifestDriftDetected, false);
      assert.equal(sameReport.bundleChurnDetected, false);
      assert.ok(
        formatDiffReport(sameReport).includes(
          "No differences detected between runs.",
        ),
      );
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("detects referer-sensitive and cold-jar-blocked routes while honoring maxRequests and redaction", async () => {
    apiVersion = "v1";
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "p2-sensitivity-target",
      baseUrl,
      networkLabel: "local-mock",
      compareColdVsWarm: true,
      checkRefererSensitivity: true,
      refererRoutes: ["refererGated"],
      landingRoute: "home",
      caps: {
        maxRequests: 12,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/landing",
        refererGated: "/api/referer-gated",
        cookieGated: "/api/cookie-gated",
      },
      profiles: [{ name: "browser_headers", headers: { "User-Agent": "Mozilla/5.0" } }],
      pacingLadder: [],
    });

    const observations = await runProbe(config);

    // Cold cookieGated -> 403 (coldJarBlocked: true), warm cookieGated -> 200
    const coldCookie = observations.find(
      (o) => o.route === "cookieGated" && o.sessionStage === "cold",
    );
    const warmCookie = observations.find(
      (o) => o.route === "cookieGated" && o.sessionStage === "warm",
    );
    assert.equal(coldCookie?.status, 403);
    assert.equal(coldCookie?.coldJarBlocked, true);
    assert.equal(warmCookie?.status, 200);
    assert.deepEqual(warmCookie?.sentCookieNames, ["session_tok"]);

    // Referer-gated: warm matrix (no Referer) -> 403, sensitivity (origin Referer) -> 200
    const refSensitivityObs = observations.find(
      (o) => o.route === "refererGated" && o.phase === "sensitivity",
    );
    assert.ok(refSensitivityObs);
    assert.equal(refSensitivityObs.refererVariant, "origin");
    assert.equal(refSensitivityObs.status, 200);
    assert.equal(refSensitivityObs.refererSensitive, true);

    const hints = deriveRunnerHints(config.id, observations);
    assert.equal(hints.schemaVersion, "1.2.0");
    assert.equal(hints.requiresSessionWarmup, true);
    assert.equal(hints.refererOrAuthSensitive, true);
    assert.ok(
      hints.notes.some((n) => n.includes("Referer/Origin sensitivity detected")),
    );
    assert.ok(
      hints.notes.some((n) => n.includes("Cold-jar blocking detected")),
    );

    // Redaction check: cookie value never appears in observations or hints
    const serialized = JSON.stringify({ observations, hints });
    assert.ok(!serialized.includes("DO_NOT_LEAK_SESSION_VALUE"));

    // Verify maxRequests cap is strictly enforced even when opt-in checks are enabled
    requestCounter = 0;
    const cappedConfig: TargetConfig = TargetConfigSchema.parse({
      ...config,
      id: "p2-sensitivity-capped",
      trackBundles: true,
      caps: { ...config.caps, maxRequests: 3 },
    });
    const cappedObs = await runProbe(cappedConfig);
    assert.ok(requestCounter <= 3);
    assert.ok(cappedObs.length <= 3);
  });

  it("keeps referer sensitivity and bundle tracking off by default", async () => {
    requestCounter = 0;
    const config: TargetConfig = TargetConfigSchema.parse({
      id: "p2-defaults-off",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        home: "/landing",
        refererGated: "/api/referer-gated",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    assert.equal(config.checkRefererSensitivity, false);
    assert.equal(config.trackBundles, false);
    assert.equal(config.compareColdVsWarm, false);

    const observations = await runProbe(config);
    // Only 2 matrix requests (no sensitivity or bundle fetches)
    assert.equal(observations.length, 2);
    assert.equal(requestCounter, 2);
    assert.equal(observations[0].bundles, undefined);
    assert.equal(observations[1].refererSensitive, undefined);
  });
});

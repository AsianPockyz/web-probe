import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { deriveRunnerHints } from "./classify.js";
import {
  RUNNER_HINTS_SCHEMA_VERSION,
  RunnerHintsSchema,
  validateRunnerHints,
  validateRunnerHintsFile,
  validateTargetConfigFile,
} from "./contract.js";
import { runValidateHintsCli, runValidateTargetsCli } from "./index.js";
import type { ProbeObservation } from "./types.js";

describe("runner_hints.json contract validation", () => {
  it("accepts a valid 1.0.0 legacy runner_hints payload with a compatibility warning", () => {
    const legacyPayload = {
      schemaVersion: "1.0.0",
      targetId: "legacy-target",
      generatedAt: "2026-01-15T12:00:00.000Z",
      needsWebviewOrSession: false,
      requiresBrowserHeaders: true,
      rateLimited: false,
      suggestedMinDelayMs: 500,
      notes: ["All probed routes responded open under tested profiles."],
    };

    const result = validateRunnerHints(legacyPayload);
    assert.equal(result.valid, true);
    if (result.valid) {
      assert.equal(result.schemaVersion, "1.0.0");
      assert.equal(result.isLegacyVersion, true);
      assert.equal(result.hints.targetId, "legacy-target");
      assert.ok(
        result.warnings.some((w) => w.includes('legacy schemaVersion "1.0.0"')),
      );
    }

    assert.equal(RunnerHintsSchema.safeParse(legacyPayload).success, true);
  });

  it("accepts a valid 1.1.0 legacy runner_hints payload with additive optional fields and compatibility warning", () => {
    const v11Payload = {
      schemaVersion: "1.1.0",
      targetId: "modern-target",
      generatedAt: "2026-02-01T18:30:00.000Z",
      needsWebviewOrSession: false,
      requiresBrowserHeaders: true,
      rateLimited: false,
      suggestedMinDelayMs: 1000,
      requiresSessionWarmup: true,
      observedCookieNames: ["cf_clearance", "session_id"],
      observedCookieDomains: [".example.invalid"],
      redirectedRoutes: ["home"],
      notes: ["Landing-page session warmup unblocked route(s)."],
    };

    const result = validateRunnerHints(v11Payload);
    assert.equal(result.valid, true);
    if (result.valid) {
      assert.equal(result.schemaVersion, "1.1.0");
      assert.equal(result.isLegacyVersion, true);
      assert.ok(
        result.warnings.some((w) => w.includes('legacy schemaVersion "1.1.0"')),
      );
      assert.equal(result.hints.requiresSessionWarmup, true);
      assert.deepEqual(result.hints.observedCookieNames, [
        "cf_clearance",
        "session_id",
      ]);
      assert.deepEqual(result.hints.observedCookieDomains, [".example.invalid"]);
      assert.deepEqual(result.hints.redirectedRoutes, ["home"]);
    }
  });

  it("accepts a valid 1.2.0 runner_hints payload with additive drift/sensitivity/bundle fields", () => {
    const v12Payload = {
      schemaVersion: "1.2.0",
      targetId: "v12-target",
      generatedAt: "2026-03-01T12:00:00.000Z",
      needsWebviewOrSession: false,
      requiresBrowserHeaders: true,
      rateLimited: false,
      suggestedMinDelayMs: 1000,
      manifestDriftDetected: true,
      refererOrAuthSensitive: true,
      bundleChurnDetected: false,
      apiFingerprintSummary: {
        catalog: {
          envelopeShape: "object",
          structuralHash: "a1b2c3d4e5f6",
          topLevelKeys: ["items", "page"],
        },
      },
      notes: ["Referer/Origin sensitivity detected on route(s): catalog."],
    };

    const result = validateRunnerHints(v12Payload);
    assert.equal(result.valid, true);
    if (result.valid) {
      assert.equal(result.schemaVersion, RUNNER_HINTS_SCHEMA_VERSION);
      assert.equal(result.isLegacyVersion, false);
      assert.equal(result.warnings.length, 0);
      assert.equal(result.hints.manifestDriftDetected, true);
      assert.equal(result.hints.refererOrAuthSensitive, true);
      assert.equal(result.hints.bundleChurnDetected, false);
      assert.deepEqual(result.hints.apiFingerprintSummary?.catalog, {
        envelopeShape: "object",
        structuralHash: "a1b2c3d4e5f6",
        topLevelKeys: ["items", "page"],
      });
    }
  });

  it("validates deriveRunnerHints() output without breaking existing fields", () => {
    const sampleObservations: ProbeObservation[] = [
      {
        phase: "matrix",
        requestIndex: 1,
        profile: "baseline",
        route: "catalog",
        url: "http://127.0.0.1:9999/catalog",
        timestamp: "2026-02-01T18:00:00.000Z",
        sessionStage: "cold",
        status: 403,
        classification: "forbidden_or_waf",
        durationMs: 15,
        byteLength: 10,
        bytes: 10,
        bodySha256: "abc123",
        cookies: [],
        headers: {},
      },
      {
        phase: "matrix",
        requestIndex: 2,
        profile: "browser_headers",
        route: "catalog",
        url: "http://127.0.0.1:9999/catalog",
        timestamp: "2026-02-01T18:00:01.000Z",
        sessionStage: "warm",
        status: 200,
        classification: "open",
        durationMs: 12,
        byteLength: 42,
        bytes: 42,
        bodySha256: "def456",
        cookies: [{ name: "sid", domain: ".example.invalid", httpOnly: true }],
        headers: {},
      },
    ];

    const hints = deriveRunnerHints("derived-target", sampleObservations);
    const result = validateRunnerHints(hints);
    assert.equal(result.valid, true);
    if (result.valid) {
      assert.equal(result.schemaVersion, "1.2.0");
      assert.equal(result.hints.requiresBrowserHeaders, true);
      assert.equal(result.hints.requiresSessionWarmup, true);
      assert.equal(result.hints.refererOrAuthSensitive, true);
      assert.deepEqual(result.hints.observedCookieNames, ["sid"]);
      assert.deepEqual(result.hints.observedCookieDomains, [".example.invalid"]);
    }
  });

  it("rejects unsupported schemaVersion with a clear compatibility error", () => {
    const futurePayload = {
      schemaVersion: "2.0.0",
      targetId: "future-target",
      generatedAt: "2026-02-01T18:30:00.000Z",
      needsWebviewOrSession: false,
      requiresBrowserHeaders: false,
      rateLimited: false,
      suggestedMinDelayMs: 500,
      notes: [],
    };

    const result = validateRunnerHints(futurePayload);
    assert.equal(result.valid, false);
    if (!result.valid) {
      assert.equal(result.schemaVersion, "2.0.0");
      assert.ok(
        result.errors.some(
          (e) =>
            e.includes('Unsupported version "2.0.0"') &&
            e.includes("1.0.0, 1.1.0, 1.2.0") &&
            e.includes("breaking"),
        ),
      );
    }
  });

  it("rejects invalid runner_hints payloads (missing required fields, bad types, non-object)", () => {
    const nonObject = validateRunnerHints("not-an-object");
    assert.equal(nonObject.valid, false);

    const missingVersion = validateRunnerHints({
      targetId: "no-version",
      generatedAt: "2026-02-01T18:30:00.000Z",
      needsWebviewOrSession: false,
      requiresBrowserHeaders: false,
      rateLimited: false,
      suggestedMinDelayMs: 500,
      notes: [],
    });
    assert.equal(missingVersion.valid, false);
    if (!missingVersion.valid) {
      assert.ok(missingVersion.errors.some((e) => e.includes("schemaVersion")));
    }

    const badFields = validateRunnerHints({
      schemaVersion: "1.1.0",
      targetId: "",
      generatedAt: "not-a-timestamp",
      needsWebviewOrSession: "yes",
      requiresBrowserHeaders: false,
      rateLimited: false,
      suggestedMinDelayMs: -100,
      notes: "not-an-array",
    });
    assert.equal(badFields.valid, false);
    if (!badFields.valid) {
      assert.ok(badFields.errors.length >= 4);
      assert.ok(badFields.errors.some((e) => e.includes("targetId")));
      assert.ok(badFields.errors.some((e) => e.includes("generatedAt")));
      assert.ok(badFields.errors.some((e) => e.includes("suggestedMinDelayMs")));
    }
  });

  it("validates runner_hints.json files via CLI helper and rejects invalid files", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "web-probe-contract-"));
    try {
      const validFile = path.join(tmpDir, "valid_hints.json");
      await writeFile(
        validFile,
        JSON.stringify({
          schemaVersion: "1.1.0",
          targetId: "file-target",
          generatedAt: "2026-02-01T18:30:00.000Z",
          needsWebviewOrSession: false,
          requiresBrowserHeaders: false,
          rateLimited: false,
          suggestedMinDelayMs: 500,
          notes: [],
        }),
        "utf-8",
      );

      const validRes = await runValidateHintsCli(validFile);
      assert.equal(validRes.valid, true);

      const badJsonFile = path.join(tmpDir, "bad_json.json");
      await writeFile(badJsonFile, "{not valid json", "utf-8");
      const badJsonRes = await validateRunnerHintsFile(badJsonFile);
      assert.equal(badJsonRes.valid, false);
      if (!badJsonRes.valid) {
        assert.ok(badJsonRes.errors.some((e) => e.includes("Invalid JSON")));
      }
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("example and template target config validation", () => {
  it("validates targets/_template.json and targets/comix.example.json offline with .invalid placeholders", async () => {
    const targets = [
      path.resolve("targets/_template.json"),
      path.resolve("targets/comix.example.json"),
    ];

    const results = await runValidateTargetsCli(targets);
    assert.equal(results.length, 2);

    for (const result of results) {
      assert.equal(result.valid, true);
      if (result.valid) {
        assert.ok(
          result.config.baseUrl.endsWith(".invalid"),
          `Expected .invalid placeholder baseUrl in ${result.filePath}`,
        );
      }
    }
  });

  it("rejects an invalid target configuration file", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "web-probe-target-"));
    try {
      const invalidTargetPath = path.join(tmpDir, "invalid.target.json");
      await writeFile(
        invalidTargetPath,
        JSON.stringify({
          id: "bad target id with spaces",
          baseUrl: "not-a-url",
          networkLabel: "local",
          caps: { maxRequests: 0, timeoutMs: 10 },
          routes: {},
          profiles: [],
        }),
        "utf-8",
      );

      const result = await validateTargetConfigFile(invalidTargetPath);
      assert.equal(result.valid, false);
      if (!result.valid) {
        assert.ok(result.errors.some((e) => e.includes("id")));
        assert.ok(result.errors.some((e) => e.includes("baseUrl")));
        assert.ok(result.errors.some((e) => e.includes("routes")));
      }
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});

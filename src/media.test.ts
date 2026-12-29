import assert from "node:assert/strict";
import { mkdtemp, rm, rmdir, writeFile } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { deriveRunnerHints } from "./classify.js";
import { validateRunnerHints } from "./contract.js";
import { diffRuns } from "./diff.js";
import { runCli, runDiffCli } from "./index.js";
import { inspectMediaBuffer } from "./media.js";
import { runProbe } from "./probe.js";
import { TargetConfigSchema, type TargetConfig } from "./types.js";

function makeSyntheticPng(width: number, height: number, extraByte = 0): Buffer {
  const buf = Buffer.alloc(33);
  // PNG signature
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  // IHDR length (13) + type
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  buf[24] = 8; // bit depth
  buf[25] = 2; // color type
  buf[32] = extraByte;
  return buf;
}

function makeSyntheticJpeg(width: number, height: number, padByte = 0): Buffer {
  // SOI (2) + APP0 (18) + SOF0 (11) + EOI (2) + 1 marker byte inside APP0
  const buf = Buffer.alloc(33);
  let offset = 0;
  // SOI
  buf[offset++] = 0xff;
  buf[offset++] = 0xd8;
  // APP0 segment (length = 16)
  buf[offset++] = 0xff;
  buf[offset++] = 0xe0;
  buf.writeUInt16BE(16, offset);
  offset += 2;
  buf.write("JFIF\0", offset, "ascii");
  buf[offset + 5] = padByte;
  offset += 14;
  // SOF0 segment (length = 9)
  buf[offset++] = 0xff;
  buf[offset++] = 0xc0;
  buf.writeUInt16BE(9, offset);
  offset += 2;
  buf[offset++] = 8; // precision
  buf.writeUInt16BE(height, offset);
  offset += 2;
  buf.writeUInt16BE(width, offset);
  offset += 2;
  buf[offset++] = 3; // components
  buf[offset++] = 0;
  // EOI
  buf[offset++] = 0xff;
  buf[offset++] = 0xd9;
  return buf;
}

function makeSyntheticWebpVp8(width: number, height: number): Buffer {
  const buf = Buffer.alloc(32);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(24, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8 ", 12, "ascii");
  buf.writeUInt32LE(12, 16);
  // 3-byte frame tag at 20..22, then start code 9D 01 2A at 23..25
  buf[23] = 0x9d;
  buf[24] = 0x01;
  buf[25] = 0x2a;
  buf.writeUInt16LE(width & 0x3fff, 26);
  buf.writeUInt16LE(height & 0x3fff, 28);
  return buf;
}

function makeSyntheticWebpVp8L(width: number, height: number): Buffer {
  const buf = Buffer.alloc(28);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(20, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8L", 12, "ascii");
  buf.writeUInt32LE(8, 16);
  buf[20] = 0x2f;
  const packed = ((width - 1) & 0x3fff) | (((height - 1) & 0x3fff) << 14);
  buf.writeUInt32LE(packed >>> 0, 21);
  return buf;
}

function makeSyntheticWebpVp8X(width: number, height: number): Buffer {
  const buf = Buffer.alloc(30);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(22, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8X", 12, "ascii");
  buf.writeUInt32LE(10, 16);
  const w = width - 1;
  const h = height - 1;
  buf[24] = w & 0xff;
  buf[25] = (w >> 8) & 0xff;
  buf[26] = (w >> 16) & 0xff;
  buf[27] = h & 0xff;
  buf[28] = (h >> 8) & 0xff;
  buf[29] = (h >> 16) & 0xff;
  return buf;
}

function makeSyntheticGif(width: number, height: number): Buffer {
  const buf = Buffer.alloc(14);
  buf.write("GIF89a", 0, "ascii");
  buf.writeUInt16LE(width, 6);
  buf.writeUInt16LE(height, 8);
  return buf;
}

function makeIsoBox(type: string, payload: Buffer): Buffer {
  const out = Buffer.alloc(8 + payload.length);
  out.writeUInt32BE(out.length, 0);
  out.write(type, 4, "ascii");
  payload.copy(out, 8);
  return out;
}

function makeSyntheticAvif(width: number, height: number): Buffer {
  const ftypPayload = Buffer.alloc(12);
  ftypPayload.write("avif", 0, "ascii");
  ftypPayload.writeUInt32BE(0, 4);
  ftypPayload.write("mif1", 8, "ascii");
  const ftyp = makeIsoBox("ftyp", ftypPayload);

  const ispePayload = Buffer.alloc(12);
  ispePayload.writeUInt32BE(0, 0); // version + flags
  ispePayload.writeUInt32BE(width, 4);
  ispePayload.writeUInt32BE(height, 8);
  const ispe = makeIsoBox("ispe", ispePayload);
  const ipco = makeIsoBox("ipco", ispe);
  const iprp = makeIsoBox("iprp", ipco);
  const metaPayload = Buffer.concat([Buffer.alloc(4), iprp]); // FullBox version+flags
  const meta = makeIsoBox("meta", metaPayload);

  return Buffer.concat([ftyp, meta]);
}

describe("media magic-byte & dimension inspection (unit)", () => {
  it("parses valid PNG, JPEG, WebP (VP8/VP8L/VP8X), GIF, and AVIF buffers with dimensions and aspectRatio", () => {
    const png = inspectMediaBuffer({
      bytes: makeSyntheticPng(800, 1200),
      contentType: "image/png",
      status: 200,
    });
    assert.equal(png.detectedFormat, "png");
    assert.equal(png.contentMismatch, false);
    assert.equal(png.isDecoyPayload, false);
    assert.equal(png.width, 800);
    assert.equal(png.height, 1200);
    assert.equal(png.aspectRatio, 0.6667);

    const jpeg = inspectMediaBuffer({
      bytes: makeSyntheticJpeg(640, 480),
      contentType: "image/jpeg; charset=binary",
      status: 200,
    });
    assert.equal(jpeg.detectedFormat, "jpeg");
    assert.equal(jpeg.declaredContentType, "image/jpeg");
    assert.equal(jpeg.contentMismatch, false);
    assert.equal(jpeg.width, 640);
    assert.equal(jpeg.height, 480);
    assert.equal(jpeg.aspectRatio, 1.3333);

    const vp8 = inspectMediaBuffer({
      bytes: makeSyntheticWebpVp8(320, 240),
      contentType: "image/webp",
      status: 200,
    });
    assert.equal(vp8.detectedFormat, "webp");
    assert.equal(vp8.width, 320);
    assert.equal(vp8.height, 240);

    const vp8l = inspectMediaBuffer({
      bytes: makeSyntheticWebpVp8L(512, 1024),
      contentType: "image/webp",
      status: 200,
    });
    assert.equal(vp8l.detectedFormat, "webp");
    assert.equal(vp8l.width, 512);
    assert.equal(vp8l.height, 1024);
    assert.equal(vp8l.aspectRatio, 0.5);

    const vp8x = inspectMediaBuffer({
      bytes: makeSyntheticWebpVp8X(1000, 1500),
      contentType: "image/webp",
      status: 200,
    });
    assert.equal(vp8x.detectedFormat, "webp");
    assert.equal(vp8x.width, 1000);
    assert.equal(vp8x.height, 1500);

    const gif = inspectMediaBuffer({
      bytes: makeSyntheticGif(200, 100),
      contentType: "image/gif",
      status: 200,
    });
    assert.equal(gif.detectedFormat, "gif");
    assert.equal(gif.width, 200);
    assert.equal(gif.height, 100);
    assert.equal(gif.aspectRatio, 2);

    const avif = inspectMediaBuffer({
      bytes: makeSyntheticAvif(720, 1080),
      contentType: "image/avif",
      status: 200,
    });
    assert.equal(avif.detectedFormat, "avif");
    assert.equal(avif.width, 720);
    assert.equal(avif.height, 1080);
    assert.equal(avif.aspectRatio, 0.6667);
  });

  it("handles truncated and malformed image buffers safely without throwing", () => {
    const truncPng = inspectMediaBuffer({
      bytes: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]),
      contentType: "image/png",
      status: 200,
    });
    assert.equal(truncPng.detectedFormat, "png");
    assert.equal(truncPng.width, undefined);
    assert.equal(truncPng.height, undefined);

    const truncJpeg = inspectMediaBuffer({
      bytes: Buffer.from([0xff, 0xd8, 0xff, 0xc0, 0x00, 0x09, 0x08]),
      contentType: "image/jpeg",
      status: 200,
    });
    assert.equal(truncJpeg.detectedFormat, "jpeg");
    assert.equal(truncJpeg.width, undefined);

    const badWebp = inspectMediaBuffer({
      bytes: Buffer.from("RIFF\x00\x00\x00\x00WEBPVP8 ", "ascii"),
      contentType: "image/webp",
      status: 200,
    });
    assert.equal(badWebp.detectedFormat, "webp");
    assert.equal(badWebp.width, undefined);
  });

  it("detects HTML and JSON decoys disguised as 200 OK image/jpeg", () => {
    const htmlDecoy = inspectMediaBuffer({
      bytes: Buffer.from("<!DOCTYPE html><html><body>Access Denied</body></html>"),
      contentType: "image/jpeg",
      status: 200,
      url: "https://cdn.example.invalid/page-1.jpg",
    });
    assert.equal(htmlDecoy.detectedFormat, "html");
    assert.equal(htmlDecoy.contentMismatch, true);
    assert.equal(htmlDecoy.isDecoyPayload, true);
    assert.equal(htmlDecoy.softBlock, true);

    const jsonDecoy = inspectMediaBuffer({
      bytes: Buffer.from(JSON.stringify({ error: "hotlink blocked", code: 403 })),
      contentType: "image/jpeg",
      status: 200,
      url: "https://cdn.example.invalid/page-2.jpg",
    });
    assert.equal(jsonDecoy.detectedFormat, "json");
    assert.equal(jsonDecoy.contentMismatch, true);
    assert.equal(jsonDecoy.isDecoyPayload, true);
    assert.equal(jsonDecoy.softBlock, true);
  });
});

describe("media integrity, edge headers, heuristics, and diff (local mock HTTP)", () => {
  let server: http.Server;
  let baseUrl: string;
  let mode: "clean" | "degraded" = "clean";
  let shiftingCount = 0;

  const validPng = makeSyntheticPng(800, 1200);
  const validPagePng = makeSyntheticPng(800, 1200, 9);
  const shiftedPngA = makeSyntheticPng(800, 1200, 1);
  const shiftedPngB = makeSyntheticPng(800, 1280, 2);
  const stripPng = makeSyntheticPng(1600, 100);
  const sharedPlaceholder = makeSyntheticJpeg(100, 100, 7);

  before(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");

      if (url.pathname === "/assets/cover.png") {
        if (mode === "clean") {
          res.writeHead(200, {
            "Content-Type": "image/png",
            Server: "mock-edge/2.0",
            "Alt-Svc": 'h3=":443"; ma=86400',
            "Cache-Control": "public, max-age=3600",
            Age: "15",
            ETag: '"cover-v1"',
            Vary: "Accept-Encoding",
            "CF-Cache-Status": "HIT",
            "CF-Ray": "ray-media-1-MOCK",
            "Set-Cookie":
              "edge_sess=SECRET_MEDIA_COOKIE_VALUE; Path=/; HttpOnly",
          });
          res.end(validPng);
          return;
        }
        // Degraded mode: HTML decoy served with image/jpeg + 200 OK + changed edge/cache headers
        res.writeHead(200, {
          "Content-Type": "image/jpeg",
          Server: "mock-edge/2.0",
          "Alt-Svc": 'h3=":443"; ma=3600',
          "Cache-Control": "no-store, max-age=0",
          Age: "0",
          ETag: '"decoy-v2"',
          Vary: "Accept-Encoding, User-Agent",
          "CF-Cache-Status": "BYPASS",
          "CF-Ray": "ray-media-2-MOCK",
          "Set-Cookie":
            "edge_sess=SECRET_MEDIA_COOKIE_VALUE_2; Path=/; HttpOnly",
        });
        res.end("<html><body><h1>Hotlink Blocked</h1></body></html>");
        return;
      }

      if (url.pathname === "/assets/decoy.jpg") {
        res.writeHead(200, {
          "Content-Type": "image/jpeg",
          Server: "mock-cdn/1.0",
        });
        res.end(JSON.stringify({ ok: false, reason: "soft-blocked" }));
        return;
      }

      if (url.pathname === "/assets/shifting.png") {
        shiftingCount += 1;
        res.writeHead(200, {
          "Content-Type": "image/png",
          Server: "mock-cdn/1.0",
          "Cache-Control": "no-cache",
        });
        res.end(shiftingCount % 2 === 1 ? shiftedPngA : shiftedPngB);
        return;
      }

      if (url.pathname === "/assets/page-strip.png") {
        res.writeHead(200, {
          "Content-Type": "image/png",
          Server: "mock-cdn/1.0",
        });
        res.end(mode === "clean" ? validPagePng : stripPng);
        return;
      }

      if (
        url.pathname === "/assets/dup-a.jpg" ||
        url.pathname === "/assets/dup-b.jpg"
      ) {
        res.writeHead(200, {
          "Content-Type": "image/jpeg",
          Server: "mock-cdn/1.0",
        });
        res.end(sharedPlaceholder);
        return;
      }

      if (url.pathname === "/challenge") {
        res.writeHead(403, {
          "Content-Type": "text/html",
          "CF-Mitigated": "challenge",
        });
        res.end("<html><title>Just a moment...</title></html>");
        return;
      }

      if (url.pathname === "/ratelimit") {
        res.writeHead(429, {
          "Content-Type": "text/plain",
          "Retry-After": "2",
        });
        res.end("Too Many Requests");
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

  it("captures edge/cache headers, detects decoys, flags softBlock & scrambleOrTileRisk, and preserves contract validity", async () => {
    mode = "clean";
    shiftingCount = 0;

    const config: TargetConfig = TargetConfigSchema.parse({
      id: "media-heuristics-test",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 16,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        cover: "/assets/cover.png",
        decoy: "/assets/decoy.jpg",
        shifting: "/assets/shifting.png",
        dupA: "/assets/dup-a.jpg",
        dupB: "/assets/dup-b.jpg",
      },
      profiles: [
        { name: "baseline", headers: {} },
        { name: "browser_headers", headers: { "User-Agent": "Mozilla/5.0" } },
      ],
      pacingLadder: [],
    });

    const observations = await runProbe(config);
    assert.equal(observations.length, 10);

    // Check edge/cache headers + magic bytes on valid cover
    const coverObs = observations.find(
      (o) => o.route === "cover" && o.profile === "baseline",
    );
    assert.ok(coverObs);
    assert.equal(coverObs.headers["alt-svc"], 'h3=":443"; ma=86400');
    assert.equal(coverObs.headers["cache-control"], "public, max-age=3600");
    assert.equal(coverObs.headers["age"], "15");
    assert.equal(coverObs.headers["etag"], '"cover-v1"');
    assert.equal(coverObs.headers["vary"], "Accept-Encoding");
    assert.equal(coverObs.headers["cf-cache-status"], "HIT");
    assert.equal(coverObs.headers["cf-ray"], "ray-media-1-MOCK");
    assert.equal(coverObs.media?.detectedFormat, "png");
    assert.equal(coverObs.media?.width, 800);
    assert.equal(coverObs.media?.height, 1200);
    assert.equal(coverObs.media?.contentMismatch, false);
    assert.equal(coverObs.media?.isDecoyPayload, false);

    // Check JSON decoy served as image/jpeg
    const decoyObs = observations.find((o) => o.route === "decoy");
    assert.ok(decoyObs?.media);
    assert.equal(decoyObs.media.detectedFormat, "json");
    assert.equal(decoyObs.media.contentMismatch, true);
    assert.equal(decoyObs.media.isDecoyPayload, true);
    assert.equal(decoyObs.media.softBlock, true);

    // Check same-route dimension + hash shift flagged as heuristic scrambleOrTileRisk
    const shiftingObs = observations.filter((o) => o.route === "shifting");
    assert.equal(shiftingObs.length, 2);
    for (const obs of shiftingObs) {
      assert.equal(obs.media?.scrambleOrTileRisk, true);
      assert.ok(
        obs.media?.scrambleOrTileReasons?.some((r) =>
          r.includes("not proof of DRM"),
        ),
      );
    }

    // Check cross-route identical small placeholder flagged as softBlock
    const dupAObs = observations.find((o) => o.route === "dupA");
    const dupBObs = observations.find((o) => o.route === "dupB");
    assert.equal(dupAObs?.media?.softBlock, true);
    assert.equal(dupBObs?.media?.softBlock, true);

    // Check runner hints remain valid under contract schema and redact cookie secrets
    const hints = deriveRunnerHints(config.id, observations);
    const validation = validateRunnerHints(hints);
    assert.equal(validation.valid, true);
    assert.ok(hints.softBlockRoutes?.includes("decoy"));
    assert.ok(hints.softBlockRoutes?.includes("dupA"));
    assert.ok(hints.scrambleOrTileRiskRoutes?.includes("shifting"));
    assert.ok(
      hints.notes.some((n) => n.includes("NOT proof of DRM")),
    );

    const serialized = JSON.stringify({ observations, hints });
    assert.ok(!serialized.includes("SECRET_MEDIA_COOKIE_VALUE"));
  });

  it("surfaces alt-svc, cache-header deltas, media flags, and soft-block/scramble transitions in diff text and --json", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "web-probe-media-diff-"));
    const runsRoot = path.resolve(process.cwd(), "runs");
    const targetId = "media-diff-smoke";
    const configPath = path.join(tmpDir, "target.json");

    const config: TargetConfig = TargetConfigSchema.parse({
      id: targetId,
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 10,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        cover: "/assets/cover.png",
        pageStrip: "/assets/page-strip.png",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });

    await writeFile(configPath, JSON.stringify(config, null, 2), "utf-8");

    try {
      mode = "clean";
      const runA = await runCli(configPath, runsRoot);
      await new Promise((r) => setTimeout(r, 15));

      mode = "degraded";
      const runB = await runCli(configPath, runsRoot);

      const report = await diffRuns(runA.runDir, runB.runDir);
      assert.equal(report.hasChanges, true);

      const coverDiff = report.observationDiffs.find((d) => d.route === "cover");
      assert.ok(coverDiff);
      assert.deepEqual(coverDiff.altSvc, {
        before: 'h3=":443"; ma=86400',
        after: 'h3=":443"; ma=3600',
      });
      assert.deepEqual(coverDiff.cacheHeaders?.["cache-control"], {
        before: "public, max-age=3600",
        after: "no-store, max-age=0",
      });
      assert.deepEqual(coverDiff.cacheHeaders?.["age"], {
        before: "15",
        after: "0",
      });
      assert.deepEqual(coverDiff.cacheHeaders?.["etag"], {
        before: '"cover-v1"',
        after: '"decoy-v2"',
      });
      assert.deepEqual(coverDiff.cacheHeaders?.["vary"], {
        before: "Accept-Encoding",
        after: "Accept-Encoding, User-Agent",
      });
      assert.deepEqual(coverDiff.mediaFormat, {
        before: "png",
        after: "html",
      });
      assert.deepEqual(coverDiff.isDecoyPayload, {
        before: false,
        after: true,
      });
      assert.deepEqual(coverDiff.softBlock, {
        before: false,
        after: true,
      });

      const stripDiff = report.observationDiffs.find(
        (d) => d.route === "pageStrip",
      );
      assert.ok(stripDiff);
      assert.deepEqual(stripDiff.scrambleOrTileRisk, {
        before: false,
        after: true,
      });
      assert.deepEqual(stripDiff.mediaDimensions, {
        before: "800x1200",
        after: "1600x100",
      });

      assert.ok(
        report.mediaIntegrityTransitions.some(
          (t) =>
            t.route === "cover" && t.field === "softBlock" && t.after === true,
        ),
      );
      assert.ok(
        report.mediaIntegrityTransitions.some(
          (t) =>
            t.route === "pageStrip" &&
            t.field === "scrambleOrTileRisk" &&
            t.after === true,
        ),
      );

      const textRes = await runDiffCli(runA.runDir, runB.runDir, {
        json: false,
      });
      assert.ok(textRes.output.includes("Media & Integrity Transitions:"));
      assert.ok(textRes.output.includes("alt-svc:"));
      assert.ok(textRes.output.includes("cache-control:"));
      assert.ok(textRes.output.includes("etag:"));
      assert.ok(textRes.output.includes("softBlock: false -> true"));
      assert.ok(
        textRes.output.includes("scrambleOrTileRisk (heuristic): false -> true"),
      );
      assert.ok(!textRes.output.includes("SECRET_MEDIA_COOKIE_VALUE"));

      const jsonRes = await runDiffCli(runA.runDir, runB.runDir, {
        json: true,
      });
      const parsed = JSON.parse(jsonRes.output);
      assert.equal(parsed.hasChanges, true);
      assert.ok(parsed.mediaIntegrityTransitions.length >= 2);
      assert.ok(!jsonRes.output.includes("SECRET_MEDIA_COOKIE_VALUE"));
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
      await rm(path.join(runsRoot, targetId), { recursive: true, force: true });
      await rmdir(runsRoot).catch(() => {});
    }
  });

  it("still enforces maxRequests, abortOnChallenge, and abortOnRateLimit with media inspection active", async () => {
    const challengeConfig: TargetConfig = TargetConfigSchema.parse({
      id: "media-cap-challenge",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 5,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        chal: "/challenge",
        cover: "/assets/cover.png",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });
    const chalObs = await runProbe(challengeConfig);
    assert.equal(chalObs.length, 1);
    assert.equal(chalObs[0].classification, "challenge");

    const rlConfig: TargetConfig = TargetConfigSchema.parse({
      id: "media-cap-ratelimit",
      baseUrl,
      networkLabel: "local-mock",
      caps: {
        maxRequests: 5,
        timeoutMs: 3000,
        abortOnChallenge: true,
        abortOnRateLimit: true,
      },
      routes: {
        rl: "/ratelimit",
        cover: "/assets/cover.png",
      },
      profiles: [{ name: "baseline", headers: {} }],
      pacingLadder: [],
    });
    const rlObs = await runProbe(rlConfig);
    assert.equal(rlObs.length, 1);
    assert.equal(rlObs[0].classification, "rate_limit");
  });
});

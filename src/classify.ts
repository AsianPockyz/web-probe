import {
  RUNNER_HINTS_SCHEMA_VERSION,
  type ApiFingerprintSummaryEntry,
  type BlockClassification,
  type ProbeObservation,
  type RunnerHints,
} from "./types.js";

const CHALLENGE_BODY_MARKERS = [
  "challenge-platform",
  "turnstile",
  "__cf_chl_opt",
  "just a moment...",
] as const;

function getHeaderCaseInsensitive(
  headers: Record<string, string>,
  name: string,
): string | undefined {
  const lowerTarget = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerTarget) {
      return value;
    }
  }
  return undefined;
}

function parseRetryAfterMs(retryAfter: string | undefined): number | null {
  if (!retryAfter) {
    return null;
  }
  const trimmed = retryAfter.trim();
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isFinite(seconds) && seconds >= 0
      ? Math.round(seconds * 1000)
      : null;
  }
  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) {
    return Math.max(0, parsedDate - Date.now());
  }
  return null;
}

export function classifyResponse(
  status: number | null | undefined,
  headers: Record<string, string>,
  bodySnippet: string,
  error?: unknown,
): BlockClassification {
  if (error !== undefined && error !== null) {
    return "unreachable";
  }
  if (status === null || status === undefined || !Number.isFinite(status)) {
    return "unreachable";
  }

  const cfMitigated = getHeaderCaseInsensitive(headers, "cf-mitigated");
  if (cfMitigated && cfMitigated.toLowerCase().includes("challenge")) {
    return "challenge";
  }

  const lowerBody = bodySnippet.toLowerCase();
  for (const marker of CHALLENGE_BODY_MARKERS) {
    if (lowerBody.includes(marker)) {
      return "challenge";
    }
  }

  if (status === 429) {
    return "rate_limit";
  }
  if (status === 401 || status === 403) {
    return "forbidden_or_waf";
  }
  if (status >= 500) {
    return "server_error";
  }

  return "open";
}

export function deriveRunnerHints(
  targetId: string,
  observations: ProbeObservation[],
): RunnerHints {
  const notes: string[] = [];

  const counts: Record<BlockClassification, number> = {
    open: 0,
    challenge: 0,
    rate_limit: 0,
    forbidden_or_waf: 0,
    server_error: 0,
    unreachable: 0,
  };

  for (const obs of observations) {
    counts[obs.classification] += 1;
  }

  const challengeObs = observations.filter(
    (o) => o.classification === "challenge",
  );
  const rateLimitObs = observations.filter(
    (o) => o.classification === "rate_limit",
  );
  const forbiddenObs = observations.filter(
    (o) => o.classification === "forbidden_or_waf",
  );

  const needsWebviewOrSession = challengeObs.length > 0;
  const rateLimited = rateLimitObs.length > 0;

  // Detect whether browser-like headers unlock routes blocked under baseline.
  const matrixByRoute = new Map<string, ProbeObservation[]>();
  for (const obs of observations) {
    if (obs.phase !== "matrix") continue;
    const list = matrixByRoute.get(obs.route) ?? [];
    list.push(obs);
    matrixByRoute.set(obs.route, list);
  }

  let requiresBrowserHeaders = false;
  const headerUnlockedRoutes: string[] = [];
  let requiresSessionWarmup = false;
  const warmupUnlockedRoutes: string[] = [];
  const hashDivergentRoutes: string[] = [];

  for (const [route, routeObs] of matrixByRoute.entries()) {
    const baselineBlocked = routeObs.some(
      (o) =>
        o.profile === "baseline" &&
        (o.classification === "forbidden_or_waf" ||
          o.classification === "challenge"),
    );
    const browserOpen = routeObs.some(
      (o) => o.profile !== "baseline" && o.classification === "open",
    );

    if (baselineBlocked && browserOpen) {
      requiresBrowserHeaders = true;
      headerUnlockedRoutes.push(route);
    }

    // Detect cold-vs-warm session unlock on the same route/profile.
    const coldBlocked = routeObs.some(
      (o) =>
        o.sessionStage === "cold" &&
        (o.classification === "forbidden_or_waf" ||
          o.classification === "challenge"),
    );
    const warmOpen = routeObs.some(
      (o) => o.sessionStage === "warm" && o.classification === "open",
    );
    if (coldBlocked && warmOpen) {
      requiresSessionWarmup = true;
      warmupUnlockedRoutes.push(route);
    }

    // Detect body hash divergence across open responses on the same route.
    const openHashes = new Set(
      routeObs
        .filter((o) => o.classification === "open" && o.bodySha256)
        .map((o) => o.bodySha256 as string),
    );
    if (openHashes.size > 1) {
      hashDivergentRoutes.push(route);
    }
  }

  // Collect Set-Cookie metadata (names and domains ONLY, never values).
  const cookieNameSet = new Set<string>();
  const cookieDomainSet = new Set<string>();
  for (const obs of observations) {
    for (const cookie of obs.cookies ?? []) {
      if (cookie.name) {
        cookieNameSet.add(cookie.name);
      }
      if (cookie.domain) {
        cookieDomainSet.add(cookie.domain);
      }
    }
  }
  const observedCookieNames = [...cookieNameSet].sort();
  const observedCookieDomains = [...cookieDomainSet].sort();

  // Collect redirect targets.
  const redirectEntries = new Map<string, Set<string>>();
  for (const obs of observations) {
    const loc = obs.location ?? getHeaderCaseInsensitive(obs.headers, "location");
    if (loc && obs.status !== null && obs.status >= 300 && obs.status < 400) {
      const targets = redirectEntries.get(obs.route) ?? new Set<string>();
      targets.add(loc);
      redirectEntries.set(obs.route, targets);
    }
  }
  const redirectedRoutes = [...redirectEntries.keys()].sort();

  // Collect media integrity, soft-block, and heuristic scramble/tile signals.
  const softBlockRouteSet = new Set<string>();
  const scrambleRiskRouteSet = new Set<string>();
  const mediaIssueSet = new Set<string>();

  for (const obs of observations) {
    const media = obs.media;
    if (!media) continue;
    if (media.softBlock || media.isDecoyPayload) {
      softBlockRouteSet.add(obs.route);
    }
    if (media.scrambleOrTileRisk) {
      scrambleRiskRouteSet.add(obs.route);
    }
    if (media.isDecoyPayload) {
      mediaIssueSet.add(
        `${obs.route}: decoy ${media.detectedFormat} payload (declared ${media.declaredContentType ?? "unknown"})`,
      );
    } else if (media.contentMismatch) {
      mediaIssueSet.add(
        `${obs.route}: content mismatch (declared ${media.declaredContentType ?? "unknown"}, detected ${media.detectedFormat})`,
      );
    }
    if (media.softBlock && !media.isDecoyPayload) {
      const reason = media.softBlockReasons?.[0] ?? "soft-block heuristic";
      mediaIssueSet.add(`${obs.route}: soft-block (${reason})`);
    }
    if (media.scrambleOrTileRisk) {
      const reason =
        media.scrambleOrTileReasons?.[0] ??
        "Heuristic signal (not proof of DRM)";
      mediaIssueSet.add(`${obs.route}: scramble/tile risk (${reason})`);
    }
  }

  const softBlockRoutes = [...softBlockRouteSet].sort();
  const scrambleOrTileRiskRoutes = [...scrambleRiskRouteSet].sort();
  const mediaIntegrityIssues = [...mediaIssueSet].sort();

  // Collect manifest fingerprints & detect intra-run structural drift.
  const manifestHashesByRoute = new Map<string, Set<string>>();
  const apiFingerprintSummary: Record<string, ApiFingerprintSummaryEntry> = {};
  for (const obs of observations) {
    const fp = obs.manifestFingerprint;
    if (!fp || obs.classification !== "open") continue;
    const set = manifestHashesByRoute.get(obs.route) ?? new Set<string>();
    set.add(fp.structuralHash);
    manifestHashesByRoute.set(obs.route, set);
    apiFingerprintSummary[obs.route] = {
      envelopeShape: fp.envelopeShape,
      structuralHash: fp.structuralHash,
      topLevelKeys: fp.topLevelKeys,
    };
  }
  const manifestDriftRoutes = [...manifestHashesByRoute.entries()]
    .filter(([, hashes]) => hashes.size > 1)
    .map(([route]) => route)
    .sort();
  const manifestDriftDetected = manifestDriftRoutes.length > 0;

  // Collect Referer / cold-jar sensitivity signals.
  const refererSensitiveRoutes = [
    ...new Set(
      observations.filter((o) => o.refererSensitive).map((o) => o.route),
    ),
  ].sort();
  const coldJarBlockedRoutes = [
    ...new Set(
      observations.filter((o) => o.coldJarBlocked).map((o) => o.route),
    ),
  ].sort();
  const refererOrAuthSensitive =
    refererSensitiveRoutes.length > 0 ||
    coldJarBlockedRoutes.length > 0 ||
    requiresSessionWarmup;

  // Collect JS/WASM bundle hash tracking & intra-run bundle churn.
  const bundleHashesByPath = new Map<string, Set<string>>();
  for (const obs of observations) {
    for (const bundle of obs.bundles ?? []) {
      if (!bundle.sha256) continue;
      const set = bundleHashesByPath.get(bundle.path) ?? new Set<string>();
      set.add(bundle.sha256);
      bundleHashesByPath.set(bundle.path, set);
    }
  }
  const churnedBundlePaths = [...bundleHashesByPath.entries()]
    .filter(([, hashes]) => hashes.size > 1)
    .map(([bundlePath]) => bundlePath)
    .sort();
  const bundleChurnDetected = churnedBundlePaths.length > 0;

  // Collect opt-in browser differential results & non-fatal diagnostics.
  const browserObservations = observations.filter(
    (o) => o.transport === "browser" || o.browserDiff !== undefined,
  );
  const browserMismatchRoutes = [
    ...new Set(
      browserObservations
        .filter((o) => o.browserDiff?.hasMismatch)
        .map((o) => o.route),
    ),
  ].sort();
  const browserDifferentialMismatch = browserMismatchRoutes.length > 0;
  const browserDiagnostics = [
    ...new Set(
      observations
        .map((o) => o.browserCheckDiagnostic)
        .filter((d): d is string => Boolean(d)),
    ),
  ];

  // Determine suggested minimum delay between requests.
  let maxRetryAfterMs = 0;
  const retryAfterValues: string[] = [];
  for (const obs of rateLimitObs) {
    const raw = getHeaderCaseInsensitive(obs.headers, "retry-after");
    if (raw) {
      retryAfterValues.push(raw);
      const parsed = parseRetryAfterMs(raw);
      if (parsed !== null && parsed > maxRetryAfterMs) {
        maxRetryAfterMs = parsed;
      }
    }
  }

  const pacingObs = observations.filter((o) => o.phase === "pacing");
  const maxRateLimitPacingDelay = pacingObs
    .filter((o) => o.classification === "rate_limit")
    .reduce((max, o) => Math.max(max, o.delayBeforeMs ?? 0), 0);

  const openPacingDelays = pacingObs
    .filter(
      (o) =>
        o.classification === "open" &&
        typeof o.delayBeforeMs === "number" &&
        o.delayBeforeMs > 0,
    )
    .map((o) => o.delayBeforeMs as number);

  let suggestedMinDelayMs: number;
  if (rateLimited) {
    suggestedMinDelayMs = Math.max(
      maxRetryAfterMs,
      maxRateLimitPacingDelay > 0 ? maxRateLimitPacingDelay * 2 : 0,
      2000,
    );
  } else if (needsWebviewOrSession || forbiddenObs.length > 0) {
    suggestedMinDelayMs = 1000;
  } else if (openPacingDelays.length > 0) {
    suggestedMinDelayMs = Math.min(...openPacingDelays);
  } else {
    suggestedMinDelayMs = 500;
  }

  // Assemble concise diagnostic notes.
  notes.push(
    `Observed ${observations.length} request(s): open=${counts.open}, challenge=${counts.challenge}, rate_limit=${counts.rate_limit}, forbidden_or_waf=${counts.forbidden_or_waf}, server_error=${counts.server_error}, unreachable=${counts.unreachable}.`,
  );

  if (needsWebviewOrSession) {
    const affected = [...new Set(challengeObs.map((o) => o.route))].join(", ");
    notes.push(
      `Anti-bot challenge detected on route(s): ${affected}. A webview or persisted session cookie is likely required.`,
    );
  }

  if (requiresSessionWarmup) {
    notes.push(
      `Landing-page session warmup unblocked route(s) that failed cold: ${warmupUnlockedRoutes.join(", ")}.`,
    );
  }

  if (requiresBrowserHeaders) {
    notes.push(
      `Browser headers unblocked route(s) that failed under baseline: ${headerUnlockedRoutes.join(", ")}.`,
    );
  } else if (forbiddenObs.length > 0) {
    const affected = [...new Set(forbiddenObs.map((o) => o.route))].join(", ");
    notes.push(
      `HTTP 401/403 (forbidden_or_waf) observed on route(s): ${affected}.`,
    );
  }

  if (rateLimited) {
    const retryNote =
      retryAfterValues.length > 0
        ? ` Retry-After header(s): ${retryAfterValues.join(", ")}.`
        : "";
    notes.push(
      `Rate limiting (HTTP 429) observed.${retryNote} Suggested minimum delay raised to ${suggestedMinDelayMs}ms.`,
    );
  }

  if (observedCookieNames.length > 0) {
    const domainPart =
      observedCookieDomains.length > 0
        ? `, domains=[${observedCookieDomains.join(", ")}]`
        : "";
    notes.push(
      `Set-Cookie metadata observed: names=[${observedCookieNames.join(", ")}]${domainPart}.`,
    );
  }

  if (redirectedRoutes.length > 0) {
    const summary = redirectedRoutes
      .map((r) => `${r} -> ${[...(redirectEntries.get(r) ?? [])].join(" | ")}`)
      .join("; ");
    notes.push(`Redirect(s) observed: ${summary}.`);
  }

  if (hashDivergentRoutes.length > 0) {
    notes.push(
      `Response bodySha256 varied across open observations on route(s): ${hashDivergentRoutes.join(", ")}.`,
    );
  }

  if (softBlockRoutes.length > 0) {
    notes.push(
      `Soft-block or decoy payload detected on route(s): ${softBlockRoutes.join(", ")}.`,
    );
  }

  if (manifestDriftDetected) {
    notes.push(
      `Manifest structural hash varied within run on route(s): ${manifestDriftRoutes.join(", ")}.`,
    );
  }

  if (refererSensitiveRoutes.length > 0) {
    notes.push(
      `Referer/Origin sensitivity detected on route(s): ${refererSensitiveRoutes.join(", ")}.`,
    );
  }

  if (coldJarBlockedRoutes.length > 0) {
    notes.push(
      `Cold-jar blocking detected on route(s) unblocked after session warmup: ${coldJarBlockedRoutes.join(", ")}.`,
    );
  }

  if (bundleChurnDetected) {
    notes.push(
      `JS/WASM bundle hash churn detected within run for path(s): ${churnedBundlePaths.join(", ")}.`,
    );
  } else if (bundleHashesByPath.size > 0) {
    const tracked = [...bundleHashesByPath.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([p, hashes]) => `${p}@${[...hashes][0].slice(0, 12)}`)
      .join(", ");
    notes.push(
      `Tracked ${bundleHashesByPath.size} JS/WASM bundle hash(es): ${tracked}.`,
    );
  }

  if (scrambleOrTileRiskRoutes.length > 0) {
    notes.push(
      `Scramble/tile risk heuristic (NOT proof of DRM) flagged on route(s): ${scrambleOrTileRiskRoutes.join(", ")}.`,
    );
  }

  const mismatchOnlyRoutes = [
    ...new Set(
      observations
        .filter(
          (o) =>
            o.media?.contentMismatch &&
            !o.media.isDecoyPayload &&
            !o.media.softBlock,
        )
        .map((o) => o.route),
    ),
  ].sort();
  if (mismatchOnlyRoutes.length > 0) {
    notes.push(
      `Declared Content-Type vs. magic-byte mismatch observed on route(s): ${mismatchOnlyRoutes.join(", ")}.`,
    );
  }

  const altSvcValues = [
    ...new Set(
      observations
        .map((o) => getHeaderCaseInsensitive(o.headers, "alt-svc"))
        .filter((v): v is string => Boolean(v)),
    ),
  ].sort();
  if (altSvcValues.length > 0) {
    notes.push(`Edge alt-svc header(s) observed: ${altSvcValues.join(" | ")}.`);
  }

  const cfRayCount = observations.filter((o) =>
    Boolean(getHeaderCaseInsensitive(o.headers, "cf-ray")),
  ).length;
  const cfCacheStatuses = [
    ...new Set(
      observations
        .map((o) => getHeaderCaseInsensitive(o.headers, "cf-cache-status"))
        .filter((v): v is string => Boolean(v)),
    ),
  ].sort();

  const sawCloudflare =
    cfRayCount > 0 ||
    cfCacheStatuses.length > 0 ||
    observations.some(
      (o) =>
        Boolean(getHeaderCaseInsensitive(o.headers, "cf-mitigated")) ||
        getHeaderCaseInsensitive(o.headers, "server")
          ?.toLowerCase()
          .includes("cloudflare"),
    );

  if (sawCloudflare) {
    const details: string[] = [];
    if (cfRayCount > 0) {
      details.push(`cf-ray on ${cfRayCount} request(s)`);
    }
    if (cfCacheStatuses.length > 0) {
      details.push(`cf-cache-status=${cfCacheStatuses.join(",")}`);
    }
    notes.push(
      details.length > 0
        ? `Cloudflare edge headers detected (${details.join("; ")}).`
        : "Cloudflare edge headers detected.",
    );
  }

  if (counts.server_error > 0) {
    notes.push(
      `Server errors (5xx) occurred on ${counts.server_error} request(s).`,
    );
  }

  if (counts.unreachable > 0) {
    notes.push(
      `Network or timeout errors occurred on ${counts.unreachable} request(s).`,
    );
  }

  for (const diag of browserDiagnostics) {
    notes.push(diag);
  }

  if (browserObservations.length > 0) {
    if (browserDifferentialMismatch) {
      notes.push(
        `Browser differential check detected fetch-vs.-browser mismatch on route(s): ${browserMismatchRoutes.join(", ")}.`,
      );
    } else {
      notes.push(
        `Browser differential check completed on ${browserObservations.length} route(s) with no fetch-vs.-browser discrepancies.`,
      );
    }
  }

  if (observations.length > 0 && counts.open === observations.length) {
    notes.push("All probed routes responded open under tested profiles.");
  }

  const hints: RunnerHints = {
    schemaVersion: RUNNER_HINTS_SCHEMA_VERSION,
    targetId,
    generatedAt: new Date().toISOString(),
    needsWebviewOrSession,
    requiresBrowserHeaders,
    rateLimited,
    suggestedMinDelayMs,
    notes,
  };

  if (requiresSessionWarmup) {
    hints.requiresSessionWarmup = true;
  }
  if (observedCookieNames.length > 0) {
    hints.observedCookieNames = observedCookieNames;
  }
  if (observedCookieDomains.length > 0) {
    hints.observedCookieDomains = observedCookieDomains;
  }
  if (redirectedRoutes.length > 0) {
    hints.redirectedRoutes = redirectedRoutes;
  }
  if (softBlockRoutes.length > 0) {
    hints.softBlockRoutes = softBlockRoutes;
  }
  if (scrambleOrTileRiskRoutes.length > 0) {
    hints.scrambleOrTileRiskRoutes = scrambleOrTileRiskRoutes;
  }
  if (mediaIntegrityIssues.length > 0) {
    hints.mediaIntegrityIssues = mediaIntegrityIssues;
  }
  if (manifestDriftDetected) {
    hints.manifestDriftDetected = true;
  }
  if (refererOrAuthSensitive) {
    hints.refererOrAuthSensitive = true;
  }
  if (bundleChurnDetected) {
    hints.bundleChurnDetected = true;
  }
  if (browserDifferentialMismatch) {
    hints.browserDifferentialMismatch = true;
  }
  if (Object.keys(apiFingerprintSummary).length > 0) {
    hints.apiFingerprintSummary = apiFingerprintSummary;
  }

  return hints;
}

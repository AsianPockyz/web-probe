import {
  RUNNER_HINTS_SCHEMA_VERSION,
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
  }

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

  const sawCloudflare = observations.some(
    (o) =>
      Boolean(getHeaderCaseInsensitive(o.headers, "cf-ray")) ||
      Boolean(getHeaderCaseInsensitive(o.headers, "cf-mitigated")) ||
      getHeaderCaseInsensitive(o.headers, "server")
        ?.toLowerCase()
        .includes("cloudflare"),
  );
  if (sawCloudflare) {
    notes.push("Cloudflare edge headers detected.");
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

  if (observations.length > 0 && counts.open === observations.length) {
    notes.push("All probed routes responded open under tested profiles.");
  }

  return {
    schemaVersion: RUNNER_HINTS_SCHEMA_VERSION,
    targetId,
    generatedAt: new Date().toISOString(),
    needsWebviewOrSession,
    requiresBrowserHeaders,
    rateLimited,
    suggestedMinDelayMs,
    notes,
  };
}

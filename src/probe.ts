import { classifyResponse } from "./classify.js";
import type {
  ProbeObservation,
  ProbePhase,
  Profile,
  TargetConfig,
} from "./types.js";

const CAPTURED_HEADERS = [
  "server",
  "content-type",
  "cache-control",
  "cf-ray",
  "cf-cache-status",
  "cf-mitigated",
  "alt-svc",
  "retry-after",
  "location",
] as const;

const BODY_SNIPPET_MAX_BYTES = 4096;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function pickHeaders(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  for (const name of CAPTURED_HEADERS) {
    const value = headers.get(name);
    if (value !== null) {
      result[name] = value;
    }
  }
  return result;
}

function formatError(err: unknown): string {
  if (err instanceof Error) {
    const cause =
      err.cause instanceof Error
        ? `: ${err.cause.message}`
        : typeof err.cause === "string"
          ? `: ${err.cause}`
          : "";
    return `${err.name}: ${err.message}${cause}`;
  }
  return String(err);
}

async function executeSingleRequest(params: {
  phase: ProbePhase;
  requestIndex: number;
  profile: Profile;
  routeName: string;
  url: string;
  timeoutMs: number;
  delayBeforeMs?: number;
}): Promise<ProbeObservation> {
  const {
    phase,
    requestIndex,
    profile,
    routeName,
    url,
    timeoutMs,
    delayBeforeMs,
  } = params;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const startedAt = performance.now();
  const timestamp = new Date().toISOString();

  try {
    const response = await fetch(url, {
      method: "GET",
      headers: profile.headers,
      redirect: "manual",
      signal: controller.signal,
    });

    const buffer = await response.arrayBuffer();
    const byteLength = buffer.byteLength;
    const snippetBytes = new Uint8Array(
      buffer,
      0,
      Math.min(byteLength, BODY_SNIPPET_MAX_BYTES),
    );
    const bodySnippet = new TextDecoder("utf-8", { fatal: false }).decode(
      snippetBytes,
    );

    const headers = pickHeaders(response.headers);
    const durationMs = Math.round(performance.now() - startedAt);
    const classification = classifyResponse(
      response.status,
      headers,
      bodySnippet,
    );

    const observation: ProbeObservation = {
      phase,
      requestIndex,
      profile: profile.name,
      route: routeName,
      url,
      timestamp,
      status: response.status,
      classification,
      durationMs,
      byteLength,
      headers,
    };
    if (delayBeforeMs !== undefined) {
      observation.delayBeforeMs = delayBeforeMs;
    }
    return observation;
  } catch (err: unknown) {
    const durationMs = Math.round(performance.now() - startedAt);
    const classification = classifyResponse(null, {}, "", err);
    const observation: ProbeObservation = {
      phase,
      requestIndex,
      profile: profile.name,
      route: routeName,
      url,
      timestamp,
      status: null,
      classification,
      durationMs,
      byteLength: 0,
      headers: {},
      error: formatError(err),
    };
    if (delayBeforeMs !== undefined) {
      observation.delayBeforeMs = delayBeforeMs;
    }
    return observation;
  } finally {
    clearTimeout(timer);
  }
}

export async function runProbe(
  config: TargetConfig,
): Promise<ProbeObservation[]> {
  const observations: ProbeObservation[] = [];
  const routeEntries = Object.entries(config.routes);
  let requestCount = 0;
  let aborted = false;

  const shouldAbort = (obs: ProbeObservation): boolean => {
    if (obs.classification === "challenge" && config.caps.abortOnChallenge) {
      return true;
    }
    if (obs.classification === "rate_limit" && config.caps.abortOnRateLimit) {
      return true;
    }
    return false;
  };

  // Phase 1: Matrix pass across profiles x routes
  for (const profile of config.profiles) {
    if (aborted || requestCount >= config.caps.maxRequests) {
      break;
    }
    for (const [routeName, routePath] of routeEntries) {
      if (aborted || requestCount >= config.caps.maxRequests) {
        break;
      }

      requestCount += 1;
      const url = new URL(routePath, config.baseUrl).toString();
      const obs = await executeSingleRequest({
        phase: "matrix",
        requestIndex: requestCount,
        profile,
        routeName,
        url,
        timeoutMs: config.caps.timeoutMs,
      });
      observations.push(obs);

      if (shouldAbort(obs)) {
        aborted = true;
        break;
      }
    }
  }

  // Phase 2: Bounded pacing ladder using the last profile on the first route
  if (
    !aborted &&
    requestCount < config.caps.maxRequests &&
    config.pacingLadder.length > 0 &&
    routeEntries.length > 0
  ) {
    const lastProfile = config.profiles[config.profiles.length - 1];
    const [firstRouteName, firstRoutePath] = routeEntries[0];
    const firstRouteUrl = new URL(firstRoutePath, config.baseUrl).toString();

    for (const step of config.pacingLadder) {
      if (aborted || requestCount >= config.caps.maxRequests) {
        break;
      }
      for (let i = 0; i < step.count; i++) {
        if (aborted || requestCount >= config.caps.maxRequests) {
          break;
        }
        if (step.delayMs > 0) {
          await sleep(step.delayMs);
        }

        requestCount += 1;
        const obs = await executeSingleRequest({
          phase: "pacing",
          requestIndex: requestCount,
          profile: lastProfile,
          routeName: firstRouteName,
          url: firstRouteUrl,
          timeoutMs: config.caps.timeoutMs,
          delayBeforeMs: step.delayMs,
        });
        observations.push(obs);

        if (shouldAbort(obs)) {
          aborted = true;
          break;
        }
      }
    }
  }

  return observations;
}

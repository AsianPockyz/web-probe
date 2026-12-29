import { createHash } from "node:crypto";
import { classifyResponse } from "./classify.js";
import { analyzeRunMediaIntegrity, inspectMediaBuffer } from "./media.js";
import type {
  CookieJarMode,
  CookieMetadata,
  ProbeObservation,
  ProbePhase,
  Profile,
  RouteTarget,
  SessionStage,
  TargetConfig,
} from "./types.js";

const CAPTURED_HEADERS = [
  "server",
  "content-type",
  "cache-control",
  "age",
  "etag",
  "vary",
  "cf-ray",
  "cf-cache-status",
  "cf-mitigated",
  "alt-svc",
  "retry-after",
  "location",
] as const;

const BODY_SNIPPET_MAX_BYTES = 4096;

interface ParsedSetCookie {
  metadata: CookieMetadata;
  value: string;
  expired: boolean;
}

interface JarEntry {
  name: string;
  value: string;
  domain: string;
  includeSubdomains: boolean;
  path: string;
  secure: boolean;
}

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

function extractRawSetCookieHeaders(headers: Headers): string[] {
  if (typeof headers.getSetCookie === "function") {
    return headers.getSetCookie();
  }
  const combined = headers.get("set-cookie");
  return combined ? [combined] : [];
}

function parseSetCookieInternal(raw: string): ParsedSetCookie | null {
  const parts = raw
    .split(";")
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length === 0) {
    return null;
  }

  const first = parts[0];
  const eqIdx = first.indexOf("=");
  if (eqIdx <= 0) {
    return null;
  }

  const name = first.slice(0, eqIdx).trim();
  const value = first.slice(eqIdx + 1).trim();
  if (!name) {
    return null;
  }

  const metadata: CookieMetadata = { name };
  let expired = false;

  for (let i = 1; i < parts.length; i++) {
    const segment = parts[i];
    const attrEq = segment.indexOf("=");
    const attrKey = (
      attrEq === -1 ? segment : segment.slice(0, attrEq)
    )
      .trim()
      .toLowerCase();
    const attrVal = attrEq === -1 ? "" : segment.slice(attrEq + 1).trim();

    if (attrKey === "domain" && attrVal) {
      metadata.domain = attrVal;
    } else if (attrKey === "path" && attrVal) {
      metadata.path = attrVal;
    } else if (attrKey === "httponly") {
      metadata.httpOnly = true;
    } else if (attrKey === "secure") {
      metadata.secure = true;
    } else if (attrKey === "samesite" && attrVal) {
      metadata.sameSite = attrVal;
    } else if (attrKey === "max-age" && attrVal) {
      const parsedAge = Number(attrVal);
      if (Number.isFinite(parsedAge) && parsedAge <= 0) {
        expired = true;
      }
    }
  }

  return { metadata, value, expired };
}

/**
 * Extracts structured Set-Cookie metadata ONLY.
 * Cookie values are intentionally discarded and never returned.
 */
export function parseSetCookieMetadata(rawHeaders: string[]): CookieMetadata[] {
  const result: CookieMetadata[] = [];
  for (const raw of rawHeaders) {
    const parsed = parseSetCookieInternal(raw);
    if (parsed) {
      result.push(parsed.metadata);
    }
  }
  return result;
}

/**
 * Ephemeral in-memory cookie jar used only during a single session-mode probe.
 * Values are never serialized, logged, or persisted to disk.
 */
class InMemoryCookieJar {
  private readonly entries = new Map<string, JarEntry>();

  setFromHeaders(requestUrl: string, rawSetCookies: string[]): void {
    const url = new URL(requestUrl);
    const defaultHost = url.hostname.toLowerCase();

    for (const raw of rawSetCookies) {
      const parsed = parseSetCookieInternal(raw);
      if (!parsed) continue;

      const rawDomain = parsed.metadata.domain;
      const includeSubdomains = Boolean(rawDomain);
      const normalizedDomain = rawDomain
        ? rawDomain.replace(/^\.+/, "").toLowerCase()
        : defaultHost;
      const normalizedPath = parsed.metadata.path || "/";
      const key = `${parsed.metadata.name}|${normalizedDomain}|${normalizedPath}`;

      if (parsed.expired) {
        this.entries.delete(key);
        continue;
      }

      this.entries.set(key, {
        name: parsed.metadata.name,
        value: parsed.value,
        domain: normalizedDomain,
        includeSubdomains,
        path: normalizedPath,
        secure: Boolean(parsed.metadata.secure),
      });
    }
  }

  getCookieHeader(requestUrl: string): {
    headerValue?: string;
    names: string[];
  } {
    const url = new URL(requestUrl);
    const host = url.hostname.toLowerCase();
    const isHttps = url.protocol === "https:";
    const matched: JarEntry[] = [];

    for (const entry of this.entries.values()) {
      if (entry.secure && !isHttps) {
        continue;
      }
      const domainMatch = entry.includeSubdomains
        ? host === entry.domain || host.endsWith(`.${entry.domain}`)
        : host === entry.domain;
      if (!domainMatch) {
        continue;
      }
      if (!url.pathname.startsWith(entry.path)) {
        continue;
      }
      matched.push(entry);
    }

    if (matched.length === 0) {
      return { names: [] };
    }

    const names = [...new Set(matched.map((e) => e.name))].sort();
    const headerValue = matched.map((e) => `${e.name}=${e.value}`).join("; ");
    return { headerValue, names };
  }
}

export function resolveRouteTarget(
  routeName: string,
  routeDef: RouteTarget,
  config: TargetConfig,
): { url: string; hostKey: string } {
  const routePath = typeof routeDef === "string" ? routeDef : routeDef.path;
  const hostRef =
    (typeof routeDef === "string" ? undefined : routeDef.host) ??
    config.hostOverrides?.[routeName];

  if (hostRef) {
    const mappedHost = config.hosts?.[hostRef];
    if (mappedHost) {
      return {
        url: new URL(routePath, mappedHost).toString(),
        hostKey: hostRef,
      };
    }
    if (/^https?:\/\//i.test(hostRef)) {
      return {
        url: new URL(routePath, hostRef).toString(),
        hostKey: new URL(hostRef).host,
      };
    }
    throw new Error(
      `Unknown host "${hostRef}" for route "${routeName}" (not found in config.hosts and not an http/https URL)`,
    );
  }

  if (/^https?:\/\//i.test(routePath)) {
    return {
      url: routePath,
      hostKey: new URL(routePath).host,
    };
  }

  return {
    url: new URL(routePath, config.baseUrl).toString(),
    hostKey: "default",
  };
}

function resolveLocationUrl(baseUrl: string, location: string): string {
  try {
    return new URL(location, baseUrl).toString();
  } catch {
    return location;
  }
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
  hostKey: string;
  url: string;
  timeoutMs: number;
  delayBeforeMs?: number;
  cookieJarMode: CookieJarMode;
  sessionStage: SessionStage;
  cookieJar?: InMemoryCookieJar;
  inspectMedia: boolean;
}): Promise<ProbeObservation> {
  const {
    phase,
    requestIndex,
    profile,
    routeName,
    hostKey,
    url,
    timeoutMs,
    delayBeforeMs,
    cookieJarMode,
    sessionStage,
    cookieJar,
    inspectMedia,
  } = params;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const startedAt = performance.now();
  const timestamp = new Date().toISOString();

  const outgoingHeaders: Record<string, string> = { ...profile.headers };
  let sentCookieNames: string[] = [];

  if (cookieJarMode === "session" && cookieJar) {
    const matched = cookieJar.getCookieHeader(url);
    sentCookieNames = matched.names;
    if (matched.headerValue) {
      const existingCookieKey = Object.keys(outgoingHeaders).find(
        (k) => k.toLowerCase() === "cookie",
      );
      if (existingCookieKey && outgoingHeaders[existingCookieKey]) {
        outgoingHeaders[existingCookieKey] =
          `${outgoingHeaders[existingCookieKey]}; ${matched.headerValue}`;
      } else {
        outgoingHeaders["Cookie"] = matched.headerValue;
      }
    }
  }

  try {
    const response = await fetch(url, {
      method: "GET",
      headers: outgoingHeaders,
      redirect: "manual",
      signal: controller.signal,
    });

    const buffer = await response.arrayBuffer();
    const byteLength = buffer.byteLength;
    const bodyBytes = new Uint8Array(buffer);
    const bodySha256 = createHash("sha256").update(bodyBytes).digest("hex");

    const snippetBytes = bodyBytes.subarray(
      0,
      Math.min(byteLength, BODY_SNIPPET_MAX_BYTES),
    );
    const bodySnippet = new TextDecoder("utf-8", { fatal: false }).decode(
      snippetBytes,
    );

    const headers = pickHeaders(response.headers);
    const rawSetCookies = extractRawSetCookieHeaders(response.headers);
    const cookies = parseSetCookieMetadata(rawSetCookies);

    if (cookieJarMode === "session" && cookieJar && rawSetCookies.length > 0) {
      cookieJar.setFromHeaders(url, rawSetCookies);
    }

    const durationMs = Math.round(performance.now() - startedAt);
    const classification = classifyResponse(
      response.status,
      headers,
      bodySnippet,
    );

    const location = headers["location"];
    const finalOrRedirectLocation = location
      ? resolveLocationUrl(url, location)
      : url;

    const observation: ProbeObservation = {
      phase,
      requestIndex,
      profile: profile.name,
      route: routeName,
      hostKey,
      url,
      timestamp,
      cookieJarMode,
      sessionStage,
      status: response.status,
      classification,
      durationMs,
      byteLength,
      bytes: byteLength,
      bodySha256,
      finalOrRedirectLocation,
      cookies,
      headers,
    };

    if (location !== undefined) {
      observation.location = location;
    }
    if (sentCookieNames.length > 0) {
      observation.sentCookieNames = sentCookieNames;
    }
    if (delayBeforeMs !== undefined) {
      observation.delayBeforeMs = delayBeforeMs;
    }
    if (inspectMedia) {
      observation.media = inspectMediaBuffer({
        bytes: bodyBytes,
        contentType: headers["content-type"],
        status: response.status,
        url,
      });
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
      hostKey,
      url,
      timestamp,
      cookieJarMode,
      sessionStage,
      status: null,
      classification,
      durationMs,
      byteLength: 0,
      bytes: 0,
      bodySha256: null,
      cookies: [],
      headers: {},
      error: formatError(err),
    };
    if (sentCookieNames.length > 0) {
      observation.sentCookieNames = sentCookieNames;
    }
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

  const effectiveJarMode: CookieJarMode = config.warmLandingFirst
    ? "session"
    : config.cookieJarMode;

  const landingRouteName = config.landingRoute
    ? config.landingRoute
    : config.routes["home"] !== undefined
      ? "home"
      : routeEntries[0][0];

  if (config.routes[landingRouteName] === undefined) {
    throw new Error(
      `Configured landingRoute "${landingRouteName}" was not found in config.routes`,
    );
  }

  const shouldAbort = (obs: ProbeObservation): boolean => {
    if (obs.classification === "challenge" && config.caps.abortOnChallenge) {
      return true;
    }
    if (obs.classification === "rate_limit" && config.caps.abortOnRateLimit) {
      return true;
    }
    return false;
  };

  const runSingle = async (params: {
    phase: ProbePhase;
    profile: Profile;
    routeName: string;
    routeDef: RouteTarget;
    cookieJarMode: CookieJarMode;
    sessionStage: SessionStage;
    cookieJar?: InMemoryCookieJar;
    delayBeforeMs?: number;
  }): Promise<boolean> => {
    if (aborted || requestCount >= config.caps.maxRequests) {
      return false;
    }
    requestCount += 1;
    const { url, hostKey } = resolveRouteTarget(
      params.routeName,
      params.routeDef,
      config,
    );
    const obs = await executeSingleRequest({
      phase: params.phase,
      requestIndex: requestCount,
      profile: params.profile,
      routeName: params.routeName,
      hostKey,
      url,
      timeoutMs: config.caps.timeoutMs,
      delayBeforeMs: params.delayBeforeMs,
      cookieJarMode: params.cookieJarMode,
      sessionStage: params.sessionStage,
      cookieJar: params.cookieJar,
      inspectMedia: config.inspectMedia ?? true,
    });
    observations.push(obs);

    if (shouldAbort(obs)) {
      aborted = true;
      return false;
    }
    return true;
  };

  let lastProfileJar: InMemoryCookieJar | undefined;

  // Phase 1: Matrix pass across profiles x routes
  for (const profile of config.profiles) {
    if (aborted || requestCount >= config.caps.maxRequests) {
      break;
    }

    if (effectiveJarMode === "stateless") {
      for (const [routeName, routeDef] of routeEntries) {
        const cont = await runSingle({
          phase: "matrix",
          profile,
          routeName,
          routeDef,
          cookieJarMode: "stateless",
          sessionStage: "cold",
        });
        if (!cont) break;
      }
      continue;
    }

    // Session / landing-page ordering mode
    const nonLandingEntries = routeEntries.filter(
      ([name]) => name !== landingRouteName,
    );

    if (config.compareColdVsWarm) {
      const coldTargets =
        nonLandingEntries.length > 0 ? nonLandingEntries : routeEntries;
      for (const [routeName, routeDef] of coldTargets) {
        const cont = await runSingle({
          phase: "matrix",
          profile,
          routeName,
          routeDef,
          cookieJarMode: "stateless",
          sessionStage: "cold",
        });
        if (!cont) break;
      }
      if (aborted || requestCount >= config.caps.maxRequests) {
        break;
      }
    }

    const jar = new InMemoryCookieJar();
    lastProfileJar = jar;

    // Step 1: Visit landing route to warm session cookies
    const landingCont = await runSingle({
      phase: "matrix",
      profile,
      routeName: landingRouteName,
      routeDef: config.routes[landingRouteName],
      cookieJarMode: "session",
      sessionStage: "landing",
      cookieJar: jar,
    });
    if (!landingCont) {
      break;
    }

    // Step 2: Visit remaining routes with the warmed cookie jar
    for (const [routeName, routeDef] of nonLandingEntries) {
      const cont = await runSingle({
        phase: "matrix",
        profile,
        routeName,
        routeDef,
        cookieJarMode: "session",
        sessionStage: "warm",
        cookieJar: jar,
      });
      if (!cont) break;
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
    const [firstRouteName, firstRouteDef] = routeEntries[0];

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

        const cont = await runSingle({
          phase: "pacing",
          profile: lastProfile,
          routeName: firstRouteName,
          routeDef: firstRouteDef,
          cookieJarMode: effectiveJarMode,
          sessionStage: effectiveJarMode === "session" ? "warm" : "cold",
          cookieJar: effectiveJarMode === "session" ? lastProfileJar : undefined,
          delayBeforeMs: step.delayMs,
        });
        if (!cont) break;
      }
    }
  }

  if (config.inspectMedia ?? true) {
    analyzeRunMediaIntegrity(observations);
  }

  return observations;
}

import { createHash } from "node:crypto";
import {
  computeBrowserDifferentialSummary,
  createBrowserAdapter,
  detectBrowserCapability,
  sanitizeCookieMetadata,
  type BrowserDifferentialAdapter,
} from "./browser.js";
import { classifyResponse } from "./classify.js";
import { inspectManifestBuffer } from "./manifest.js";
import { analyzeRunMediaIntegrity, inspectMediaBuffer } from "./media.js";
import type {
  BundleHashEntry,
  CookieJarMode,
  CookieMetadata,
  ProbeObservation,
  ProbePhase,
  Profile,
  RefererVariant,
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

function pickRecordHeaders(
  headers: Record<string, string>,
): Record<string, string> {
  const lowerMap = new Map<string, string>();
  for (const [key, value] of Object.entries(headers)) {
    lowerMap.set(key.toLowerCase(), value);
  }
  const result: Record<string, string> = {};
  for (const name of CAPTURED_HEADERS) {
    const value = lowerMap.get(name);
    if (value !== undefined) {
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

function getAllowedOrigins(config: TargetConfig): Set<string> {
  const origins = new Set<string>();
  try {
    origins.add(new URL(config.baseUrl).origin);
  } catch {
    // ignore
  }
  if (config.hosts) {
    for (const hostUrl of Object.values(config.hosts)) {
      try {
        origins.add(new URL(hostUrl).origin);
      } catch {
        // ignore
      }
    }
  }
  return origins;
}

function classifyBundleKind(
  pathname: string,
  contentType?: string,
): "js" | "wasm" | null {
  const lowerPath = pathname.toLowerCase();
  const lowerCt = (contentType ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
  if (lowerPath.endsWith(".wasm") || lowerCt === "application/wasm") {
    return "wasm";
  }
  if (
    lowerPath.endsWith(".js") ||
    lowerPath.endsWith(".mjs") ||
    lowerPath.endsWith(".cjs") ||
    lowerCt === "application/javascript" ||
    lowerCt === "text/javascript" ||
    lowerCt === "application/x-javascript"
  ) {
    return "js";
  }
  return null;
}

export function extractBundleReferencesFromHtml(
  html: string,
  pageUrl: string,
  allowedOrigins: Set<string>,
): Array<{ url: string; path: string; kind: "js" | "wasm" }> {
  const found: Array<{ url: string; path: string; kind: "js" | "wasm" }> = [];
  const seenPaths = new Set<string>();

  const addCandidate = (rawRef: string, defaultKind?: "js" | "wasm") => {
    const trimmed = rawRef.trim();
    if (!trimmed || trimmed.startsWith("data:") || trimmed.startsWith("javascript:")) {
      return;
    }
    let resolved: URL;
    try {
      resolved = new URL(trimmed, pageUrl);
    } catch {
      return;
    }
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
      return;
    }
    if (!allowedOrigins.has(resolved.origin)) {
      return;
    }
    const kind = classifyBundleKind(resolved.pathname) ?? defaultKind ?? null;
    if (!kind) return;
    if (seenPaths.has(resolved.pathname)) return;
    seenPaths.add(resolved.pathname);
    found.push({
      url: resolved.toString(),
      path: resolved.pathname,
      kind,
    });
  };

  // <script ... src="...">
  const scriptSrcRe = /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  let m: RegExpExecArray | null;
  while ((m = scriptSrcRe.exec(html)) !== null) {
    const ref = m[1] ?? m[2];
    if (ref) addCandidate(ref, "js");
  }

  // <link ... rel="modulepreload"|"preload" ... href="...">
  const linkTagRe = /<link\b[^>]*>/gi;
  while ((m = linkTagRe.exec(html)) !== null) {
    const tag = m[0];
    const isScriptPreload =
      /\brel\s*=\s*(?:"[^"]*modulepreload[^"]*"|'[^']*modulepreload[^']*')/i.test(tag) ||
      /\bas\s*=\s*(?:"(?:script|fetch)"|'(?:script|fetch)')/i.test(tag);
    if (!isScriptPreload) continue;
    const hrefMatch = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(tag);
    const ref = hrefMatch?.[1] ?? hrefMatch?.[2];
    if (ref) addCandidate(ref);
  }

  // Explicit .wasm URLs referenced in inline scripts or attributes
  const wasmRefRe = /(?:"([^"'\s]+\.wasm(?:\?[^"'\s]*)?)"|'([^"'\s]+\.wasm(?:\?[^"'\s]*)?)')/gi;
  while ((m = wasmRefRe.exec(html)) !== null) {
    const ref = m[1] ?? m[2];
    if (ref) addCandidate(ref, "wasm");
  }

  return found;
}

function hasHeaderCaseInsensitive(
  headers: Record<string, string>,
  name: string,
): boolean {
  const target = name.toLowerCase();
  return Object.keys(headers).some((k) => k.toLowerCase() === target);
}

function stripHeadersCaseInsensitive(
  headers: Record<string, string>,
  names: string[],
): Record<string, string> {
  const lowerSet = new Set(names.map((n) => n.toLowerCase()));
  const result: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!lowerSet.has(k.toLowerCase())) {
      result[k] = v;
    }
  }
  return result;
}

function isBlockedOrBadResponse(obs: ProbeObservation): boolean {
  return (
    obs.classification === "forbidden_or_waf" ||
    obs.classification === "challenge" ||
    (obs.status !== null && obs.status >= 400) ||
    Boolean(obs.media?.softBlock) ||
    Boolean(obs.media?.isDecoyPayload)
  );
}

function isCleanOpenResponse(obs: ProbeObservation): boolean {
  return (
    obs.classification === "open" &&
    obs.status !== null &&
    obs.status >= 200 &&
    obs.status < 300 &&
    !obs.media?.softBlock &&
    !obs.media?.isDecoyPayload
  );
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
  fingerprintManifests: boolean;
  trackBundles: boolean;
  headerOverrides?: Record<string, string>;
  stripHeaders?: string[];
  refererVariant?: RefererVariant;
}): Promise<{ observation: ProbeObservation; htmlText?: string }> {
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
    fingerprintManifests,
    trackBundles,
    headerOverrides,
    stripHeaders,
    refererVariant,
  } = params;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const startedAt = performance.now();
  const timestamp = new Date().toISOString();

  let outgoingHeaders: Record<string, string> = { ...profile.headers };
  if (stripHeaders && stripHeaders.length > 0) {
    outgoingHeaders = stripHeadersCaseInsensitive(outgoingHeaders, stripHeaders);
  }
  if (headerOverrides) {
    for (const [k, v] of Object.entries(headerOverrides)) {
      outgoingHeaders = stripHeadersCaseInsensitive(outgoingHeaders, [k]);
      outgoingHeaders[k] = v;
    }
  }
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
      transport: "fetch",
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
    if (refererVariant !== undefined) {
      observation.refererVariant = refererVariant;
    }
    if (inspectMedia) {
      observation.media = inspectMediaBuffer({
        bytes: bodyBytes,
        contentType: headers["content-type"],
        status: response.status,
        url,
      });
    }
    if (fingerprintManifests && classification === "open") {
      const manifestFingerprint = inspectManifestBuffer({
        bytes: bodyBytes,
        contentType: headers["content-type"],
      });
      if (manifestFingerprint) {
        observation.manifestFingerprint = manifestFingerprint;
      }
    }

    let htmlText: string | undefined;
    if (trackBundles && classification === "open") {
      const parsedUrl = new URL(url);
      const directKind = classifyBundleKind(
        parsedUrl.pathname,
        headers["content-type"],
      );
      if (directKind) {
        observation.bundles = [
          {
            path: parsedUrl.pathname,
            kind: directKind,
            sha256: bodySha256,
            byteLength,
            status: response.status,
          },
        ];
      } else {
        const ct = (headers["content-type"] ?? "").toLowerCase();
        if (
          ct.includes("text/html") ||
          bodySnippet.trimStart().startsWith("<")
        ) {
          // Decode up to 256 KiB of HTML for bundle entrypoint discovery only (never persisted)
          const htmlBytes = bodyBytes.subarray(
            0,
            Math.min(byteLength, 256 * 1024),
          );
          htmlText = new TextDecoder("utf-8", { fatal: false }).decode(
            htmlBytes,
          );
        }
      }
    }

    return { observation, htmlText };
  } catch (err: unknown) {
    const durationMs = Math.round(performance.now() - startedAt);
    const classification = classifyResponse(null, {}, "", err);
    const observation: ProbeObservation = {
      phase,
      transport: "fetch",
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
    if (refererVariant !== undefined) {
      observation.refererVariant = refererVariant;
    }
    return { observation };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchBundleHash(params: {
  url: string;
  path: string;
  kind: "js" | "wasm";
  profile: Profile;
  timeoutMs: number;
  cookieJarMode: CookieJarMode;
  cookieJar?: InMemoryCookieJar;
}): Promise<{
  entry: BundleHashEntry;
  classification: ReturnType<typeof classifyResponse>;
}> {
  const { url, path: bundlePath, kind, profile, timeoutMs, cookieJarMode, cookieJar } = params;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const outgoingHeaders: Record<string, string> = { ...profile.headers };
  if (cookieJarMode === "session" && cookieJar) {
    const matched = cookieJar.getCookieHeader(url);
    if (matched.headerValue) {
      outgoingHeaders["Cookie"] = matched.headerValue;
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
    const bodyBytes = new Uint8Array(buffer);
    const sha256 = createHash("sha256").update(bodyBytes).digest("hex");
    const snippetBytes = bodyBytes.subarray(
      0,
      Math.min(bodyBytes.byteLength, BODY_SNIPPET_MAX_BYTES),
    );
    const snippet = new TextDecoder("utf-8", { fatal: false }).decode(
      snippetBytes,
    );
    const headers = pickHeaders(response.headers);
    const classification = classifyResponse(response.status, headers, snippet);

    return {
      entry: {
        path: bundlePath,
        kind,
        sha256,
        byteLength: bodyBytes.byteLength,
        status: response.status,
      },
      classification,
    };
  } catch (err: unknown) {
    const classification = classifyResponse(null, {}, "", err);
    return {
      entry: {
        path: bundlePath,
        kind,
        sha256: "",
        byteLength: 0,
        status: null,
      },
      classification,
    };
  } finally {
    clearTimeout(timer);
  }
}

export interface RunProbeOptions {
  browserAdapter?: BrowserDifferentialAdapter | null;
  detectBrowser?: typeof detectBrowserCapability;
}

const HARD_MAX_BROWSER_ROUTES = 2;

async function navigateWithTimeout(
  adapter: BrowserDifferentialAdapter,
  request: Parameters<BrowserDifferentialAdapter["navigate"]>[0],
  timeoutMs: number,
): Promise<Awaited<ReturnType<BrowserDifferentialAdapter["navigate"]>>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      adapter.navigate(request),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(
            new Error(
              `Browser navigation timed out after ${timeoutMs}ms for ${request.url}`,
            ),
          );
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export async function runProbe(
  config: TargetConfig,
  options?: RunProbeOptions,
): Promise<ProbeObservation[]> {
  const observations: ProbeObservation[] = [];
  const routeEntries = Object.entries(config.routes);
  let requestCount = 0;
  let aborted = false;

  const effectiveJarMode: CookieJarMode =
    config.warmLandingFirst || config.compareColdVsWarm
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

  const allowedOrigins = getAllowedOrigins(config);
  const htmlCandidates: Array<{
    observation: ProbeObservation;
    profile: Profile;
    cookieJarMode: CookieJarMode;
    cookieJar?: InMemoryCookieJar;
    refs: Array<{ url: string; path: string; kind: "js" | "wasm" }>;
  }> = [];

  const shouldAbortClassification = (
    classification: ProbeObservation["classification"],
  ): boolean => {
    if (classification === "challenge" && config.caps.abortOnChallenge) {
      return true;
    }
    if (classification === "rate_limit" && config.caps.abortOnRateLimit) {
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
    headerOverrides?: Record<string, string>;
    stripHeaders?: string[];
    refererVariant?: RefererVariant;
  }): Promise<{ cont: boolean; observation?: ProbeObservation }> => {
    if (aborted || requestCount >= config.caps.maxRequests) {
      return { cont: false };
    }
    requestCount += 1;
    const { url, hostKey } = resolveRouteTarget(
      params.routeName,
      params.routeDef,
      config,
    );
    const { observation: obs, htmlText } = await executeSingleRequest({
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
      fingerprintManifests: config.fingerprintManifests ?? true,
      trackBundles: config.trackBundles ?? false,
      headerOverrides: params.headerOverrides,
      stripHeaders: params.stripHeaders,
      refererVariant: params.refererVariant,
    });
    observations.push(obs);

    if (
      config.trackBundles &&
      params.phase === "matrix" &&
      htmlText !== undefined
    ) {
      const refs = extractBundleReferencesFromHtml(
        htmlText,
        url,
        allowedOrigins,
      );
      if (refs.length > 0) {
        htmlCandidates.push({
          observation: obs,
          profile: params.profile,
          cookieJarMode: params.cookieJarMode,
          cookieJar: params.cookieJar,
          refs,
        });
      }
    }

    if (shouldAbortClassification(obs.classification)) {
      aborted = true;
      return { cont: false, observation: obs };
    }
    return { cont: true, observation: obs };
  };

  let lastProfileJar: InMemoryCookieJar | undefined;

  // Phase 1: Matrix pass across profiles x routes
  for (const profile of config.profiles) {
    if (aborted || requestCount >= config.caps.maxRequests) {
      break;
    }

    if (effectiveJarMode === "stateless") {
      for (const [routeName, routeDef] of routeEntries) {
        const { cont } = await runSingle({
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
        const { cont } = await runSingle({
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
    const { cont: landingCont } = await runSingle({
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
      const { cont } = await runSingle({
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

  // Phase 1b (Opt-In): Referer / Origin sensitivity check
  const refererPairs: Array<{
    noRef: ProbeObservation;
    withRef: ProbeObservation;
  }> = [];

  if (
    config.checkRefererSensitivity &&
    !aborted &&
    requestCount < config.caps.maxRequests &&
    routeEntries.length > 0
  ) {
    const testProfile = config.profiles[config.profiles.length - 1];
    const landingUrl = resolveRouteTarget(
      landingRouteName,
      config.routes[landingRouteName],
      config,
    ).url;
    const landingOrigin = new URL(landingUrl).origin;
    const profileHasReferer = hasHeaderCaseInsensitive(
      testProfile.headers,
      "referer",
    );

    const candidateRouteNames =
      config.refererRoutes && config.refererRoutes.length > 0
        ? config.refererRoutes.filter((r) => config.routes[r] !== undefined)
        : routeEntries.length > 1
          ? routeEntries
              .map(([name]) => name)
              .filter((name) => name !== landingRouteName)
          : routeEntries.map(([name]) => name);

    const jarForSensitivity =
      effectiveJarMode === "session" ? lastProfileJar : undefined;
    const stageForSensitivity: SessionStage =
      effectiveJarMode === "session" ? "warm" : "cold";

    for (const routeName of candidateRouteNames) {
      if (aborted || requestCount >= config.caps.maxRequests) {
        break;
      }
      const routeDef = config.routes[routeName];
      const existingMatrixObs =
        observations.find(
          (o) =>
            o.phase === "matrix" &&
            o.profile === testProfile.name &&
            o.route === routeName &&
            o.sessionStage === stageForSensitivity,
        ) ??
        observations.find(
          (o) =>
            o.phase === "matrix" &&
            o.profile === testProfile.name &&
            o.route === routeName,
        );

      let noRefObs: ProbeObservation | undefined;
      let withRefObs: ProbeObservation | undefined;

      if (existingMatrixObs && !profileHasReferer) {
        noRefObs = existingMatrixObs;
        const { observation } = await runSingle({
          phase: "sensitivity",
          profile: testProfile,
          routeName,
          routeDef,
          cookieJarMode: effectiveJarMode,
          sessionStage: stageForSensitivity,
          cookieJar: jarForSensitivity,
          headerOverrides: {
            Referer: landingUrl,
            Origin: landingOrigin,
          },
          refererVariant: "origin",
        });
        withRefObs = observation;
      } else if (existingMatrixObs && profileHasReferer) {
        withRefObs = existingMatrixObs;
        const { observation } = await runSingle({
          phase: "sensitivity",
          profile: testProfile,
          routeName,
          routeDef,
          cookieJarMode: effectiveJarMode,
          sessionStage: stageForSensitivity,
          cookieJar: jarForSensitivity,
          stripHeaders: ["Referer", "Origin"],
          refererVariant: "stripped",
        });
        noRefObs = observation;
      } else {
        const strippedRes = await runSingle({
          phase: "sensitivity",
          profile: testProfile,
          routeName,
          routeDef,
          cookieJarMode: effectiveJarMode,
          sessionStage: stageForSensitivity,
          cookieJar: jarForSensitivity,
          stripHeaders: ["Referer", "Origin"],
          refererVariant: "stripped",
        });
        noRefObs = strippedRes.observation;
        if (strippedRes.cont) {
          const originRes = await runSingle({
            phase: "sensitivity",
            profile: testProfile,
            routeName,
            routeDef,
            cookieJarMode: effectiveJarMode,
            sessionStage: stageForSensitivity,
            cookieJar: jarForSensitivity,
            headerOverrides: {
              Referer: landingUrl,
              Origin: landingOrigin,
            },
            refererVariant: "origin",
          });
          withRefObs = originRes.observation;
        }
      }

      if (noRefObs && withRefObs) {
        refererPairs.push({ noRef: noRefObs, withRef: withRefObs });
      }
    }
  }

  // Phase 1c (Opt-In): JS / WASM Bundle Hash Tracking
  if (
    config.trackBundles &&
    !aborted &&
    requestCount < config.caps.maxRequests &&
    htmlCandidates.length > 0
  ) {
    const maxBundles = config.maxBundlesPerRun ?? 5;
    let fetchedBundles = 0;
    const bundleCache = new Map<string, BundleHashEntry>();

    for (const candidate of htmlCandidates) {
      if (
        aborted ||
        requestCount >= config.caps.maxRequests ||
        fetchedBundles >= maxBundles
      ) {
        break;
      }
      const entries: BundleHashEntry[] = [];
      for (const ref of candidate.refs) {
        const cached = bundleCache.get(ref.path);
        if (cached) {
          entries.push(cached);
          continue;
        }
        if (
          aborted ||
          requestCount >= config.caps.maxRequests ||
          fetchedBundles >= maxBundles
        ) {
          break;
        }
        requestCount += 1;
        fetchedBundles += 1;
        const { entry, classification } = await fetchBundleHash({
          url: ref.url,
          path: ref.path,
          kind: ref.kind,
          profile: candidate.profile,
          timeoutMs: config.caps.timeoutMs,
          cookieJarMode: candidate.cookieJarMode,
          cookieJar: candidate.cookieJar,
        });
        bundleCache.set(ref.path, entry);
        entries.push(entry);

        if (shouldAbortClassification(classification)) {
          aborted = true;
          break;
        }
      }
      if (entries.length > 0) {
        candidate.observation.bundles = entries;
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

        const { cont } = await runSingle({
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

  // Phase 3 (Opt-In): Capped Fetch-vs.-Browser Differential Pass
  const browserCfg = config.browserCheck;
  if (browserCfg?.enabled) {
    const recordDiagnostic = (message: string) => {
      if (observations.length > 0) {
        observations[0].browserCheckDiagnostic = message;
      }
    };

    if (aborted || requestCount >= config.caps.maxRequests) {
      recordDiagnostic(
        `Browser differential check skipped: HTTP probe ${aborted ? "aborted on safety stop" : "reached caps.maxRequests"}.`,
      );
    } else {
      let adapter: BrowserDifferentialAdapter | null = null;
      const effectiveTimeoutMs = Math.min(
        browserCfg.timeoutMs ?? 15000,
        config.caps.timeoutMs,
      );

      if (options?.browserAdapter !== undefined) {
        adapter = options.browserAdapter;
        if (!adapter) {
          recordDiagnostic(
            `Browser differential check skipped (provider=${browserCfg.provider}): no browser adapter available.`,
          );
        }
      } else {
        const detector = options?.detectBrowser ?? detectBrowserCapability;
        const capability = await detector({
          provider: browserCfg.provider,
          cdpEndpoint: browserCfg.cdpEndpoint,
        });
        if (!capability.available) {
          recordDiagnostic(
            `Browser differential check skipped (provider=${browserCfg.provider}): ${capability.reason}`,
          );
        } else {
          try {
            adapter = await createBrowserAdapter(capability, {
              cdpEndpoint: browserCfg.cdpEndpoint,
              timeoutMs: effectiveTimeoutMs,
            });
            if (!adapter) {
              recordDiagnostic(
                `Browser differential check skipped (provider=${capability.provider}): adapter initialization returned null.`,
              );
            }
          } catch (err: unknown) {
            recordDiagnostic(
              `Browser differential check skipped (provider=${capability.provider}): ${formatError(err)}`,
            );
          }
        }
      }

      if (adapter) {
        const maxBrowserRoutes = Math.max(
          1,
          Math.min(
            browserCfg.maxRoutes ?? HARD_MAX_BROWSER_ROUTES,
            HARD_MAX_BROWSER_ROUTES,
          ),
        );
        const requestedRoutes =
          browserCfg.routes && browserCfg.routes.length > 0
            ? browserCfg.routes.filter((r) => config.routes[r] !== undefined)
            : routeEntries.map(([name]) => name);
        const targetRoutes = requestedRoutes.slice(0, maxBrowserRoutes);
        const browserProfile = config.profiles[config.profiles.length - 1];

        try {
          for (const routeName of targetRoutes) {
            if (aborted || requestCount >= config.caps.maxRequests) {
              break;
            }
            const routeDef = config.routes[routeName];
            const { url, hostKey } = resolveRouteTarget(
              routeName,
              routeDef,
              config,
            );
            requestCount += 1;

            const timestamp = new Date().toISOString();
            const startedAt = performance.now();
            let browserObs: ProbeObservation;

            try {
              const nav = await navigateWithTimeout(
                adapter,
                {
                  url,
                  route: routeName,
                  profile: browserProfile.name,
                  headers: { ...browserProfile.headers },
                  timeoutMs: effectiveTimeoutMs,
                },
                effectiveTimeoutMs,
              );

              const headers = pickRecordHeaders(nav.headers ?? {});
              const cookies = sanitizeCookieMetadata(
                (nav.cookies ?? []) as Array<
                  Partial<CookieMetadata> & Record<string, unknown>
                >,
              );
              const classification = classifyResponse(
                nav.status,
                headers,
                nav.bodySnippet ?? "",
                nav.error,
              );
              const location = headers["location"];
              const finalOrRedirectLocation =
                nav.finalUrl ??
                (location ? resolveLocationUrl(url, location) : url);

              browserObs = {
                phase: "browser",
                transport: "browser",
                requestIndex: requestCount,
                profile: browserProfile.name,
                route: routeName,
                hostKey,
                url,
                timestamp,
                cookieJarMode: effectiveJarMode,
                sessionStage: "cold",
                status: nav.status,
                classification,
                durationMs:
                  typeof nav.durationMs === "number"
                    ? nav.durationMs
                    : Math.round(performance.now() - startedAt),
                byteLength: nav.byteLength,
                bytes: nav.byteLength,
                bodySha256: nav.bodySha256,
                finalOrRedirectLocation,
                cookies,
                headers,
              };

              if (location !== undefined) {
                browserObs.location = location;
              }
              if (nav.error) {
                browserObs.error = nav.error;
              }
              if ((config.inspectMedia ?? true) && nav.bodyBytes) {
                browserObs.media = inspectMediaBuffer({
                  bytes: nav.bodyBytes,
                  contentType: headers["content-type"],
                  status: nav.status ?? 0,
                  url: finalOrRedirectLocation,
                });
              }
            } catch (err: unknown) {
              const durationMs = Math.round(performance.now() - startedAt);
              browserObs = {
                phase: "browser",
                transport: "browser",
                requestIndex: requestCount,
                profile: browserProfile.name,
                route: routeName,
                hostKey,
                url,
                timestamp,
                cookieJarMode: effectiveJarMode,
                sessionStage: "cold",
                status: null,
                classification: classifyResponse(null, {}, "", err),
                durationMs,
                byteLength: 0,
                bytes: 0,
                bodySha256: null,
                cookies: [],
                headers: {},
                error: formatError(err),
              };
            }

            const fetchObs =
              observations.find(
                (o) =>
                  o.transport !== "browser" &&
                  o.phase === "matrix" &&
                  o.profile === browserProfile.name &&
                  o.route === routeName,
              ) ??
              observations.find(
                (o) => o.transport !== "browser" && o.route === routeName,
              );

            browserObs.browserDiff = computeBrowserDifferentialSummary({
              provider: adapter.provider,
              fetchObs,
              browserObs,
            });

            observations.push(browserObs);

            if (shouldAbortClassification(browserObs.classification)) {
              aborted = true;
              break;
            }
          }
        } finally {
          try {
            await adapter.close();
          } catch {
            // ignore close errors so probe results are preserved
          }
        }
      }
    }
  }

  // Annotate refererSensitive flags after media analysis so soft-block/decoy differences are caught
  for (const { noRef, withRef } of refererPairs) {
    const sensitive =
      (isBlockedOrBadResponse(noRef) && isCleanOpenResponse(withRef)) ||
      (isCleanOpenResponse(noRef) && isBlockedOrBadResponse(withRef));
    if (sensitive) {
      noRef.refererSensitive = true;
      withRef.refererSensitive = true;
    }
  }

  // Annotate coldJarBlocked flags when cold-vs-warm comparison detects cold-only blocking
  const matrixByProfileRoute = new Map<string, ProbeObservation[]>();
  for (const obs of observations) {
    if (obs.phase !== "matrix") continue;
    const key = `${obs.profile}|${obs.route}`;
    const list = matrixByProfileRoute.get(key) ?? [];
    list.push(obs);
    matrixByProfileRoute.set(key, list);
  }
  for (const group of matrixByProfileRoute.values()) {
    const coldObsList = group.filter((o) => o.sessionStage === "cold");
    const warmOpen = group.some(
      (o) => o.sessionStage === "warm" && isCleanOpenResponse(o),
    );
    if (warmOpen) {
      for (const coldObs of coldObsList) {
        if (isBlockedOrBadResponse(coldObs)) {
          coldObs.coldJarBlocked = true;
        }
      }
    }
  }

  return observations;
}

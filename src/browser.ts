import { createHash } from "node:crypto";
import { access } from "node:fs/promises";
import type {
  BrowserCheckProvider,
  BrowserDifferentialSummary,
  CookieMetadata,
  ProbeObservation,
} from "./types.js";

export interface BrowserCapability {
  available: boolean;
  provider: "playwright" | "cdp" | "none";
  reason: string;
}

export interface BrowserNavigationRequest {
  url: string;
  route: string;
  profile: string;
  headers: Record<string, string>;
  timeoutMs: number;
}

export interface BrowserNavigationResult {
  status: number | null;
  finalUrl: string | null;
  headers: Record<string, string>;
  bodySnippet: string;
  bodyBytes?: Uint8Array;
  byteLength: number;
  bodySha256: string | null;
  /**
   * Structured cookie metadata ONLY (name, domain, path, flags).
   * Raw cookie values MUST NEVER be returned or persisted.
   */
  cookies: CookieMetadata[];
  durationMs: number;
  error?: string;
}

export interface BrowserDifferentialAdapter {
  readonly provider: "playwright" | "cdp" | "mock";
  navigate(request: BrowserNavigationRequest): Promise<BrowserNavigationResult>;
  close(): Promise<void>;
}

const BODY_SNIPPET_MAX_BYTES = 4096;

interface PlaywrightCookieLike {
  name?: unknown;
  domain?: unknown;
  path?: unknown;
  httpOnly?: unknown;
  secure?: unknown;
  sameSite?: unknown;
}

interface PlaywrightResponseLike {
  status(): number;
  headers(): Record<string, string>;
  body(): Promise<Buffer>;
}

interface PlaywrightPageLike {
  setExtraHTTPHeaders(headers: Record<string, string>): Promise<void>;
  goto(
    url: string,
    options?: { waitUntil?: string; timeout?: number },
  ): Promise<PlaywrightResponseLike | null>;
  url(): string;
  content(): Promise<string>;
  close(): Promise<void>;
}

interface PlaywrightContextLike {
  newPage(): Promise<PlaywrightPageLike>;
  cookies(urls?: string | string[]): Promise<PlaywrightCookieLike[]>;
  close(): Promise<void>;
}

interface PlaywrightBrowserLike {
  newContext(options?: {
    userAgent?: string;
    extraHTTPHeaders?: Record<string, string>;
  }): Promise<PlaywrightContextLike>;
  close(): Promise<void>;
}

interface PlaywrightModuleLike {
  chromium?: {
    launch?: (options?: {
      headless?: boolean;
      timeout?: number;
    }) => Promise<PlaywrightBrowserLike>;
    connectOverCDP?: (
      endpointURL: string,
      options?: { timeout?: number },
    ) => Promise<PlaywrightBrowserLike>;
    executablePath?: () => string;
  };
}

/**
 * Strips any unexpected fields (including raw cookie values) so only
 * safe CookieMetadata properties are ever retained.
 */
export function sanitizeCookieMetadata(
  cookies: ReadonlyArray<Partial<CookieMetadata> & Record<string, unknown>>,
): CookieMetadata[] {
  const sanitized: CookieMetadata[] = [];
  for (const raw of cookies) {
    if (!raw || typeof raw.name !== "string" || raw.name.trim().length === 0) {
      continue;
    }
    const entry: CookieMetadata = { name: raw.name.trim() };
    if (typeof raw.domain === "string" && raw.domain.trim().length > 0) {
      entry.domain = raw.domain.trim();
    }
    if (typeof raw.path === "string" && raw.path.trim().length > 0) {
      entry.path = raw.path.trim();
    }
    if (raw.httpOnly === true) {
      entry.httpOnly = true;
    }
    if (raw.secure === true) {
      entry.secure = true;
    }
    if (typeof raw.sameSite === "string" && raw.sameSite.trim().length > 0) {
      entry.sameSite = raw.sameSite.trim();
    }
    sanitized.push(entry);
  }
  return sanitized;
}

async function tryImportOptionalModule(
  moduleName: string,
): Promise<unknown | null> {
  try {
    // Dynamic string variable prevents TypeScript from requiring the optional package at compile time.
    return await import(moduleName);
  } catch {
    return null;
  }
}

async function loadPlaywrightModule(): Promise<PlaywrightModuleLike | null> {
  const mod =
    (await tryImportOptionalModule("playwright")) ??
    (await tryImportOptionalModule("playwright-core"));
  if (!mod || typeof mod !== "object") {
    return null;
  }
  return mod as PlaywrightModuleLike;
}

async function isPlaywrightBinaryInstalled(
  pw: PlaywrightModuleLike,
): Promise<boolean> {
  const execPathFn = pw.chromium?.executablePath;
  if (typeof execPathFn !== "function") {
    return false;
  }
  try {
    const execPath = execPathFn();
    if (!execPath || typeof execPath !== "string") {
      return false;
    }
    await access(execPath);
    return true;
  } catch {
    return false;
  }
}

function resolveCdpEndpoint(explicitEndpoint?: string): string | undefined {
  const candidate = explicitEndpoint ?? process.env["WEB_PROBE_CDP_URL"];
  if (!candidate || candidate.trim().length === 0) {
    return undefined;
  }
  try {
    const parsed = new URL(candidate.trim());
    if (
      parsed.protocol === "http:" ||
      parsed.protocol === "https:" ||
      parsed.protocol === "ws:" ||
      parsed.protocol === "wss:"
    ) {
      return parsed.toString();
    }
  } catch {
    return undefined;
  }
  return undefined;
}

/**
 * Capability-gated runtime probe for optional browser / CDP differential checks.
 * Never throws and never performs live network requests.
 */
export async function detectBrowserCapability(options?: {
  provider?: BrowserCheckProvider;
  cdpEndpoint?: string;
}): Promise<BrowserCapability> {
  const provider = options?.provider ?? "auto";
  const cdpEndpoint = resolveCdpEndpoint(options?.cdpEndpoint);

  try {
    const pw = await loadPlaywrightModule();

    if (provider === "playwright" || provider === "auto") {
      if (pw && typeof pw.chromium?.launch === "function") {
        const hasBinary = await isPlaywrightBinaryInstalled(pw);
        if (hasBinary) {
          return {
            available: true,
            provider: "playwright",
            reason: "Playwright Chromium runtime detected.",
          };
        }
        if (provider === "playwright") {
          return {
            available: false,
            provider: "none",
            reason:
              "Playwright module is installed, but no Chromium browser binary was found.",
          };
        }
      } else if (provider === "playwright") {
        return {
          available: false,
          provider: "none",
          reason:
            "Optional 'playwright' package is not installed; skipping browser differential check.",
        };
      }
    }

    if (provider === "cdp" || provider === "auto") {
      if (!cdpEndpoint) {
        return {
          available: false,
          provider: "none",
          reason:
            provider === "cdp"
              ? "No valid CDP endpoint configured (set browserCheck.cdpEndpoint or WEB_PROBE_CDP_URL)."
              : "No Playwright runtime installed and no CDP endpoint configured.",
        };
      }
      if (pw && typeof pw.chromium?.connectOverCDP === "function") {
        return {
          available: true,
          provider: "cdp",
          reason: "Playwright CDP client detected with configured CDP endpoint.",
        };
      }
      return {
        available: false,
        provider: "none",
        reason:
          "CDP endpoint is configured, but no Playwright CDP client module is installed.",
      };
    }

    return {
      available: false,
      provider: "none",
      reason: "No supported browser runtime detected.",
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      available: false,
      provider: "none",
      reason: `Browser capability check failed safely: ${message}`,
    };
  }
}

class PlaywrightBrowserAdapter implements BrowserDifferentialAdapter {
  readonly provider: "playwright" | "cdp";
  private readonly browser: PlaywrightBrowserLike;
  private readonly ownsBrowser: boolean;

  constructor(
    provider: "playwright" | "cdp",
    browser: PlaywrightBrowserLike,
    ownsBrowser: boolean,
  ) {
    this.provider = provider;
    this.browser = browser;
    this.ownsBrowser = ownsBrowser;
  }

  async navigate(
    request: BrowserNavigationRequest,
  ): Promise<BrowserNavigationResult> {
    const startedAt = performance.now();
    let userAgent: string | undefined;
    const extraHTTPHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(request.headers)) {
      if (k.toLowerCase() === "user-agent") {
        userAgent = v;
      } else if (k.toLowerCase() !== "cookie") {
        extraHTTPHeaders[k] = v;
      }
    }

    const context = await this.browser.newContext({
      userAgent,
      extraHTTPHeaders,
    });

    try {
      const page = await context.newPage();
      try {
        const response = await page.goto(request.url, {
          waitUntil: "domcontentloaded",
          timeout: request.timeoutMs,
        });

        const status = response ? response.status() : null;
        const headers = response ? response.headers() : {};
        const finalUrl = page.url() || request.url;

        let bodyBytes: Uint8Array;
        try {
          if (response) {
            const buf = await response.body();
            bodyBytes = new Uint8Array(buf);
          } else {
            bodyBytes = new TextEncoder().encode(await page.content());
          }
        } catch {
          bodyBytes = new TextEncoder().encode(await page.content());
        }

        const byteLength = bodyBytes.byteLength;
        const bodySha256 = createHash("sha256").update(bodyBytes).digest("hex");
        const snippetBytes = bodyBytes.subarray(
          0,
          Math.min(byteLength, BODY_SNIPPET_MAX_BYTES),
        );
        const bodySnippet = new TextDecoder("utf-8", { fatal: false }).decode(
          snippetBytes,
        );

        const rawCookies = await context.cookies([request.url, finalUrl]);
        const cookies = sanitizeCookieMetadata(
          rawCookies as Array<Record<string, unknown>>,
        );
        const durationMs = Math.round(performance.now() - startedAt);

        return {
          status,
          finalUrl,
          headers,
          bodySnippet,
          bodyBytes,
          byteLength,
          bodySha256,
          cookies,
          durationMs,
        };
      } finally {
        await page.close();
      }
    } catch (err: unknown) {
      const durationMs = Math.round(performance.now() - startedAt);
      const message = err instanceof Error ? err.message : String(err);
      return {
        status: null,
        finalUrl: null,
        headers: {},
        bodySnippet: "",
        byteLength: 0,
        bodySha256: null,
        cookies: [],
        durationMs,
        error: message,
      };
    } finally {
      await context.close();
    }
  }

  async close(): Promise<void> {
    if (this.ownsBrowser) {
      await this.browser.close();
    }
  }
}

export async function createBrowserAdapter(
  capability: BrowserCapability,
  options?: { cdpEndpoint?: string; timeoutMs?: number },
): Promise<BrowserDifferentialAdapter | null> {
  if (!capability.available || capability.provider === "none") {
    return null;
  }

  const pw = await loadPlaywrightModule();
  if (!pw?.chromium) {
    return null;
  }

  if (
    capability.provider === "playwright" &&
    typeof pw.chromium.launch === "function"
  ) {
    const browser = await pw.chromium.launch({
      headless: true,
      timeout: options?.timeoutMs,
    });
    return new PlaywrightBrowserAdapter("playwright", browser, true);
  }

  if (
    capability.provider === "cdp" &&
    typeof pw.chromium.connectOverCDP === "function"
  ) {
    const endpoint = resolveCdpEndpoint(options?.cdpEndpoint);
    if (!endpoint) return null;
    const browser = await pw.chromium.connectOverCDP(endpoint, {
      timeout: options?.timeoutMs,
    });
    return new PlaywrightBrowserAdapter("cdp", browser, false);
  }

  return null;
}

function getCookieNames(obs?: ProbeObservation): Set<string> {
  const names = new Set<string>();
  for (const cookie of obs?.cookies ?? []) {
    if (cookie.name) {
      names.add(cookie.name);
    }
  }
  return names;
}

function isSoftBlocked(obs?: ProbeObservation): boolean {
  return Boolean(obs?.media?.softBlock || obs?.media?.isDecoyPayload);
}

/**
 * Computes a compact fetch-vs.-browser differential summary without persisting
 * any raw cookie values, tokens, or response bodies.
 */
export function computeBrowserDifferentialSummary(params: {
  provider: "playwright" | "cdp" | "mock";
  fetchObs?: ProbeObservation;
  browserObs: ProbeObservation;
}): BrowserDifferentialSummary {
  const { provider, fetchObs, browserObs } = params;

  const fetchStatus = fetchObs ? fetchObs.status : null;
  const browserStatus = browserObs.status;
  const statusDelta = fetchObs ? fetchStatus !== browserStatus : false;

  const fetchFinalUrl = fetchObs
    ? (fetchObs.finalOrRedirectLocation ?? fetchObs.url)
    : null;
  const browserFinalUrl =
    browserObs.finalOrRedirectLocation ?? browserObs.url ?? null;
  const redirectDelta = fetchObs ? fetchFinalUrl !== browserFinalUrl : false;

  const fetchClassification = fetchObs ? fetchObs.classification : null;
  const browserClassification = browserObs.classification;
  const challengeDiscrepancy = fetchObs
    ? (fetchClassification === "challenge") !==
      (browserClassification === "challenge")
    : false;

  const softBlockDiscrepancy = fetchObs
    ? isSoftBlocked(fetchObs) !== isSoftBlocked(browserObs)
    : false;

  const fetchCookieNames = getCookieNames(fetchObs);
  const browserCookieNames = getCookieNames(browserObs);
  const cookieNamesAddedInBrowser = [...browserCookieNames]
    .filter((name) => !fetchCookieNames.has(name))
    .sort();
  const cookieNamesMissingInBrowser = [...fetchCookieNames]
    .filter((name) => !browserCookieNames.has(name))
    .sort();

  const hasMismatch =
    statusDelta ||
    redirectDelta ||
    challengeDiscrepancy ||
    softBlockDiscrepancy ||
    cookieNamesAddedInBrowser.length > 0 ||
    cookieNamesMissingInBrowser.length > 0;

  const summary: BrowserDifferentialSummary = {
    provider,
    fetchStatus,
    browserStatus,
    statusDelta,
    fetchFinalUrl,
    browserFinalUrl,
    redirectDelta,
    fetchClassification,
    browserClassification,
    challengeDiscrepancy,
    softBlockDiscrepancy,
    cookieNamesAddedInBrowser,
    cookieNamesMissingInBrowser,
    hasMismatch,
  };

  if (fetchObs) {
    summary.comparedAgainstRequestIndex = fetchObs.requestIndex;
  }

  return summary;
}

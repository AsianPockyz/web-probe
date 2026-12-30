import { z } from "zod";

export const RUNNER_HINTS_SCHEMA_VERSION = "1.2.0" as const;

export const SUPPORTED_RUNNER_HINTS_SCHEMA_VERSIONS = [
  "1.0.0",
  "1.1.0",
  "1.2.0",
] as const;

export type SupportedRunnerHintsSchemaVersion =
  (typeof SUPPORTED_RUNNER_HINTS_SCHEMA_VERSIONS)[number];

export const ProfileSchema = z.object({
  name: z.string().min(1),
  headers: z.record(z.string(), z.string()).default({}),
});

export const PacingStepSchema = z.object({
  delayMs: z.number().int().min(0),
  count: z.number().int().min(1),
});

export const RouteTargetSchema = z.union([
  z.string().min(1),
  z.object({
    path: z.string().min(1),
    host: z.string().min(1).optional(),
  }),
]);

export const CookieJarModeSchema = z.enum(["stateless", "session"]);

export const BrowserCheckProviderSchema = z.enum([
  "auto",
  "playwright",
  "cdp",
]);

export const BrowserCheckConfigSchema = z.object({
  enabled: z.boolean().default(false),
  maxRoutes: z.number().int().min(1).max(2).default(2),
  timeoutMs: z.number().int().min(100).default(15000),
  provider: BrowserCheckProviderSchema.default("auto"),
  routes: z.array(z.string().min(1)).optional(),
  cdpEndpoint: z.string().url().optional(),
});

export const TargetConfigSchema = z.object({
  id: z
    .string()
    .min(1)
    .regex(
      /^[a-zA-Z0-9._-]+$/,
      "id must only contain letters, numbers, dots, underscores, or hyphens",
    ),
  baseUrl: z.string().url(),
  hosts: z.record(z.string().min(1), z.string().url()).optional(),
  hostOverrides: z.record(z.string().min(1), z.string().min(1)).optional(),
  networkLabel: z.string().min(1),
  cookieJarMode: CookieJarModeSchema.default("stateless"),
  warmLandingFirst: z.boolean().default(false),
  landingRoute: z.string().min(1).optional(),
  compareColdVsWarm: z.boolean().default(false),
  inspectMedia: z.boolean().default(true),
  fingerprintManifests: z.boolean().default(true),
  checkRefererSensitivity: z.boolean().default(false),
  refererRoutes: z.array(z.string().min(1)).optional(),
  trackBundles: z.boolean().default(false),
  maxBundlesPerRun: z.number().int().min(1).max(20).default(5),
  browserCheck: BrowserCheckConfigSchema.default({
    enabled: false,
    maxRoutes: 2,
    timeoutMs: 15000,
    provider: "auto",
  }),
  caps: z.object({
    maxRequests: z.number().int().min(1),
    timeoutMs: z.number().int().min(100),
    abortOnChallenge: z.boolean().default(true),
    abortOnRateLimit: z.boolean().default(true),
  }),
  routes: z
    .record(z.string().min(1), RouteTargetSchema)
    .refine((routes) => Object.keys(routes).length > 0, {
      message: "routes must contain at least one route",
    }),
  profiles: z.array(ProfileSchema).min(1),
  pacingLadder: z.array(PacingStepSchema).default([]),
});

export type Profile = z.infer<typeof ProfileSchema>;
export type PacingStep = z.infer<typeof PacingStepSchema>;
export type RouteTarget = z.infer<typeof RouteTargetSchema>;
export type CookieJarMode = z.infer<typeof CookieJarModeSchema>;
export type BrowserCheckProvider = z.infer<typeof BrowserCheckProviderSchema>;
export type BrowserCheckConfig = z.infer<typeof BrowserCheckConfigSchema>;
export type TargetConfig = z.infer<typeof TargetConfigSchema>;

export type BlockClassification =
  | "open"
  | "challenge"
  | "rate_limit"
  | "forbidden_or_waf"
  | "server_error"
  | "unreachable";

export type ProbePhase = "matrix" | "pacing" | "sensitivity" | "browser";

export type ProbeTransport = "fetch" | "browser";

export type SessionStage = "cold" | "landing" | "warm";

/**
 * Compact fetch-vs.-browser differential summary for a single route.
 * Only cookie names (never raw cookie values, tokens, or secrets) are recorded.
 */
export interface BrowserDifferentialSummary {
  provider: "playwright" | "cdp" | "mock";
  comparedAgainstRequestIndex?: number;
  fetchStatus: number | null;
  browserStatus: number | null;
  statusDelta: boolean;
  fetchFinalUrl: string | null;
  browserFinalUrl: string | null;
  redirectDelta: boolean;
  fetchClassification: BlockClassification | null;
  browserClassification: BlockClassification;
  challengeDiscrepancy: boolean;
  softBlockDiscrepancy: boolean;
  cookieNamesAddedInBrowser: string[];
  cookieNamesMissingInBrowser: string[];
  hasMismatch: boolean;
}

export type RefererVariant = "stripped" | "origin";

export type ManifestEnvelopeShape = "object" | "array" | "primitive" | "null";

export interface ManifestArrayShape {
  path: string;
  length: number;
  itemTypes: string[];
  itemKeys: string[];
}

/**
 * Structural shape metadata for JSON catalog/chapter/page manifests.
 * Raw response payloads and sensitive tokens are NEVER stored here.
 */
export interface ManifestFingerprint {
  envelopeShape: ManifestEnvelopeShape;
  topLevelKeys: string[];
  nestedKeyPaths: string[];
  arrays: ManifestArrayShape[];
  structuralHash: string;
}

/**
 * Compact hash metadata for referenced JS/WASM entrypoint bundles.
 * Only URL pathname, byte length, and sha256 are recorded; bundle contents are never archived.
 */
export interface BundleHashEntry {
  path: string;
  kind: "js" | "wasm";
  sha256: string;
  byteLength: number;
  status: number | null;
}

/**
 * Structured Set-Cookie metadata ONLY.
 * Raw cookie values, tokens, and secrets must NEVER be stored here.
 */
export interface CookieMetadata {
  name: string;
  domain?: string;
  path?: string;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: string;
}

export type DetectedMediaFormat =
  | "png"
  | "jpeg"
  | "webp"
  | "gif"
  | "avif"
  | "html"
  | "json"
  | "text"
  | "empty"
  | "unknown";

/**
 * Compact HTTP-body media & integrity summary derived from magic bytes,
 * headers, and cross-observation run heuristics.
 * Note: `scrambleOrTileRisk` is a heuristic signal only, NOT proof of DRM.
 */
export interface MediaIntegrity {
  detectedFormat: DetectedMediaFormat;
  declaredContentType?: string;
  contentMismatch: boolean;
  isDecoyPayload: boolean;
  width?: number;
  height?: number;
  aspectRatio?: number;
  softBlock?: boolean;
  softBlockReasons?: string[];
  scrambleOrTileRisk?: boolean;
  scrambleOrTileReasons?: string[];
}

export interface ProbeObservation {
  phase: ProbePhase;
  transport?: ProbeTransport;
  requestIndex: number;
  profile: string;
  route: string;
  hostKey?: string;
  url: string;
  timestamp: string;
  delayBeforeMs?: number;
  cookieJarMode?: CookieJarMode;
  sessionStage?: SessionStage;
  sentCookieNames?: string[];
  status: number | null;
  classification: BlockClassification;
  durationMs: number;
  byteLength: number;
  bytes: number;
  bodySha256: string | null;
  location?: string;
  finalOrRedirectLocation?: string;
  cookies: CookieMetadata[];
  headers: Record<string, string>;
  media?: MediaIntegrity;
  manifestFingerprint?: ManifestFingerprint;
  refererVariant?: RefererVariant;
  refererSensitive?: boolean;
  coldJarBlocked?: boolean;
  bundles?: BundleHashEntry[];
  browserDiff?: BrowserDifferentialSummary;
  browserCheckDiagnostic?: string;
  error?: string;
}

export const ApiFingerprintSummaryEntrySchema = z.object({
  envelopeShape: z.enum(["object", "array", "primitive", "null"]),
  structuralHash: z.string().min(1),
  topLevelKeys: z.array(z.string()),
});

export type ApiFingerprintSummaryEntry = z.infer<
  typeof ApiFingerprintSummaryEntrySchema
>;

export const RunnerHintsSchema = z.object({
  schemaVersion: z.enum(SUPPORTED_RUNNER_HINTS_SCHEMA_VERSIONS),
  targetId: z.string().min(1),
  generatedAt: z.string().datetime({ offset: true }),
  needsWebviewOrSession: z.boolean(),
  requiresBrowserHeaders: z.boolean(),
  rateLimited: z.boolean(),
  suggestedMinDelayMs: z.number().int().min(0),
  requiresSessionWarmup: z.boolean().optional(),
  observedCookieNames: z.array(z.string().min(1)).optional(),
  observedCookieDomains: z.array(z.string().min(1)).optional(),
  redirectedRoutes: z.array(z.string().min(1)).optional(),
  softBlockRoutes: z.array(z.string().min(1)).optional(),
  scrambleOrTileRiskRoutes: z.array(z.string().min(1)).optional(),
  mediaIntegrityIssues: z.array(z.string().min(1)).optional(),
  manifestDriftDetected: z.boolean().optional(),
  refererOrAuthSensitive: z.boolean().optional(),
  bundleChurnDetected: z.boolean().optional(),
  browserDifferentialMismatch: z.boolean().optional(),
  apiFingerprintSummary: z
    .record(z.string().min(1), ApiFingerprintSummaryEntrySchema)
    .optional(),
  notes: z.array(z.string()),
});

export type RunnerHints = z.infer<typeof RunnerHintsSchema>;

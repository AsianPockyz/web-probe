import { readFile } from "node:fs/promises";
import path from "node:path";
import type {
  BlockClassification,
  BundleHashEntry,
  CookieMetadata,
  DetectedMediaFormat,
  ManifestEnvelopeShape,
  ProbeObservation,
  ProbeTransport,
  RunnerHints,
} from "./types.js";

const CACHE_DIFF_HEADERS = [
  "cache-control",
  "age",
  "etag",
  "vary",
  "cf-cache-status",
] as const;

export interface RunArtifacts {
  runDir: string;
  observations: ProbeObservation[];
  hints: RunnerHints;
}

export interface ValueDelta<T> {
  before: T;
  after: T;
}

export interface BytesDelta {
  before: number;
  after: number;
  delta: number;
}

export interface HintFlagChange {
  field:
    | "needsWebviewOrSession"
    | "requiresBrowserHeaders"
    | "rateLimited"
    | "suggestedMinDelayMs"
    | "requiresSessionWarmup"
    | "manifestDriftDetected"
    | "refererOrAuthSensitive"
    | "bundleChurnDetected"
    | "browserDifferentialMismatch";
  before: boolean | number;
  after: boolean | number;
}

export interface BrowserDiffEntry {
  key: string;
  profile: string;
  route: string;
  providerA: string | null;
  providerB: string | null;
  beforeHasMismatch: boolean | null;
  afterHasMismatch: boolean | null;
  statusDelta?: ValueDelta<boolean>;
  redirectDelta?: ValueDelta<boolean>;
  challengeDiscrepancy?: ValueDelta<boolean>;
  softBlockDiscrepancy?: ValueDelta<boolean>;
  browserStatus?: ValueDelta<number | null>;
  browserFinalUrl?: ValueDelta<string | null>;
  cookieNamesAddedDelta?: ValueDelta<string[]>;
  cookieNamesMissingDelta?: ValueDelta<string[]>;
}

export interface TransportMismatchEntry {
  run: "A" | "B";
  key: string;
  profile: string;
  route: string;
  provider: string;
  fetchStatus: number | null;
  browserStatus: number | null;
  statusDelta: boolean;
  redirectDelta: boolean;
  challengeDiscrepancy: boolean;
  softBlockDiscrepancy: boolean;
  cookieNamesAddedInBrowser: string[];
  cookieNamesMissingInBrowser: string[];
}

export interface ManifestFingerprintDelta {
  key: string;
  phase: string;
  profile: string;
  route: string;
  sessionStage?: string;
  beforeHash: string | null;
  afterHash: string | null;
  beforeEnvelope: ManifestEnvelopeShape | null;
  afterEnvelope: ManifestEnvelopeShape | null;
  addedKeys: string[];
  removedKeys: string[];
  addedPaths: string[];
  removedPaths: string[];
}

export interface BundleHashDelta {
  path: string;
  kind: "js" | "wasm";
  beforeSha256: string | null;
  afterSha256: string | null;
  beforeBytes: number | null;
  afterBytes: number | null;
}

export interface ClassificationTransition {
  key: string;
  phase: string;
  profile: string;
  route: string;
  sessionStage?: string;
  before: BlockClassification;
  after: BlockClassification;
}

export interface MediaIntegrityTransition {
  key: string;
  phase: string;
  profile: string;
  route: string;
  sessionStage?: string;
  field:
    | "softBlock"
    | "scrambleOrTileRisk"
    | "isDecoyPayload"
    | "contentMismatch";
  before: boolean;
  after: boolean;
}

export interface ObservationDiff {
  key: string;
  phase: string;
  profile: string;
  route: string;
  sessionStage?: string;
  classification?: ValueDelta<BlockClassification>;
  status?: ValueDelta<number | null>;
  cfRay?: ValueDelta<string | null>;
  cfCacheStatus?: ValueDelta<string | null>;
  altSvc?: ValueDelta<string | null>;
  cacheHeaders?: Record<string, ValueDelta<string | null>>;
  location?: ValueDelta<string | null>;
  bodySha256?: ValueDelta<string | null>;
  bytes?: BytesDelta;
  mediaFormat?: ValueDelta<DetectedMediaFormat | null>;
  mediaDimensions?: ValueDelta<string | null>;
  contentMismatch?: ValueDelta<boolean>;
  isDecoyPayload?: ValueDelta<boolean>;
  softBlock?: ValueDelta<boolean>;
  scrambleOrTileRisk?: ValueDelta<boolean>;
  manifestHash?: ValueDelta<string | null>;
  manifestAddedKeys?: string[];
  manifestRemovedKeys?: string[];
  refererSensitive?: ValueDelta<boolean>;
  coldJarBlocked?: ValueDelta<boolean>;
  transport?: ValueDelta<ProbeTransport | null>;
  browserHasMismatch?: ValueDelta<boolean>;
  bundleChanges?: BundleHashDelta[];
  cookiesAdded: string[];
  cookiesRemoved: string[];
}

export interface RunDiffReport {
  runDirA: string;
  runDirB: string;
  targetIdA: string;
  targetIdB: string;
  hasChanges: boolean;
  hintChanges: HintFlagChange[];
  classificationTransitions: ClassificationTransition[];
  mediaIntegrityTransitions: MediaIntegrityTransition[];
  manifestDriftDetected: boolean;
  manifestChanges: ManifestFingerprintDelta[];
  bundleChurnDetected: boolean;
  bundleChanges: BundleHashDelta[];
  browserDiffs?: BrowserDiffEntry[];
  transportMismatches?: TransportMismatchEntry[];
  cookieSummary: {
    added: string[];
    removed: string[];
  };
  observationDiffs: ObservationDiff[];
  addedObservations: string[];
  removedObservations: string[];
}

function getHeader(
  headers: Record<string, string> | undefined,
  name: string,
): string | null {
  if (!headers) return null;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return v;
    }
  }
  return null;
}

function formatCookieId(cookie: CookieMetadata): string {
  return cookie.domain ? `${cookie.name}@${cookie.domain}` : cookie.name;
}

function getCookieIdSet(observations: ProbeObservation[]): Set<string> {
  const set = new Set<string>();
  for (const obs of observations) {
    for (const c of obs.cookies ?? []) {
      if (c.name) {
        set.add(formatCookieId(c));
      }
    }
  }
  return set;
}

function getObsCookieIdSet(obs: ProbeObservation): Set<string> {
  const set = new Set<string>();
  for (const c of obs.cookies ?? []) {
    if (c.name) {
      set.add(formatCookieId(c));
    }
  }
  return set;
}

function getObsBytes(obs: ProbeObservation): number {
  return typeof obs.bytes === "number" ? obs.bytes : obs.byteLength;
}

function getObsLocation(obs: ProbeObservation): string | null {
  return obs.location ?? getHeader(obs.headers, "location");
}

function getObsMediaDimensions(obs: ProbeObservation): string | null {
  const m = obs.media;
  if (!m || m.width === undefined || m.height === undefined) {
    return null;
  }
  return `${m.width}x${m.height}`;
}

function getBundleMap(
  observations: ProbeObservation[],
): Map<string, BundleHashEntry> {
  const map = new Map<string, BundleHashEntry>();
  for (const obs of observations) {
    for (const bundle of obs.bundles ?? []) {
      map.set(bundle.path, bundle);
    }
  }
  return map;
}

function diffBundleLists(
  bundlesA: BundleHashEntry[] | undefined,
  bundlesB: BundleHashEntry[] | undefined,
): BundleHashDelta[] {
  const mapA = new Map<string, BundleHashEntry>();
  const mapB = new Map<string, BundleHashEntry>();
  for (const b of bundlesA ?? []) mapA.set(b.path, b);
  for (const b of bundlesB ?? []) mapB.set(b.path, b);

  const allPaths = [...new Set([...mapA.keys(), ...mapB.keys()])].sort();
  const deltas: BundleHashDelta[] = [];
  for (const bundlePath of allPaths) {
    const a = mapA.get(bundlePath);
    const b = mapB.get(bundlePath);
    const shaA = a?.sha256 ?? null;
    const shaB = b?.sha256 ?? null;
    const bytesA = a?.byteLength ?? null;
    const bytesB = b?.byteLength ?? null;
    if (shaA !== shaB || bytesA !== bytesB) {
      deltas.push({
        path: bundlePath,
        kind: (b ?? a)!.kind,
        beforeSha256: shaA,
        afterSha256: shaB,
        beforeBytes: bytesA,
        afterBytes: bytesB,
      });
    }
  }
  return deltas;
}

function indexObservations(
  observations: ProbeObservation[],
): Map<string, ProbeObservation> {
  const map = new Map<string, ProbeObservation>();
  const occurrenceCounts = new Map<string, number>();

  for (const obs of observations) {
    const stage = obs.sessionStage ?? "cold";
    const variantSuffix = obs.refererVariant ? `|${obs.refererVariant}` : "";
    const baseKey = `${obs.phase}|${obs.profile}|${obs.route}|${stage}${variantSuffix}`;
    const count = occurrenceCounts.get(baseKey) ?? 0;
    occurrenceCounts.set(baseKey, count + 1);
    const fullKey = count === 0 ? baseKey : `${baseKey}#${count}`;
    map.set(fullKey, obs);
  }
  return map;
}

export async function loadRunArtifacts(runDir: string): Promise<RunArtifacts> {
  const resolved = path.resolve(runDir);
  const [obsRaw, hintsRaw] = await Promise.all([
    readFile(path.join(resolved, "observations.json"), "utf-8"),
    readFile(path.join(resolved, "runner_hints.json"), "utf-8"),
  ]);

  return {
    runDir: resolved,
    observations: JSON.parse(obsRaw) as ProbeObservation[],
    hints: JSON.parse(hintsRaw) as RunnerHints,
  };
}

export function computeRunDiff(
  runA: RunArtifacts,
  runB: RunArtifacts,
): RunDiffReport {
  const hintChanges: HintFlagChange[] = [];

  const compareHintField = <
    K extends
      | "needsWebviewOrSession"
      | "requiresBrowserHeaders"
      | "rateLimited"
      | "suggestedMinDelayMs",
  >(
    field: K,
  ) => {
    const before = runA.hints[field];
    const after = runB.hints[field];
    if (before !== after) {
      hintChanges.push({ field, before, after });
    }
  };

  compareHintField("needsWebviewOrSession");
  compareHintField("requiresBrowserHeaders");
  compareHintField("rateLimited");
  compareHintField("suggestedMinDelayMs");

  const compareOptionalBoolHint = (
    field:
      | "requiresSessionWarmup"
      | "manifestDriftDetected"
      | "refererOrAuthSensitive"
      | "bundleChurnDetected"
      | "browserDifferentialMismatch",
  ) => {
    if (runA.hints[field] !== undefined || runB.hints[field] !== undefined) {
      const before = Boolean(runA.hints[field]);
      const after = Boolean(runB.hints[field]);
      if (before !== after) {
        hintChanges.push({ field, before, after });
      }
    }
  };

  compareOptionalBoolHint("requiresSessionWarmup");
  compareOptionalBoolHint("manifestDriftDetected");
  compareOptionalBoolHint("refererOrAuthSensitive");
  compareOptionalBoolHint("bundleChurnDetected");
  compareOptionalBoolHint("browserDifferentialMismatch");

  const mapA = indexObservations(runA.observations);
  const mapB = indexObservations(runB.observations);

  const classificationTransitions: ClassificationTransition[] = [];
  const mediaIntegrityTransitions: MediaIntegrityTransition[] = [];
  const manifestChanges: ManifestFingerprintDelta[] = [];
  const observationDiffs: ObservationDiff[] = [];
  const addedObservations: string[] = [];
  const removedObservations: string[] = [];

  for (const [key, obsA] of mapA.entries()) {
    const obsB = mapB.get(key);
    if (!obsB) {
      removedObservations.push(key);
      continue;
    }

    const diff: ObservationDiff = {
      key,
      phase: obsA.phase,
      profile: obsA.profile,
      route: obsA.route,
      cookiesAdded: [],
      cookiesRemoved: [],
    };
    if (obsA.sessionStage ?? obsB.sessionStage) {
      diff.sessionStage = obsB.sessionStage ?? obsA.sessionStage;
    }

    let changed = false;

    if (obsA.classification !== obsB.classification) {
      diff.classification = {
        before: obsA.classification,
        after: obsB.classification,
      };
      classificationTransitions.push({
        key,
        phase: obsA.phase,
        profile: obsA.profile,
        route: obsA.route,
        sessionStage: diff.sessionStage,
        before: obsA.classification,
        after: obsB.classification,
      });
      changed = true;
    }

    if (obsA.status !== obsB.status) {
      diff.status = { before: obsA.status, after: obsB.status };
      changed = true;
    }

    const cfRayA = getHeader(obsA.headers, "cf-ray");
    const cfRayB = getHeader(obsB.headers, "cf-ray");
    if (cfRayA !== cfRayB) {
      diff.cfRay = { before: cfRayA, after: cfRayB };
      changed = true;
    }

    const cfCacheA = getHeader(obsA.headers, "cf-cache-status");
    const cfCacheB = getHeader(obsB.headers, "cf-cache-status");
    if (cfCacheA !== cfCacheB) {
      diff.cfCacheStatus = { before: cfCacheA, after: cfCacheB };
      changed = true;
    }

    const altSvcA = getHeader(obsA.headers, "alt-svc");
    const altSvcB = getHeader(obsB.headers, "alt-svc");
    if (altSvcA !== altSvcB) {
      diff.altSvc = { before: altSvcA, after: altSvcB };
      changed = true;
    }

    const cacheHeaderDeltas: Record<string, ValueDelta<string | null>> = {};
    for (const headerName of CACHE_DIFF_HEADERS) {
      const valA = getHeader(obsA.headers, headerName);
      const valB = getHeader(obsB.headers, headerName);
      if (valA !== valB) {
        cacheHeaderDeltas[headerName] = { before: valA, after: valB };
      }
    }
    if (Object.keys(cacheHeaderDeltas).length > 0) {
      diff.cacheHeaders = cacheHeaderDeltas;
      changed = true;
    }

    if (obsA.media !== undefined || obsB.media !== undefined) {
      const formatA = obsA.media?.detectedFormat ?? null;
      const formatB = obsB.media?.detectedFormat ?? null;
      if (formatA !== formatB) {
        diff.mediaFormat = { before: formatA, after: formatB };
        changed = true;
      }

      const dimsA = getObsMediaDimensions(obsA);
      const dimsB = getObsMediaDimensions(obsB);
      if (dimsA !== dimsB) {
        diff.mediaDimensions = { before: dimsA, after: dimsB };
        changed = true;
      }

      const mismatchA = Boolean(obsA.media?.contentMismatch);
      const mismatchB = Boolean(obsB.media?.contentMismatch);
      if (mismatchA !== mismatchB) {
        diff.contentMismatch = { before: mismatchA, after: mismatchB };
        mediaIntegrityTransitions.push({
          key,
          phase: obsA.phase,
          profile: obsA.profile,
          route: obsA.route,
          sessionStage: diff.sessionStage,
          field: "contentMismatch",
          before: mismatchA,
          after: mismatchB,
        });
        changed = true;
      }

      const decoyA = Boolean(obsA.media?.isDecoyPayload);
      const decoyB = Boolean(obsB.media?.isDecoyPayload);
      if (decoyA !== decoyB) {
        diff.isDecoyPayload = { before: decoyA, after: decoyB };
        mediaIntegrityTransitions.push({
          key,
          phase: obsA.phase,
          profile: obsA.profile,
          route: obsA.route,
          sessionStage: diff.sessionStage,
          field: "isDecoyPayload",
          before: decoyA,
          after: decoyB,
        });
        changed = true;
      }

      const softBlockA = Boolean(obsA.media?.softBlock);
      const softBlockB = Boolean(obsB.media?.softBlock);
      if (softBlockA !== softBlockB) {
        diff.softBlock = { before: softBlockA, after: softBlockB };
        mediaIntegrityTransitions.push({
          key,
          phase: obsA.phase,
          profile: obsA.profile,
          route: obsA.route,
          sessionStage: diff.sessionStage,
          field: "softBlock",
          before: softBlockA,
          after: softBlockB,
        });
        changed = true;
      }

      const scrambleA = Boolean(obsA.media?.scrambleOrTileRisk);
      const scrambleB = Boolean(obsB.media?.scrambleOrTileRisk);
      if (scrambleA !== scrambleB) {
        diff.scrambleOrTileRisk = { before: scrambleA, after: scrambleB };
        mediaIntegrityTransitions.push({
          key,
          phase: obsA.phase,
          profile: obsA.profile,
          route: obsA.route,
          sessionStage: diff.sessionStage,
          field: "scrambleOrTileRisk",
          before: scrambleA,
          after: scrambleB,
        });
        changed = true;
      }
    }

    const locA = getObsLocation(obsA);
    const locB = getObsLocation(obsB);
    if (locA !== locB) {
      diff.location = { before: locA, after: locB };
      changed = true;
    }

    const hashA = obsA.bodySha256 ?? null;
    const hashB = obsB.bodySha256 ?? null;
    if (hashA !== hashB) {
      diff.bodySha256 = { before: hashA, after: hashB };
      changed = true;
    }

    const bytesA = getObsBytes(obsA);
    const bytesB = getObsBytes(obsB);
    if (bytesA !== bytesB) {
      diff.bytes = { before: bytesA, after: bytesB, delta: bytesB - bytesA };
      changed = true;
    }

    // Manifest structural fingerprint diff
    const fpA = obsA.manifestFingerprint;
    const fpB = obsB.manifestFingerprint;
    if (fpA !== undefined || fpB !== undefined) {
      const hashFpA = fpA?.structuralHash ?? null;
      const hashFpB = fpB?.structuralHash ?? null;
      if (hashFpA !== hashFpB) {
        const keysA = new Set(fpA?.topLevelKeys ?? []);
        const keysB = new Set(fpB?.topLevelKeys ?? []);
        const addedKeys = [...keysB].filter((k) => !keysA.has(k)).sort();
        const removedKeys = [...keysA].filter((k) => !keysB.has(k)).sort();

        const pathsA = new Set(fpA?.nestedKeyPaths ?? []);
        const pathsB = new Set(fpB?.nestedKeyPaths ?? []);
        const addedPaths = [...pathsB].filter((p) => !pathsA.has(p)).sort();
        const removedPaths = [...pathsA].filter((p) => !pathsB.has(p)).sort();

        diff.manifestHash = { before: hashFpA, after: hashFpB };
        if (addedKeys.length > 0) diff.manifestAddedKeys = addedKeys;
        if (removedKeys.length > 0) diff.manifestRemovedKeys = removedKeys;

        manifestChanges.push({
          key,
          phase: obsA.phase,
          profile: obsA.profile,
          route: obsA.route,
          sessionStage: diff.sessionStage,
          beforeHash: hashFpA,
          afterHash: hashFpB,
          beforeEnvelope: fpA?.envelopeShape ?? null,
          afterEnvelope: fpB?.envelopeShape ?? null,
          addedKeys,
          removedKeys,
          addedPaths,
          removedPaths,
        });
        changed = true;
      }
    }

    // Referer & cold-jar sensitivity flag diffs
    if (obsA.refererSensitive !== undefined || obsB.refererSensitive !== undefined) {
      const refA = Boolean(obsA.refererSensitive);
      const refB = Boolean(obsB.refererSensitive);
      if (refA !== refB) {
        diff.refererSensitive = { before: refA, after: refB };
        changed = true;
      }
    }
    if (obsA.coldJarBlocked !== undefined || obsB.coldJarBlocked !== undefined) {
      const coldA = Boolean(obsA.coldJarBlocked);
      const coldB = Boolean(obsB.coldJarBlocked);
      if (coldA !== coldB) {
        diff.coldJarBlocked = { before: coldA, after: coldB };
        changed = true;
      }
    }

    // Per-observation transport & browser differential mismatch deltas
    if (obsA.transport !== undefined || obsB.transport !== undefined) {
      const transA = obsA.transport ?? null;
      const transB = obsB.transport ?? null;
      if (transA !== transB) {
        diff.transport = { before: transA, after: transB };
        changed = true;
      }
    }
    if (obsA.browserDiff !== undefined || obsB.browserDiff !== undefined) {
      const misA = Boolean(obsA.browserDiff?.hasMismatch);
      const misB = Boolean(obsB.browserDiff?.hasMismatch);
      if (misA !== misB) {
        diff.browserHasMismatch = { before: misA, after: misB };
        changed = true;
      }
    }

    // Per-observation JS/WASM bundle hash diffs
    if (obsA.bundles !== undefined || obsB.bundles !== undefined) {
      const obsBundleDeltas = diffBundleLists(obsA.bundles, obsB.bundles);
      if (obsBundleDeltas.length > 0) {
        diff.bundleChanges = obsBundleDeltas;
        changed = true;
      }
    }

    const cookiesA = getObsCookieIdSet(obsA);
    const cookiesB = getObsCookieIdSet(obsB);
    for (const c of cookiesB) {
      if (!cookiesA.has(c)) diff.cookiesAdded.push(c);
    }
    for (const c of cookiesA) {
      if (!cookiesB.has(c)) diff.cookiesRemoved.push(c);
    }
    diff.cookiesAdded.sort();
    diff.cookiesRemoved.sort();
    if (diff.cookiesAdded.length > 0 || diff.cookiesRemoved.length > 0) {
      changed = true;
    }

    if (changed) {
      observationDiffs.push(diff);
    }
  }

  for (const key of mapB.keys()) {
    if (!mapA.has(key)) {
      addedObservations.push(key);
    }
  }

  const allCookiesA = getCookieIdSet(runA.observations);
  const allCookiesB = getCookieIdSet(runB.observations);
  const cookiesAdded = [...allCookiesB]
    .filter((c) => !allCookiesA.has(c))
    .sort();
  const cookiesRemoved = [...allCookiesA]
    .filter((c) => !allCookiesB.has(c))
    .sort();

  const runBundleMapA = getBundleMap(runA.observations);
  const runBundleMapB = getBundleMap(runB.observations);
  const bundleChanges = diffBundleLists(
    [...runBundleMapA.values()],
    [...runBundleMapB.values()],
  );
  const manifestDriftDetected = manifestChanges.length > 0;
  const bundleChurnDetected = bundleChanges.length > 0;

  // Collect cross-run browser differential entries & per-run transport mismatches.
  const browserDiffs: BrowserDiffEntry[] = [];
  const transportMismatches: TransportMismatchEntry[] = [];
  const allBrowserKeys = [...new Set([...mapA.keys(), ...mapB.keys()])];

  for (const key of allBrowserKeys) {
    const obsA = mapA.get(key);
    const obsB = mapB.get(key);
    const bdA = obsA?.browserDiff;
    const bdB = obsB?.browserDiff;

    if (bdA?.hasMismatch && obsA) {
      transportMismatches.push({
        run: "A",
        key,
        profile: obsA.profile,
        route: obsA.route,
        provider: bdA.provider,
        fetchStatus: bdA.fetchStatus,
        browserStatus: bdA.browserStatus,
        statusDelta: bdA.statusDelta,
        redirectDelta: bdA.redirectDelta,
        challengeDiscrepancy: bdA.challengeDiscrepancy,
        softBlockDiscrepancy: bdA.softBlockDiscrepancy,
        cookieNamesAddedInBrowser: bdA.cookieNamesAddedInBrowser,
        cookieNamesMissingInBrowser: bdA.cookieNamesMissingInBrowser,
      });
    }
    if (bdB?.hasMismatch && obsB) {
      transportMismatches.push({
        run: "B",
        key,
        profile: obsB.profile,
        route: obsB.route,
        provider: bdB.provider,
        fetchStatus: bdB.fetchStatus,
        browserStatus: bdB.browserStatus,
        statusDelta: bdB.statusDelta,
        redirectDelta: bdB.redirectDelta,
        challengeDiscrepancy: bdB.challengeDiscrepancy,
        softBlockDiscrepancy: bdB.softBlockDiscrepancy,
        cookieNamesAddedInBrowser: bdB.cookieNamesAddedInBrowser,
        cookieNamesMissingInBrowser: bdB.cookieNamesMissingInBrowser,
      });
    }

    if (!bdA && !bdB) continue;

    const refObs = (obsB ?? obsA)!;
    const entry: BrowserDiffEntry = {
      key,
      profile: refObs.profile,
      route: refObs.route,
      providerA: bdA?.provider ?? null,
      providerB: bdB?.provider ?? null,
      beforeHasMismatch: bdA ? bdA.hasMismatch : null,
      afterHasMismatch: bdB ? bdB.hasMismatch : null,
    };

    let browserEntryChanged = entry.beforeHasMismatch !== entry.afterHasMismatch;

    if ((bdA?.statusDelta ?? false) !== (bdB?.statusDelta ?? false)) {
      entry.statusDelta = {
        before: Boolean(bdA?.statusDelta),
        after: Boolean(bdB?.statusDelta),
      };
      browserEntryChanged = true;
    }
    if ((bdA?.redirectDelta ?? false) !== (bdB?.redirectDelta ?? false)) {
      entry.redirectDelta = {
        before: Boolean(bdA?.redirectDelta),
        after: Boolean(bdB?.redirectDelta),
      };
      browserEntryChanged = true;
    }
    if (
      (bdA?.challengeDiscrepancy ?? false) !==
      (bdB?.challengeDiscrepancy ?? false)
    ) {
      entry.challengeDiscrepancy = {
        before: Boolean(bdA?.challengeDiscrepancy),
        after: Boolean(bdB?.challengeDiscrepancy),
      };
      browserEntryChanged = true;
    }
    if (
      (bdA?.softBlockDiscrepancy ?? false) !==
      (bdB?.softBlockDiscrepancy ?? false)
    ) {
      entry.softBlockDiscrepancy = {
        before: Boolean(bdA?.softBlockDiscrepancy),
        after: Boolean(bdB?.softBlockDiscrepancy),
      };
      browserEntryChanged = true;
    }
    if ((bdA?.browserStatus ?? null) !== (bdB?.browserStatus ?? null)) {
      entry.browserStatus = {
        before: bdA?.browserStatus ?? null,
        after: bdB?.browserStatus ?? null,
      };
      browserEntryChanged = true;
    }
    if ((bdA?.browserFinalUrl ?? null) !== (bdB?.browserFinalUrl ?? null)) {
      entry.browserFinalUrl = {
        before: bdA?.browserFinalUrl ?? null,
        after: bdB?.browserFinalUrl ?? null,
      };
      browserEntryChanged = true;
    }
    const addedA = bdA?.cookieNamesAddedInBrowser ?? [];
    const addedB = bdB?.cookieNamesAddedInBrowser ?? [];
    if (addedA.join(",") !== addedB.join(",")) {
      entry.cookieNamesAddedDelta = { before: addedA, after: addedB };
      browserEntryChanged = true;
    }
    const missingA = bdA?.cookieNamesMissingInBrowser ?? [];
    const missingB = bdB?.cookieNamesMissingInBrowser ?? [];
    if (missingA.join(",") !== missingB.join(",")) {
      entry.cookieNamesMissingDelta = { before: missingA, after: missingB };
      browserEntryChanged = true;
    }

    if (browserEntryChanged || bdA?.hasMismatch || bdB?.hasMismatch) {
      browserDiffs.push(entry);
    }
  }

  const hasBrowserChanges = browserDiffs.some(
    (b) =>
      b.beforeHasMismatch !== b.afterHasMismatch ||
      b.statusDelta !== undefined ||
      b.redirectDelta !== undefined ||
      b.challengeDiscrepancy !== undefined ||
      b.softBlockDiscrepancy !== undefined ||
      b.browserStatus !== undefined ||
      b.browserFinalUrl !== undefined ||
      b.cookieNamesAddedDelta !== undefined ||
      b.cookieNamesMissingDelta !== undefined,
  );

  const hasChanges =
    hintChanges.length > 0 ||
    observationDiffs.length > 0 ||
    addedObservations.length > 0 ||
    removedObservations.length > 0 ||
    cookiesAdded.length > 0 ||
    cookiesRemoved.length > 0 ||
    manifestDriftDetected ||
    bundleChurnDetected ||
    hasBrowserChanges;

  const report: RunDiffReport = {
    runDirA: runA.runDir,
    runDirB: runB.runDir,
    targetIdA: runA.hints.targetId,
    targetIdB: runB.hints.targetId,
    hasChanges,
    hintChanges,
    classificationTransitions,
    mediaIntegrityTransitions,
    manifestDriftDetected,
    manifestChanges,
    bundleChurnDetected,
    bundleChanges,
    cookieSummary: {
      added: cookiesAdded,
      removed: cookiesRemoved,
    },
    observationDiffs,
    addedObservations,
    removedObservations,
  };

  if (browserDiffs.length > 0) {
    report.browserDiffs = browserDiffs;
  }
  if (transportMismatches.length > 0) {
    report.transportMismatches = transportMismatches;
  }

  return report;
}

export async function diffRuns(
  runDirA: string,
  runDirB: string,
): Promise<RunDiffReport> {
  const [runA, runB] = await Promise.all([
    loadRunArtifacts(runDirA),
    loadRunArtifacts(runDirB),
  ]);
  return computeRunDiff(runA, runB);
}

export function formatDiffReport(report: RunDiffReport): string {
  const lines: string[] = [];
  lines.push(`Diff: ${report.targetIdA} -> ${report.targetIdB}`);
  lines.push(`  Run A: ${report.runDirA}`);
  lines.push(`  Run B: ${report.runDirB}`);

  if (!report.hasChanges) {
    lines.push("");
    lines.push("No differences detected between runs.");
    if (report.transportMismatches && report.transportMismatches.length > 0) {
      lines.push("");
      lines.push("Transport Mismatches (fetch vs. browser):");
      for (const m of report.transportMismatches) {
        const flags: string[] = [];
        if (m.statusDelta) {
          flags.push(
            `status ${String(m.fetchStatus)} vs ${String(m.browserStatus)}`,
          );
        }
        if (m.redirectDelta) flags.push("redirectDelta");
        if (m.challengeDiscrepancy) flags.push("challengeDiscrepancy");
        if (m.softBlockDiscrepancy) flags.push("softBlockDiscrepancy");
        if (m.cookieNamesAddedInBrowser.length > 0) {
          flags.push(`+cookies=[${m.cookieNamesAddedInBrowser.join(", ")}]`);
        }
        if (m.cookieNamesMissingInBrowser.length > 0) {
          flags.push(`-cookies=[${m.cookieNamesMissingInBrowser.join(", ")}]`);
        }
        lines.push(`  - [Run ${m.run} ${m.key}] (${m.provider}): ${flags.join(", ")}`);
      }
    }
    return lines.join("\n");
  }

  lines.push("");
  lines.push("Runner Hint Changes:");
  if (report.hintChanges.length === 0) {
    lines.push("  (none)");
  } else {
    for (const change of report.hintChanges) {
      lines.push(
        `  - ${change.field}: ${String(change.before)} -> ${String(change.after)}`,
      );
    }
  }

  lines.push("");
  lines.push("Classification Transitions:");
  if (report.classificationTransitions.length === 0) {
    lines.push("  (none)");
  } else {
    for (const t of report.classificationTransitions) {
      lines.push(`  - [${t.key}] ${t.before} -> ${t.after}`);
    }
  }

  if (report.mediaIntegrityTransitions.length > 0) {
    lines.push("");
    lines.push("Media & Integrity Transitions:");
    for (const t of report.mediaIntegrityTransitions) {
      const label =
        t.field === "scrambleOrTileRisk"
          ? "scrambleOrTileRisk (heuristic)"
          : t.field;
      lines.push(`  - [${t.key}] ${label}: ${String(t.before)} -> ${String(t.after)}`);
    }
  }

  if (report.manifestChanges.length > 0) {
    lines.push("");
    lines.push("Manifest Fingerprint Changes:");
    for (const m of report.manifestChanges) {
      const shortA = m.beforeHash ? m.beforeHash.slice(0, 12) : "(none)";
      const shortB = m.afterHash ? m.afterHash.slice(0, 12) : "(none)";
      const parts: string[] = [`${shortA} -> ${shortB}`];
      if (m.beforeEnvelope !== m.afterEnvelope) {
        parts.push(
          `envelope ${m.beforeEnvelope ?? "(none)"} -> ${m.afterEnvelope ?? "(none)"}`,
        );
      }
      if (m.addedKeys.length > 0) {
        parts.push(`+keys=[${m.addedKeys.join(", ")}]`);
      }
      if (m.removedKeys.length > 0) {
        parts.push(`-keys=[${m.removedKeys.join(", ")}]`);
      }
      if (m.addedPaths.length > 0) {
        parts.push(`+paths=[${m.addedPaths.join(", ")}]`);
      }
      if (m.removedPaths.length > 0) {
        parts.push(`-paths=[${m.removedPaths.join(", ")}]`);
      }
      lines.push(`  - [${m.key}] ${parts.join("; ")}`);
    }
  }

  if (report.bundleChanges.length > 0) {
    lines.push("");
    lines.push("JS/WASM Bundle Hash Changes:");
    for (const b of report.bundleChanges) {
      const shortA = b.beforeSha256 ? b.beforeSha256.slice(0, 12) : "(none)";
      const shortB = b.afterSha256 ? b.afterSha256.slice(0, 12) : "(none)";
      const bytesInfo =
        b.beforeBytes !== b.afterBytes
          ? ` (bytes: ${String(b.beforeBytes ?? "none")} -> ${String(b.afterBytes ?? "none")})`
          : "";
      lines.push(`  - [${b.kind}] ${b.path}: ${shortA} -> ${shortB}${bytesInfo}`);
    }
  }

  if (report.browserDiffs && report.browserDiffs.length > 0) {
    lines.push("");
    lines.push("Browser Differential Changes:");
    for (const bd of report.browserDiffs) {
      const parts: string[] = [
        `hasMismatch: ${String(bd.beforeHasMismatch)} -> ${String(bd.afterHasMismatch)}`,
      ];
      if (bd.browserStatus) {
        parts.push(
          `browserStatus: ${String(bd.browserStatus.before)} -> ${String(bd.browserStatus.after)}`,
        );
      }
      if (bd.challengeDiscrepancy) {
        parts.push(
          `challengeDiscrepancy: ${String(bd.challengeDiscrepancy.before)} -> ${String(bd.challengeDiscrepancy.after)}`,
        );
      }
      if (bd.softBlockDiscrepancy) {
        parts.push(
          `softBlockDiscrepancy: ${String(bd.softBlockDiscrepancy.before)} -> ${String(bd.softBlockDiscrepancy.after)}`,
        );
      }
      if (bd.redirectDelta) {
        parts.push(
          `redirectDelta: ${String(bd.redirectDelta.before)} -> ${String(bd.redirectDelta.after)}`,
        );
      }
      lines.push(`  - [${bd.key}] ${parts.join("; ")}`);
    }
  }

  if (report.transportMismatches && report.transportMismatches.length > 0) {
    lines.push("");
    lines.push("Transport Mismatches (fetch vs. browser):");
    for (const m of report.transportMismatches) {
      const flags: string[] = [];
      if (m.statusDelta) {
        flags.push(
          `status ${String(m.fetchStatus)} vs ${String(m.browserStatus)}`,
        );
      }
      if (m.redirectDelta) flags.push("redirectDelta");
      if (m.challengeDiscrepancy) flags.push("challengeDiscrepancy");
      if (m.softBlockDiscrepancy) flags.push("softBlockDiscrepancy");
      if (m.cookieNamesAddedInBrowser.length > 0) {
        flags.push(`+cookies=[${m.cookieNamesAddedInBrowser.join(", ")}]`);
      }
      if (m.cookieNamesMissingInBrowser.length > 0) {
        flags.push(`-cookies=[${m.cookieNamesMissingInBrowser.join(", ")}]`);
      }
      lines.push(`  - [Run ${m.run} ${m.key}] (${m.provider}): ${flags.join(", ")}`);
    }
  }

  if (
    report.cookieSummary.added.length > 0 ||
    report.cookieSummary.removed.length > 0
  ) {
    lines.push("");
    lines.push("Cookie Changes (metadata only):");
    if (report.cookieSummary.added.length > 0) {
      lines.push(`  + Added: ${report.cookieSummary.added.join(", ")}`);
    }
    if (report.cookieSummary.removed.length > 0) {
      lines.push(`  - Removed: ${report.cookieSummary.removed.join(", ")}`);
    }
  }

  if (report.observationDiffs.length > 0) {
    lines.push("");
    lines.push("Observation Deltas:");
    for (const d of report.observationDiffs) {
      lines.push(`  * ${d.key}`);
      if (d.classification) {
        lines.push(
          `      classification: ${d.classification.before} -> ${d.classification.after}`,
        );
      }
      if (d.status) {
        lines.push(
          `      status: ${String(d.status.before)} -> ${String(d.status.after)}`,
        );
      }
      if (d.cfCacheStatus) {
        lines.push(
          `      cf-cache-status: ${d.cfCacheStatus.before ?? "(none)"} -> ${d.cfCacheStatus.after ?? "(none)"}`,
        );
      }
      if (d.altSvc) {
        lines.push(
          `      alt-svc: ${d.altSvc.before ?? "(none)"} -> ${d.altSvc.after ?? "(none)"}`,
        );
      }
      if (d.cacheHeaders) {
        for (const [headerName, delta] of Object.entries(d.cacheHeaders)) {
          if (headerName === "cf-cache-status") continue;
          lines.push(
            `      ${headerName}: ${delta.before ?? "(none)"} -> ${delta.after ?? "(none)"}`,
          );
        }
      }
      if (d.cfRay) {
        lines.push(
          `      cf-ray: ${d.cfRay.before ?? "(none)"} -> ${d.cfRay.after ?? "(none)"}`,
        );
      }
      if (d.mediaFormat) {
        lines.push(
          `      media.detectedFormat: ${d.mediaFormat.before ?? "(none)"} -> ${d.mediaFormat.after ?? "(none)"}`,
        );
      }
      if (d.mediaDimensions) {
        lines.push(
          `      media.dimensions: ${d.mediaDimensions.before ?? "(none)"} -> ${d.mediaDimensions.after ?? "(none)"}`,
        );
      }
      if (d.contentMismatch) {
        lines.push(
          `      media.contentMismatch: ${String(d.contentMismatch.before)} -> ${String(d.contentMismatch.after)}`,
        );
      }
      if (d.isDecoyPayload) {
        lines.push(
          `      media.isDecoyPayload: ${String(d.isDecoyPayload.before)} -> ${String(d.isDecoyPayload.after)}`,
        );
      }
      if (d.softBlock) {
        lines.push(
          `      media.softBlock: ${String(d.softBlock.before)} -> ${String(d.softBlock.after)}`,
        );
      }
      if (d.scrambleOrTileRisk) {
        lines.push(
          `      media.scrambleOrTileRisk (heuristic): ${String(d.scrambleOrTileRisk.before)} -> ${String(d.scrambleOrTileRisk.after)}`,
        );
      }
      if (d.location) {
        lines.push(
          `      location: ${d.location.before ?? "(none)"} -> ${d.location.after ?? "(none)"}`,
        );
      }
      if (d.bodySha256) {
        const shortA = d.bodySha256.before
          ? d.bodySha256.before.slice(0, 12)
          : "(none)";
        const shortB = d.bodySha256.after
          ? d.bodySha256.after.slice(0, 12)
          : "(none)";
        lines.push(`      bodySha256: ${shortA} -> ${shortB}`);
      }
      if (d.bytes) {
        const sign = d.bytes.delta >= 0 ? "+" : "";
        lines.push(
          `      bytes: ${d.bytes.before} -> ${d.bytes.after} (${sign}${d.bytes.delta})`,
        );
      }
      if (d.manifestHash) {
        const shortA = d.manifestHash.before
          ? d.manifestHash.before.slice(0, 12)
          : "(none)";
        const shortB = d.manifestHash.after
          ? d.manifestHash.after.slice(0, 12)
          : "(none)";
        lines.push(`      manifestFingerprint.structuralHash: ${shortA} -> ${shortB}`);
      }
      if (d.manifestAddedKeys && d.manifestAddedKeys.length > 0) {
        lines.push(`      manifestFingerprint +keys: ${d.manifestAddedKeys.join(", ")}`);
      }
      if (d.manifestRemovedKeys && d.manifestRemovedKeys.length > 0) {
        lines.push(`      manifestFingerprint -keys: ${d.manifestRemovedKeys.join(", ")}`);
      }
      if (d.refererSensitive) {
        lines.push(
          `      refererSensitive: ${String(d.refererSensitive.before)} -> ${String(d.refererSensitive.after)}`,
        );
      }
      if (d.coldJarBlocked) {
        lines.push(
          `      coldJarBlocked: ${String(d.coldJarBlocked.before)} -> ${String(d.coldJarBlocked.after)}`,
        );
      }
      if (d.transport) {
        lines.push(
          `      transport: ${d.transport.before ?? "(none)"} -> ${d.transport.after ?? "(none)"}`,
        );
      }
      if (d.browserHasMismatch) {
        lines.push(
          `      browserDiff.hasMismatch: ${String(d.browserHasMismatch.before)} -> ${String(d.browserHasMismatch.after)}`,
        );
      }
      if (d.bundleChanges && d.bundleChanges.length > 0) {
        for (const b of d.bundleChanges) {
          const shortA = b.beforeSha256 ? b.beforeSha256.slice(0, 12) : "(none)";
          const shortB = b.afterSha256 ? b.afterSha256.slice(0, 12) : "(none)";
          lines.push(`      bundle[${b.kind}] ${b.path}: ${shortA} -> ${shortB}`);
        }
      }
      if (d.cookiesAdded.length > 0) {
        lines.push(`      cookies +: ${d.cookiesAdded.join(", ")}`);
      }
      if (d.cookiesRemoved.length > 0) {
        lines.push(`      cookies -: ${d.cookiesRemoved.join(", ")}`);
      }
    }
  }

  if (report.addedObservations.length > 0) {
    lines.push("");
    lines.push("Added Observations (in Run B only):");
    for (const key of report.addedObservations) {
      lines.push(`  + ${key}`);
    }
  }

  if (report.removedObservations.length > 0) {
    lines.push("");
    lines.push("Removed Observations (in Run A only):");
    for (const key of report.removedObservations) {
      lines.push(`  - ${key}`);
    }
  }

  return lines.join("\n");
}

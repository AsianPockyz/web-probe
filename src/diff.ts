import { readFile } from "node:fs/promises";
import path from "node:path";
import type {
  BlockClassification,
  CookieMetadata,
  ProbeObservation,
  RunnerHints,
} from "./types.js";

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
    | "requiresSessionWarmup";
  before: boolean | number;
  after: boolean | number;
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
  location?: ValueDelta<string | null>;
  bodySha256?: ValueDelta<string | null>;
  bytes?: BytesDelta;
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

function indexObservations(
  observations: ProbeObservation[],
): Map<string, ProbeObservation> {
  const map = new Map<string, ProbeObservation>();
  const occurrenceCounts = new Map<string, number>();

  for (const obs of observations) {
    const stage = obs.sessionStage ?? "cold";
    const baseKey = `${obs.phase}|${obs.profile}|${obs.route}|${stage}`;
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

  if (
    runA.hints.requiresSessionWarmup !== undefined ||
    runB.hints.requiresSessionWarmup !== undefined
  ) {
    const before = Boolean(runA.hints.requiresSessionWarmup);
    const after = Boolean(runB.hints.requiresSessionWarmup);
    if (before !== after) {
      hintChanges.push({ field: "requiresSessionWarmup", before, after });
    }
  }

  const mapA = indexObservations(runA.observations);
  const mapB = indexObservations(runB.observations);

  const classificationTransitions: ClassificationTransition[] = [];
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

  const hasChanges =
    hintChanges.length > 0 ||
    observationDiffs.length > 0 ||
    addedObservations.length > 0 ||
    removedObservations.length > 0 ||
    cookiesAdded.length > 0 ||
    cookiesRemoved.length > 0;

  return {
    runDirA: runA.runDir,
    runDirB: runB.runDir,
    targetIdA: runA.hints.targetId,
    targetIdB: runB.hints.targetId,
    hasChanges,
    hintChanges,
    classificationTransitions,
    cookieSummary: {
      added: cookiesAdded,
      removed: cookiesRemoved,
    },
    observationDiffs,
    addedObservations,
    removedObservations,
  };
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
      if (d.cfRay) {
        lines.push(
          `      cf-ray: ${d.cfRay.before ?? "(none)"} -> ${d.cfRay.after ?? "(none)"}`,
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

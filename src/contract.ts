import { readFile } from "node:fs/promises";
import path from "node:path";
import type { ZodIssue } from "zod";
import {
  RUNNER_HINTS_SCHEMA_VERSION,
  RunnerHintsSchema,
  SUPPORTED_RUNNER_HINTS_SCHEMA_VERSIONS,
  TargetConfigSchema,
  type RunnerHints,
  type SupportedRunnerHintsSchemaVersion,
  type TargetConfig,
} from "./types.js";

export {
  RUNNER_HINTS_SCHEMA_VERSION,
  RunnerHintsSchema,
  SUPPORTED_RUNNER_HINTS_SCHEMA_VERSIONS,
};

const V1_1_ONLY_FIELDS = [
  "requiresSessionWarmup",
  "observedCookieNames",
  "observedCookieDomains",
  "redirectedRoutes",
  "softBlockRoutes",
  "scrambleOrTileRiskRoutes",
  "mediaIntegrityIssues",
] as const;

const V1_2_ONLY_FIELDS = [
  "manifestDriftDetected",
  "refererOrAuthSensitive",
  "bundleChurnDetected",
  "browserDifferentialMismatch",
  "apiFingerprintSummary",
] as const;

export type RunnerHintsValidationResult =
  | {
      valid: true;
      schemaVersion: SupportedRunnerHintsSchemaVersion;
      isLegacyVersion: boolean;
      hints: RunnerHints;
      warnings: string[];
    }
  | {
      valid: false;
      schemaVersion?: string;
      errors: string[];
    };

function formatZodIssues(issues: ZodIssue[]): string[] {
  return issues.map((issue) => {
    const loc = issue.path.length > 0 ? issue.path.join(".") : "(root)";
    return `${loc}: ${issue.message}`;
  });
}

function isSupportedVersion(
  version: string,
): version is SupportedRunnerHintsSchemaVersion {
  return (SUPPORTED_RUNNER_HINTS_SCHEMA_VERSIONS as readonly string[]).includes(
    version,
  );
}

/**
 * Validates a parsed `runner_hints.json` payload against the versioned runner contract
 * (supports schema versions 1.0.0, 1.1.0, and 1.2.0) and surfaces compatibility issues clearly.
 */
export function validateRunnerHints(input: unknown): RunnerHintsValidationResult {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    return {
      valid: false,
      errors: ["(root): Expected a JSON object for runner_hints.json."],
    };
  }

  const record = input as Record<string, unknown>;
  const rawVersion = record.schemaVersion;

  if (typeof rawVersion !== "string" || rawVersion.trim().length === 0) {
    return {
      valid: false,
      errors: [
        `schemaVersion: Missing or non-string schemaVersion. Supported versions: ${SUPPORTED_RUNNER_HINTS_SCHEMA_VERSIONS.join(", ")}.`,
      ],
    };
  }

  if (!isSupportedVersion(rawVersion)) {
    const major = Number(rawVersion.split(".")[0]);
    const compatNote =
      Number.isFinite(major) && major > 1
        ? " Major version > 1 may include breaking contract changes."
        : "";
    return {
      valid: false,
      schemaVersion: rawVersion,
      errors: [
        `schemaVersion: Unsupported version "${rawVersion}". Supported versions: ${SUPPORTED_RUNNER_HINTS_SCHEMA_VERSIONS.join(", ")}.${compatNote}`,
      ],
    };
  }

  const parsed = RunnerHintsSchema.safeParse(input);
  if (!parsed.success) {
    return {
      valid: false,
      schemaVersion: rawVersion,
      errors: formatZodIssues(parsed.error.issues),
    };
  }

  const warnings: string[] = [];
  const isLegacyVersion =
    parsed.data.schemaVersion !== RUNNER_HINTS_SCHEMA_VERSION;

  if (isLegacyVersion) {
    warnings.push(
      `Artifact uses legacy schemaVersion "${parsed.data.schemaVersion}" (current is "${RUNNER_HINTS_SCHEMA_VERSION}").`,
    );

    if (parsed.data.schemaVersion === "1.0.0") {
      const presentV11Fields = V1_1_ONLY_FIELDS.filter(
        (field) => record[field] !== undefined,
      );
      if (presentV11Fields.length > 0) {
        warnings.push(
          `Artifact declares schemaVersion "${parsed.data.schemaVersion}" but contains 1.1.0 additive field(s): ${presentV11Fields.join(", ")}.`,
        );
      }
    }

    const presentV12Fields = V1_2_ONLY_FIELDS.filter(
      (field) => record[field] !== undefined,
    );
    if (presentV12Fields.length > 0) {
      warnings.push(
        `Artifact declares schemaVersion "${parsed.data.schemaVersion}" but contains 1.2.0 additive field(s): ${presentV12Fields.join(", ")}.`,
      );
    }
  }

  return {
    valid: true,
    schemaVersion: parsed.data.schemaVersion,
    isLegacyVersion,
    hints: parsed.data,
    warnings,
  };
}

export async function validateRunnerHintsFile(
  filePath: string,
): Promise<RunnerHintsValidationResult> {
  const resolved = path.resolve(filePath);
  let rawText: string;
  try {
    rawText = await readFile(resolved, "utf-8");
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      errors: [`Failed to read file "${resolved}": ${message}`],
    };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      errors: [`Invalid JSON in "${resolved}": ${message}`],
    };
  }

  return validateRunnerHints(parsedJson);
}

export type TargetConfigValidationResult =
  | {
      valid: true;
      filePath: string;
      config: TargetConfig;
    }
  | {
      valid: false;
      filePath: string;
      errors: string[];
    };

/**
 * Validates a target configuration JSON file against `TargetConfigSchema` strictly offline.
 * Non-routable placeholder domains (e.g. `.invalid`) are valid and never treated as errors.
 */
export async function validateTargetConfigFile(
  filePath: string,
): Promise<TargetConfigValidationResult> {
  const resolved = path.resolve(filePath);
  let rawText: string;
  try {
    rawText = await readFile(resolved, "utf-8");
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      filePath: resolved,
      errors: [`Failed to read file "${resolved}": ${message}`],
    };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      filePath: resolved,
      errors: [`Invalid JSON in "${resolved}": ${message}`],
    };
  }

  const parsed = TargetConfigSchema.safeParse(parsedJson);
  if (!parsed.success) {
    return {
      valid: false,
      filePath: resolved,
      errors: formatZodIssues(parsed.error.issues),
    };
  }

  return {
    valid: true,
    filePath: resolved,
    config: parsed.data,
  };
}

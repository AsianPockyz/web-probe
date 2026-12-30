import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { deriveRunnerHints } from "./classify.js";
import {
  validateRunnerHintsFile,
  validateTargetConfigFile,
  type RunnerHintsValidationResult,
  type TargetConfigValidationResult,
} from "./contract.js";
import { diffRuns, formatDiffReport, type RunDiffReport } from "./diff.js";
import { runProbe, type RunProbeOptions } from "./probe.js";
import {
  TargetConfigSchema,
  type ProbeObservation,
  type RunnerHints,
} from "./types.js";

export function formatSafeTimestamp(date: Date = new Date()): string {
  return date.toISOString().replace(/[:.]/g, "-");
}

export interface CliRunResult {
  runDir: string;
  observationsPath: string;
  hintsPath: string;
  observations: ProbeObservation[];
  hints: RunnerHints;
}

export async function runCli(
  configPath: string,
  runsRootDir: string = path.resolve(process.cwd(), "runs"),
  probeOptions?: RunProbeOptions,
): Promise<CliRunResult> {
  const resolvedConfigPath = path.resolve(configPath);
  const rawText = await readFile(resolvedConfigPath, "utf-8");
  const rawJson: unknown = JSON.parse(rawText);
  const config = TargetConfigSchema.parse(rawJson);

  const observations = await runProbe(config, probeOptions);
  const hints = deriveRunnerHints(config.id, observations);

  const timestamp = formatSafeTimestamp();
  const runDir = path.join(runsRootDir, config.id, timestamp);
  await mkdir(runDir, { recursive: true });

  const observationsPath = path.join(runDir, "observations.json");
  const hintsPath = path.join(runDir, "runner_hints.json");

  await Promise.all([
    writeFile(
      observationsPath,
      `${JSON.stringify(observations, null, 2)}\n`,
      "utf-8",
    ),
    writeFile(hintsPath, `${JSON.stringify(hints, null, 2)}\n`, "utf-8"),
  ]);

  return {
    runDir,
    observationsPath,
    hintsPath,
    observations,
    hints,
  };
}

export interface DiffCliResult {
  report: RunDiffReport;
  output: string;
}

export async function runDiffCli(
  runDirA: string,
  runDirB: string,
  options: { json?: boolean } = {},
): Promise<DiffCliResult> {
  const report = await diffRuns(runDirA, runDirB);
  const output = options.json
    ? JSON.stringify(report, null, 2)
    : formatDiffReport(report);
  return { report, output };
}

export async function runValidateHintsCli(
  hintsPath: string,
): Promise<RunnerHintsValidationResult> {
  return validateRunnerHintsFile(hintsPath);
}

export async function runValidateTargetsCli(
  targetPaths: string[],
): Promise<TargetConfigValidationResult[]> {
  return Promise.all(
    targetPaths.map((targetPath) => validateTargetConfigFile(targetPath)),
  );
}

function printUsage(): void {
  console.error(
    "Usage:\n" +
      "  npm run probe -- <path-to-target-config.json>\n" +
      "  npm run probe -- diff <runDirA> <runDirB> [--json]\n" +
      "  npm run probe -- validate-hints <path-to-runner_hints.json>\n" +
      "  npm run probe -- validate-targets <path-to-target.json> [...]",
  );
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    printUsage();
    process.exitCode = 1;
    return;
  }

  if (args[0] === "validate-hints") {
    if (args.length !== 2) {
      printUsage();
      process.exitCode = 1;
      return;
    }

    const result = await runValidateHintsCli(args[1]);
    if (!result.valid) {
      console.error(`Invalid runner_hints.json (${args[1]}):`);
      for (const err of result.errors) {
        console.error(`  - ${err}`);
      }
      process.exitCode = 1;
      return;
    }

    console.log(
      `Valid runner_hints.json: targetId="${result.hints.targetId}", schemaVersion="${result.schemaVersion}"`,
    );
    for (const warning of result.warnings) {
      console.warn(`Warning: ${warning}`);
    }
    return;
  }

  if (args[0] === "validate-targets") {
    const targetPaths = args.slice(1);
    if (targetPaths.length === 0) {
      printUsage();
      process.exitCode = 1;
      return;
    }

    const results = await runValidateTargetsCli(targetPaths);
    let hasFailure = false;
    for (const result of results) {
      if (result.valid) {
        const routeCount = Object.keys(result.config.routes).length;
        console.log(
          `Valid target config: ${result.filePath} (id="${result.config.id}", routes=${routeCount}, profiles=${result.config.profiles.length})`,
        );
      } else {
        hasFailure = true;
        console.error(`Invalid target config (${result.filePath}):`);
        for (const err of result.errors) {
          console.error(`  - ${err}`);
        }
      }
    }
    if (hasFailure) {
      process.exitCode = 1;
    }
    return;
  }

  if (args[0] === "diff") {
    const rest = args.slice(1);
    const jsonFlag = rest.includes("--json");
    const positional = rest.filter((a) => a !== "--json");

    if (positional.length !== 2) {
      printUsage();
      process.exitCode = 1;
      return;
    }

    try {
      const { output } = await runDiffCli(positional[0], positional[1], {
        json: jsonFlag,
      });
      console.log(output);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      console.error(`Diff failed: ${message}`);
      process.exitCode = 1;
    }
    return;
  }

  const configPath = args[0];
  try {
    const result = await runCli(configPath);
    console.log(`Probe complete for target "${result.hints.targetId}"`);
    console.log(`Requests recorded: ${result.observations.length}`);
    console.log(`Artifacts written to: ${result.runDir}`);
    console.log(
      `Hints: needsWebviewOrSession=${result.hints.needsWebviewOrSession}, requiresBrowserHeaders=${result.hints.requiresBrowserHeaders}, rateLimited=${result.hints.rateLimited}, suggestedMinDelayMs=${result.hints.suggestedMinDelayMs}`,
    );
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`Probe failed: ${message}`);
    process.exitCode = 1;
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  await main();
}

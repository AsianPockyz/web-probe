import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { deriveRunnerHints } from "./classify.js";
import { runProbe } from "./probe.js";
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
): Promise<CliRunResult> {
  const resolvedConfigPath = path.resolve(configPath);
  const rawText = await readFile(resolvedConfigPath, "utf-8");
  const rawJson: unknown = JSON.parse(rawText);
  const config = TargetConfigSchema.parse(rawJson);

  const observations = await runProbe(config);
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

async function main(): Promise<void> {
  const configPath = process.argv[2];
  if (!configPath) {
    console.error("Usage: npm run probe -- <path-to-target-config.json>");
    process.exitCode = 1;
    return;
  }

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

import { z } from "zod";

export const RUNNER_HINTS_SCHEMA_VERSION = "1.0.0";

export const ProfileSchema = z.object({
  name: z.string().min(1),
  headers: z.record(z.string(), z.string()).default({}),
});

export const PacingStepSchema = z.object({
  delayMs: z.number().int().min(0),
  count: z.number().int().min(1),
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
  networkLabel: z.string().min(1),
  caps: z.object({
    maxRequests: z.number().int().min(1),
    timeoutMs: z.number().int().min(100),
    abortOnChallenge: z.boolean().default(true),
    abortOnRateLimit: z.boolean().default(true),
  }),
  routes: z
    .record(z.string().min(1), z.string().min(1))
    .refine((routes) => Object.keys(routes).length > 0, {
      message: "routes must contain at least one route",
    }),
  profiles: z.array(ProfileSchema).min(1),
  pacingLadder: z.array(PacingStepSchema).default([]),
});

export type Profile = z.infer<typeof ProfileSchema>;
export type PacingStep = z.infer<typeof PacingStepSchema>;
export type TargetConfig = z.infer<typeof TargetConfigSchema>;

export type BlockClassification =
  | "open"
  | "challenge"
  | "rate_limit"
  | "forbidden_or_waf"
  | "server_error"
  | "unreachable";

export type ProbePhase = "matrix" | "pacing";

export interface ProbeObservation {
  phase: ProbePhase;
  requestIndex: number;
  profile: string;
  route: string;
  url: string;
  timestamp: string;
  delayBeforeMs?: number;
  status: number | null;
  classification: BlockClassification;
  durationMs: number;
  byteLength: number;
  headers: Record<string, string>;
  error?: string;
}

export interface RunnerHints {
  schemaVersion: string;
  targetId: string;
  generatedAt: string;
  needsWebviewOrSession: boolean;
  requiresBrowserHeaders: boolean;
  rateLimited: boolean;
  suggestedMinDelayMs: number;
  notes: string[];
}

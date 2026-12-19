/**
 * Airlock contracts: governed live access to Postgres databases, sandboxed infra CLIs,
 * scoped external MCP proxies, and zero-deploy Live Observations — with per-user permissions,
 * credential-level read/write separation, PII/secret redaction, and human write approvals.
 */
import { z } from "zod";

export const AIRLOCK_MODULES = ["sql", "cli", "mcp", "observe"] as const;
export type AirlockModule = (typeof AIRLOCK_MODULES)[number];

export const AIRLOCK_TARGET_KINDS = ["postgres", "cli", "mcp", "observe"] as const;
export type AirlockTargetKind = (typeof AIRLOCK_TARGET_KINDS)[number];

export const AIRLOCK_PROVIDERS = [
  "postgres",
  "hetzner",
  "cloudflare",
  "aws",
  "fly",
  "ssh",
  "custom_cli",
  "datadog_mcp",
  "sentry_mcp",
  "grafana_mcp",
  "custom_mcp",
  "observe_node",
  "observe_python",
] as const;
export type AirlockProvider = (typeof AIRLOCK_PROVIDERS)[number];

export const AIRLOCK_CLI_PROVIDERS = ["hetzner", "cloudflare", "aws", "fly", "ssh", "custom_cli"] as const;
export type AirlockCliProvider = (typeof AIRLOCK_CLI_PROVIDERS)[number];

export const AIRLOCK_PERMISSION_LEVELS = ["none", "read", "propose", "approve"] as const;
export type AirlockPermissionLevel = (typeof AIRLOCK_PERMISSION_LEVELS)[number];

export const AIRLOCK_EXECUTION_MODES = ["read", "write"] as const;
export type AirlockExecutionMode = (typeof AIRLOCK_EXECUTION_MODES)[number];

export const AIRLOCK_CALLER_KINDS = ["human", "agent", "monitoring"] as const;
export type AirlockCallerKind = (typeof AIRLOCK_CALLER_KINDS)[number];

export const AIRLOCK_EXECUTION_STATUSES = [
  "pending_approval",
  "approved",
  "denied",
  "running",
  "succeeded",
  "failed",
  "expired",
] as const;
export type AirlockExecutionStatus = (typeof AIRLOCK_EXECUTION_STATUSES)[number];

export const AIRLOCK_DEFAULTS = {
  maxRows: 50,
  maxRowsLimit: 250,
  timeoutMs: 8_000,
  maxTimeoutMs: 30_000,
  maxOutputBytes: 64 * 1024,
  approvalTtlMinutes: 15,
} as const;

export const AIRLOCK_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;

/** Non-secret configuration stored on an Airlock target. */
export const airlockTargetConfigSchema = z.object({
  description: z.string().max(400).optional(),
  environment: z.enum(["development", "staging", "production"]).default("production"),
  region: z.string().max(80).optional(),
  accountId: z.string().max(120).optional(),
  sshHost: z.string().max(256).optional(),
  sshPort: z.number().int().min(1).max(65535).optional(),
  sshReadUser: z.string().max(64).optional(),
  sshWriteUser: z.string().max(64).optional(),
  /** Postgres read guardrails. */
  maxRows: z.number().int().min(1).max(AIRLOCK_DEFAULTS.maxRowsLimit).default(AIRLOCK_DEFAULTS.maxRows),
  timeoutMs: z.number().int().min(500).max(AIRLOCK_DEFAULTS.maxTimeoutMs).default(AIRLOCK_DEFAULTS.timeoutMs),
  maxOutputBytes: z.number().int().min(1024).max(256 * 1024).default(AIRLOCK_DEFAULTS.maxOutputBytes),
  denyTables: z.array(z.string().min(1).max(128)).max(100).default(["sessions", "oauth_tokens", "secrets", "environment_secrets"]),
  redactColumns: z.array(z.string().min(1).max(128)).max(100).default([]),
  redactPii: z.boolean().default(true),
  /** External MCP proxy target config. */
  mcpUrl: z.string().url().max(512).optional(),
  mcpAllowedReadTools: z.array(z.string().min(1).max(128)).max(100).default([]),
  mcpAllowedWriteTools: z.array(z.string().min(1).max(128)).max(100).default([]),
  mcpScopeHints: z.record(z.string().max(64), z.string().max(256)).default({}),
  /** Live Observations target config. */
  serviceName: z.string().min(1).max(128).optional(),
  requireApprovalForProbes: z.boolean().default(true),
  /** Agent policies. */
  allowAgents: z.boolean().default(true),
  allowAgentWrites: z.boolean().default(true),
});
export type AirlockTargetConfig = z.infer<typeof airlockTargetConfigSchema>;

/** Write-only credentials submitted when creating or updating a target. Never returned on reads. */
export const airlockCredentialPayloadSchema = z.object({
  readConnectionString: z.string().min(1).max(4096).optional(),
  writeConnectionString: z.string().min(1).max(4096).optional(),
  readEnv: z.record(z.string().min(1).max(128), z.string().max(4096)).optional(),
  writeEnv: z.record(z.string().min(1).max(128), z.string().max(4096)).optional(),
  mcpHeaders: z.record(z.string().min(1).max(128), z.string().max(4096)).optional(),
});
export type AirlockCredentialPayload = z.infer<typeof airlockCredentialPayloadSchema>;

export const createAirlockTargetSchema = z.object({
  slug: z.string().regex(AIRLOCK_SLUG_RE, "Slug must be lowercase alphanumeric with hyphens or underscores."),
  name: z.string().min(1).max(120),
  kind: z.enum(AIRLOCK_TARGET_KINDS),
  provider: z.enum(AIRLOCK_PROVIDERS),
  config: airlockTargetConfigSchema.partial().default({}),
  credentials: airlockCredentialPayloadSchema.optional(),
});
export type CreateAirlockTargetBody = z.infer<typeof createAirlockTargetSchema>;

export const airlockTargetViewSchema = z.object({
  id: z.string(),
  scopeId: z.string(),
  slug: z.string(),
  name: z.string(),
  kind: z.enum(AIRLOCK_TARGET_KINDS),
  provider: z.enum(AIRLOCK_PROVIDERS),
  config: airlockTargetConfigSchema,
  hasReadCredentials: z.boolean(),
  hasWriteCredentials: z.boolean(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type AirlockTargetView = z.infer<typeof airlockTargetViewSchema>;

export interface AirlockDbReadResult {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  rowCount: number;
  truncated: boolean;
  redactedColumns: string[];
  redactedMatches: number;
  durationMs: number;
}

export interface AirlockCliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  redactedMatches: number;
  durationMs: number;
}

export const airlockExecutionPayloadSchema = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("postgres"), sql: z.string().min(1).max(32_000) }),
  z.object({ kind: z.literal("cli"), argv: z.array(z.string().min(1).max(2048)).min(1).max(64) }),
  z.object({ kind: z.literal("mcp"), tool: z.string().min(1).max(128), args: z.record(z.unknown()).default({}) }),
  z.object({ kind: z.literal("observe"), action: z.enum(["publish", "stop"]), probeId: z.string().min(1).max(128), probeJson: z.string().max(16_384).optional() }),
]);
export type AirlockExecutionPayload = z.infer<typeof airlockExecutionPayloadSchema>;

export interface AirlockExecutionView {
  id: string;
  scopeId: string;
  targetId: string;
  targetSlug: string;
  mode: AirlockExecutionMode;
  status: AirlockExecutionStatus;
  callerKind: AirlockCallerKind;
  requestedBy: string | null;
  approvedBy: string | null;
  deniedBy: string | null;
  reason: string | null;
  payload: AirlockExecutionPayload;
  result: unknown;
  expiresAt: string | null;
  createdAt: string;
  decidedAt: string | null;
  completedAt: string | null;
}

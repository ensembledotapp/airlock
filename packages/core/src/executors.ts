/**
 * Pluggable executors for Airlock surfaces:
 * 1. Postgres (`PgAirlockPostgresExecutor`): `BEGIN TRANSACTION READ ONLY`, `statement_timeout`, SSRF `pinnedSocket`, redaction.
 * 2. CLI (`RemoteAirlockCliExecutor`): sends commands to the isolated `runner/server.mjs` container; never spawns local processes.
 * 3. External MCP proxy (`HttpAirlockMcpExecutor`): forwards JSON-RPC `tools/call` to Datadog/Sentry/Grafana/custom MCP servers
 *    with server-side headers + PII/secret redaction + output byte caps.
 */
import postgres from "postgres";
import type { AirlockCliResult, AirlockDbReadResult } from "@ensemble-airlock/contracts";
import { AirlockError } from "./errors.js";
import { checkPgTarget, pinnedSocket, type PgTargetGuardOptions } from "./pg-target-guard.js";
import { capOutputBytes, redactRows, redactText, redactValue, scrubSecretValues } from "./redaction.js";

export interface PostgresReadParams {
  connectionString: string;
  sql: string;
  maxRows: number;
  timeoutMs: number;
  maxOutputBytes: number;
  redactPii: boolean;
  redactColumns: readonly string[];
}

export interface PostgresWriteParams {
  connectionString: string;
  sql: string;
  timeoutMs: number;
  maxOutputBytes: number;
  redactPii: boolean;
  redactColumns: readonly string[];
}

export interface AirlockPostgresExecutor {
  queryReadOnly(params: PostgresReadParams): Promise<AirlockDbReadResult>;
  executeWrite(params: PostgresWriteParams): Promise<AirlockDbReadResult>;
}

export class PgAirlockPostgresExecutor implements AirlockPostgresExecutor {
  constructor(private readonly guard: PgTargetGuardOptions = {}) {}

  private async connect(connectionString: string, timeoutMs: number) {
    const target = await checkPgTarget(connectionString, this.guard);
    return postgres(connectionString, {
      max: 1,
      connect_timeout: Math.max(2, Math.ceil(timeoutMs / 1000)),
      idle_timeout: 5,
      socket: () => pinnedSocket(target),
    } as never);
  }

  async queryReadOnly(params: PostgresReadParams): Promise<AirlockDbReadResult> {
    const started = Date.now();
    const sqlClient = await this.connect(params.connectionString, params.timeoutMs);
    try {
      const trimmed = params.sql.trim().replace(/;+\s*$/, "");
      const bounded = /^\s*\(*\s*(?:SELECT|WITH)\b/i.test(trimmed)
        ? `SELECT * FROM (${trimmed}) AS _airlock_q LIMIT ${params.maxRows + 1}`
        : trimmed;
      const timeoutMs = Math.max(500, Math.floor(params.timeoutMs));
      const res = await sqlClient.begin("READ ONLY", async (tx) => {
        await tx.unsafe(`SET LOCAL statement_timeout = ${timeoutMs}`);
        await tx.unsafe("SET LOCAL default_transaction_read_only = on");
        return await tx.unsafe(bounded);
      });
      const allRows = Array.from(res) as Array<Record<string, unknown>>;
      const truncatedByRows = allRows.length > params.maxRows;
      const sliced = truncatedByRows ? allRows.slice(0, params.maxRows) : allRows;
      const columns = res.columns?.map((c) => c.name) ?? (sliced[0] ? Object.keys(sliced[0]) : []);
      const redacted = redactRows(columns, sliced, { redactPii: params.redactPii, extraColumns: params.redactColumns }, params.maxOutputBytes);
      return {
        columns,
        rows: redacted.rows,
        rowCount: redacted.rows.length,
        truncated: truncatedByRows || redacted.truncatedByBytes,
        redactedColumns: redacted.redactedColumns,
        redactedMatches: redacted.redactedMatches,
        durationMs: Date.now() - started,
      };
    } catch (err) {
      const code = (err as { code?: string })?.code;
      if (code === "57014") throw new AirlockError("timeout", `Query exceeded Airlock timeout (${params.timeoutMs}ms).`);
      if (code === "25006") throw new AirlockError("sql_not_read_only", "PostgreSQL rejected a write inside Airlock's READ ONLY transaction.");
      throw new AirlockError("execution_failed", `Airlock database query failed${code ? ` (SQLSTATE ${code})` : ""}.`);
    } finally {
      await sqlClient.end({ timeout: 2 }).catch(() => undefined);
    }
  }

  async executeWrite(params: PostgresWriteParams): Promise<AirlockDbReadResult> {
    const started = Date.now();
    const sqlClient = await this.connect(params.connectionString, params.timeoutMs);
    try {
      const timeoutMs = Math.max(500, Math.floor(params.timeoutMs));
      const res = await sqlClient.begin(async (tx) => {
        await tx.unsafe(`SET LOCAL statement_timeout = ${timeoutMs}`);
        return await tx.unsafe(params.sql);
      });
      const rows = Array.from(res) as Array<Record<string, unknown>>;
      const columns = res.columns?.map((c) => c.name) ?? (rows[0] ? Object.keys(rows[0]) : []);
      const redacted = redactRows(columns, rows, { redactPii: params.redactPii, extraColumns: params.redactColumns }, params.maxOutputBytes);
      return {
        columns,
        rows: redacted.rows,
        rowCount: redacted.rows.length,
        truncated: redacted.truncatedByBytes,
        redactedColumns: redacted.redactedColumns,
        redactedMatches: redacted.redactedMatches,
        durationMs: Date.now() - started,
      };
    } catch (err) {
      const code = (err as { code?: string })?.code;
      if (code === "57014") throw new AirlockError("timeout", `Write exceeded Airlock timeout (${params.timeoutMs}ms).`);
      throw new AirlockError("execution_failed", `Airlock database write failed${code ? ` (SQLSTATE ${code})` : ""}.`);
    } finally {
      await sqlClient.end({ timeout: 2 }).catch(() => undefined);
    }
  }
}

export interface CliRunParams {
  argv: string[];
  env: Record<string, string>;
  timeoutMs: number;
  maxOutputBytes: number;
  redactPii: boolean;
}

export interface AirlockCliExecutor {
  run(params: CliRunParams): Promise<AirlockCliResult>;
}

export class UnconfiguredAirlockCliExecutor implements AirlockCliExecutor {
  async run(): Promise<AirlockCliResult> {
    throw new AirlockError("runner_not_configured", "No Airlock CLI runner is configured (set AIRLOCK_RUNNER_URL and AIRLOCK_RUNNER_TOKEN).");
  }
}

export class RemoteAirlockCliExecutor implements AirlockCliExecutor {
  constructor(
    private readonly runnerUrl: string,
    private readonly runnerToken: string,
  ) {}

  async run(params: CliRunParams): Promise<AirlockCliResult> {
    const started = Date.now();
    const res = await fetch(`${this.runnerUrl.replace(/\/$/, "")}/run`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${this.runnerToken}`,
      },
      body: JSON.stringify({ argv: params.argv, env: params.env, timeoutMs: params.timeoutMs, maxOutputBytes: params.maxOutputBytes }),
      signal: AbortSignal.timeout(params.timeoutMs + 3_000),
    });
    if (!res.ok) {
      throw new AirlockError("execution_failed", `Airlock CLI runner returned HTTP ${res.status}.`);
    }
    const raw = (await res.json()) as { exitCode?: number; stdout?: string; stderr?: string; truncated?: boolean };
    const secrets = Object.values(params.env);
    const sOut = scrubSecretValues(raw.stdout ?? "", secrets);
    const sErr = scrubSecretValues(raw.stderr ?? "", secrets);
    const rOut = redactText(sOut.text, { redactPii: params.redactPii });
    const rErr = redactText(sErr.text, { redactPii: params.redactPii });
    const cOut = capOutputBytes(rOut.text, params.maxOutputBytes);
    const cErr = capOutputBytes(rErr.text, params.maxOutputBytes);
    return {
      exitCode: Number(raw.exitCode ?? 1),
      stdout: cOut.text,
      stderr: cErr.text,
      truncated: Boolean(raw.truncated || cOut.truncated || cErr.truncated),
      redactedMatches: sOut.matches + sErr.matches + rOut.matches + rErr.matches,
      durationMs: Date.now() - started,
    };
  }
}

export interface McpProxyCallParams {
  mcpUrl: string;
  headers: Record<string, string>;
  tool: string;
  args: Record<string, unknown>;
  timeoutMs: number;
  maxOutputBytes: number;
  redactPii: boolean;
}

export interface AirlockMcpProxyExecutor {
  callTool(params: McpProxyCallParams): Promise<{ content: unknown; redactedMatches: number; truncated: boolean; durationMs: number }>;
}

export class HttpAirlockMcpExecutor implements AirlockMcpProxyExecutor {
  async callTool(params: McpProxyCallParams) {
    const started = Date.now();
    const res = await fetch(params.mcpUrl, {
      method: "POST",
      headers: { "content-type": "application/json", ...params.headers },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: `airlock-${Date.now()}`,
        method: "tools/call",
        params: { name: params.tool, arguments: params.args },
      }),
      signal: AbortSignal.timeout(params.timeoutMs),
    });
    if (!res.ok) throw new AirlockError("execution_failed", `Upstream MCP server returned HTTP ${res.status}.`);
    const body = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (body.error) throw new AirlockError("execution_failed", `Upstream MCP error: ${body.error.message ?? "unknown"}`);
    const redacted = redactValue(body.result ?? null, { redactPii: params.redactPii });
    const serialized = JSON.stringify(redacted.value);
    const capped = capOutputBytes(serialized, params.maxOutputBytes);
    return {
      content: capped.truncated ? capped.text : redacted.value,
      redactedMatches: redacted.matches,
      truncated: capped.truncated,
      durationMs: Date.now() - started,
    };
  }
}

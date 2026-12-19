/**
 * Spec-compliant JSON-RPC 2.0 MCP tool registry for Airlock.
 * Dynamically registers ONLY the tools for the enabled modules (`sql`, `cli`, `mcp`, `observe`).
 */
import type { AirlockActor, AirlockService } from "@ensemble-airlock/core";
import type { TelemetryService } from "@ensemble-airlock/telemetry";

export interface McpToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  run: (actor: AirlockActor, args: Record<string, unknown>) => Promise<unknown>;
}

export function buildAirlockMcpTools(airlock: AirlockService, telemetry: TelemetryService | null): McpToolDef[] {
  const tools: McpToolDef[] = [
    {
      name: "airlock_targets_list",
      description: "List configured Airlock targets (Postgres, CLI, external MCP proxies, or Live Observation services).",
      inputSchema: { type: "object", properties: {} },
      run: (actor) => airlock.listTargets(actor),
    },
    {
      name: "airlock_executions_list",
      description: "List recent Airlock write proposals and their approval/execution status.",
      inputSchema: {
        type: "object",
        properties: { status: { type: "string", enum: ["pending_approval", "approved", "denied", "running", "succeeded", "failed", "expired"] } },
      },
      run: (actor, a) => airlock.listExecutions(actor, a.status as never),
    },
  ];

  if (airlock.enabledModules.has("sql")) {
    tools.push(
      {
        name: "airlock_sql_read",
        description: "Run a read-only SQL query against an Airlock Postgres target (guarded, row-capped, PII/secret-redacted).",
        inputSchema: {
          type: "object",
          required: ["target", "sql"],
          properties: { target: { type: "string" }, sql: { type: "string" } },
        },
        run: (actor, a) => airlock.readSql(actor, String(a.target), String(a.sql)),
      },
      {
        name: "airlock_sql_propose_write",
        description: "Propose a write SQL statement on an Airlock Postgres target for human approval.",
        inputSchema: {
          type: "object",
          required: ["target", "sql", "reason"],
          properties: { target: { type: "string" }, sql: { type: "string" }, reason: { type: "string" } },
        },
        run: (actor, a) => airlock.proposeWrite(actor, String(a.target), { kind: "postgres", sql: String(a.sql) }, String(a.reason)),
      },
    );
  }

  if (airlock.enabledModules.has("cli")) {
    tools.push(
      {
        name: "airlock_cli_read",
        description: "Run an allowlisted read-only infrastructure CLI command via the isolated Airlock runner.",
        inputSchema: {
          type: "object",
          required: ["target", "argv"],
          properties: { target: { type: "string" }, argv: { type: "array", items: { type: "string" } } },
        },
        run: (actor, a) => airlock.readCli(actor, String(a.target), (a.argv as string[]) ?? []),
      },
      {
        name: "airlock_cli_propose_write",
        description: "Propose an allowlisted mutating infrastructure CLI command for human approval.",
        inputSchema: {
          type: "object",
          required: ["target", "argv", "reason"],
          properties: { target: { type: "string" }, argv: { type: "array", items: { type: "string" } }, reason: { type: "string" } },
        },
        run: (actor, a) => airlock.proposeWrite(actor, String(a.target), { kind: "cli", argv: (a.argv as string[]) ?? [] }, String(a.reason)),
      },
    );
  }

  if (airlock.enabledModules.has("mcp")) {
    tools.push({
      name: "airlock_mcp_call",
      description: "Call an allowlisted tool on a connected external MCP server (e.g. Datadog, Sentry, Grafana) through Airlock's scoped proxy.",
      inputSchema: {
        type: "object",
        required: ["target", "tool"],
        properties: { target: { type: "string" }, tool: { type: "string" }, args: { type: "object" }, reason: { type: "string" } },
      },
      run: (actor, a) => airlock.callMcpTool(actor, String(a.target), String(a.tool), (a.args as Record<string, unknown>) ?? {}, a.reason ? String(a.reason) : undefined),
    });
  }

  if (airlock.enabledModules.has("observe")) {
    tools.push(
      {
        name: "observe_validate",
        description: "Validate a declarative Live Observation JSON spec before publishing.",
        inputSchema: { type: "object", required: ["spec"], properties: { spec: { type: "object" } } },
        run: async (_actor, a) => airlock.validateObservation(a.spec),
      },
      {
        name: "observe_publish",
        description: "Publish a zero-deploy Live Observation probe to a running service (instant in dev/staging; creates human approval in production).",
        inputSchema: {
          type: "object",
          required: ["spec"],
          properties: { spec: { type: "object" }, reason: { type: "string" } },
        },
        run: (actor, a) => airlock.publishObservation(actor, a.spec, { reason: a.reason ? String(a.reason) : undefined }),
      },
      {
        name: "observe_stop",
        description: "Stop an active Live Observation probe immediately.",
        inputSchema: { type: "object", required: ["id"], properties: { id: { type: "string" } } },
        run: (actor, a) => airlock.stopObservation(actor, String(a.id)),
      },
      {
        name: "observe_list",
        description: "List Live Observation probes (active, pending approval, stopped, expired).",
        inputSchema: { type: "object", properties: { service: { type: "string" }, environment: { type: "string" } } },
        run: (actor, a) => airlock.listObservations(actor, { service: a.service as string | undefined, environment: a.environment as string | undefined }),
      },
    );
    if (telemetry) {
      tools.push(
        {
          name: "telemetry_query_traces",
          description: "Query bounded recent traces/spans (filter by service, environment, observationId, status, minDurationMs).",
          inputSchema: {
            type: "object",
            properties: {
              service: { type: "string" },
              environment: { type: "string" },
              observationId: { type: "string" },
              status: { type: "string", enum: ["all", "ok", "error"] },
              sinceMinutes: { type: "number" },
              limit: { type: "number" },
            },
          },
          run: (_actor, a) => telemetry.queryTraces(a as never),
        },
        {
          name: "telemetry_query_logs",
          description: "Search bounded logs and Live Observation events.",
          inputSchema: {
            type: "object",
            properties: {
              service: { type: "string" },
              environment: { type: "string" },
              observationId: { type: "string" },
              severity: { type: "string", enum: ["debug", "info", "warn", "error"] },
              contains: { type: "string" },
              traceId: { type: "string" },
              sinceMinutes: { type: "number" },
              limit: { type: "number" },
            },
          },
          run: (_actor, a) => telemetry.queryLogs(a as never),
        },
        {
          name: "telemetry_query_errors",
          description: "List grouped recent errors across error spans and logs.",
          inputSchema: {
            type: "object",
            properties: {
              service: { type: "string" },
              environment: { type: "string" },
              observationId: { type: "string" },
              sinceMinutes: { type: "number" },
              limit: { type: "number" },
            },
          },
          run: (_actor, a) => telemetry.queryErrors(a as never),
        },
        {
          name: "telemetry_query_metrics",
          description: "Query recent metric points emitted by services or Live Observations.",
          inputSchema: {
            type: "object",
            properties: {
              service: { type: "string" },
              environment: { type: "string" },
              observationId: { type: "string" },
              name: { type: "string" },
              sinceMinutes: { type: "number" },
              limit: { type: "number" },
            },
          },
          run: (_actor, a) => telemetry.queryMetrics(a as never),
        },
        {
          name: "telemetry_preview_monitor",
          description: "Backtest / dry-run a proposed monitor condition over recent telemetry before creating an alert.",
          inputSchema: {
            type: "object",
            required: ["signal", "threshold"],
            properties: {
              service: { type: "string" },
              environment: { type: "string" },
              observationId: { type: "string" },
              signal: { type: "string", enum: ["error_count", "event_count", "p95_duration_ms"] },
              threshold: { type: "number" },
              windowMinutes: { type: "number" },
              bucketMinutes: { type: "number" },
            },
          },
          run: (_actor, a) => telemetry.previewMonitor(a as never),
        },
      );
    }
  }

  return tools;
}

export async function handleMcpJsonRpc(
  req: { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> },
  actor: AirlockActor,
  tools: readonly McpToolDef[],
) {
  const id = req.id ?? null;
  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "airlock", version: "0.1.0" },
      },
    };
  }
  if (req.method === "notifications/initialized") {
    return null;
  }
  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })),
      },
    };
  }
  if (req.method === "tools/call") {
    const name = String(req.params?.name ?? "");
    const args = (req.params?.arguments as Record<string, unknown>) ?? {};
    const tool = tools.find((t) => t.name === name);
    if (!tool) {
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown MCP tool "${name}"` } };
    }
    try {
      const data = await tool.run(actor, args);
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] },
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: JSON.stringify({ error: message }) }] },
      };
    }
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${String(req.method)}` } };
}

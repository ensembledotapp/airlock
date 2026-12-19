/**
 * Standalone, zero-framework HTTP + MCP server for Airlock OSS (`node:http`).
 * Supports modular activation (`modules: ["sql", "cli", "mcp", "observe"]` or any subset).
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { AIRLOCK_MODULES, type AirlockModule } from "@ensemble-airlock/contracts";
import {
  AesGcmEncryptor,
  AirlockError,
  AirlockService,
  buildTargetFromMcpPreset,
  listMcpIntegrationPresets,
  PostgresAirlockStore,
  RemoteAirlockCliExecutor,
  SqliteAirlockStore,
  WebhookApprovalNotifier,
  type AirlockActor,
  type AirlockApprovalNotifier,
  type AirlockStore,
  type PgTargetGuardOptions,
} from "@ensemble-airlock/core";
import {
  ClickHouseTelemetryStore,
  OtlpForwarder,
  SqliteTelemetryStore,
  TelemetryService,
  type TelemetryStore,
} from "@ensemble-airlock/telemetry";
import { buildAirlockMcpTools, handleMcpJsonRpc } from "./mcp.js";

export interface AirlockServerOptions {
  port?: number;
  host?: string;
  scopeId?: string;
  modules?: readonly AirlockModule[];
  /** SQLite file path (or `:memory:`) when `databaseUrl` is not set. */
  dbPath?: string;
  /** PostgreSQL connection string for production multi-replica control-plane persistence. */
  databaseUrl?: string;
  /** SQLite file path (or `:memory:`) for local telemetry when `clickhouseUrl` is not set. */
  telemetryDbPath?: string;
  /** ClickHouse HTTP URL (e.g. `http://clickhouse:8123`) for production telemetry persistence. */
  clickhouseUrl?: string;
  clickhouseDatabase?: string;
  clickhouseUser?: string;
  clickhousePassword?: string;
  /** Optional external OTLP/HTTP endpoint to forward incoming spans/logs/metrics (e.g. Datadog/Grafana/OTel Collector). */
  otlpForwardUrl?: string;
  otlpForwardHeaders?: Record<string, string>;
  /** Optional Slack/generic webhook URL for approval notifications. */
  webhookUrl?: string;
  webhookSecret?: string;
  encryptionSecret?: string;
  adminToken: string;
  agentToken: string;
  ingestToken?: string;
  runnerUrl?: string;
  runnerToken?: string;
  pgGuard?: PgTargetGuardOptions;
  store?: AirlockStore;
  telemetryStore?: TelemetryStore;
  notifier?: AirlockApprovalNotifier;
}

export interface RunningAirlockServer {
  url: string;
  server: Server;
  airlock: AirlockService;
  telemetry: TelemetryService | null;
  close(): Promise<void>;
}

function safeEq(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

async function readJson(req: IncomingMessage, maxBytes = 2 * 1024 * 1024): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += b.length;
    if (total > maxBytes) throw new AirlockError("invalid_input", "Request body too large.");
    chunks.push(b);
  }
  const text = Buffer.concat(chunks).toString("utf8").trim();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new AirlockError("invalid_input", "Request body must be valid JSON.");
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const data = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(data) });
  res.end(data);
}

export async function startAirlockServer(opts: AirlockServerOptions): Promise<RunningAirlockServer> {
  const modules = opts.modules && opts.modules.length > 0 ? opts.modules : AIRLOCK_MODULES;
  const scopeId = opts.scopeId ?? "default";

  let ownedSqliteStore: SqliteAirlockStore | null = null;
  let ownedPgStore: PostgresAirlockStore | null = null;
  let store: AirlockStore;
  if (opts.store) {
    store = opts.store;
  } else if (opts.databaseUrl) {
    ownedPgStore = new PostgresAirlockStore({ connectionString: opts.databaseUrl });
    await ownedPgStore.init();
    store = ownedPgStore;
  } else {
    ownedSqliteStore = new SqliteAirlockStore(opts.dbPath ?? ":memory:");
    store = ownedSqliteStore;
  }

  const observeEnabled = modules.includes("observe");
  let ownedSqliteTelStore: SqliteTelemetryStore | null = null;
  let telemetry: TelemetryService | null = null;
  if (observeEnabled) {
    let telStore: TelemetryStore;
    if (opts.telemetryStore) {
      telStore = opts.telemetryStore;
    } else if (opts.clickhouseUrl) {
      const ch = new ClickHouseTelemetryStore({
        url: opts.clickhouseUrl,
        database: opts.clickhouseDatabase,
        username: opts.clickhouseUser,
        password: opts.clickhousePassword,
      });
      await ch.init();
      telStore = ch;
    } else {
      ownedSqliteTelStore = new SqliteTelemetryStore(opts.telemetryDbPath ?? ":memory:");
      telStore = ownedSqliteTelStore;
    }
    const forwarder = opts.otlpForwardUrl
      ? new OtlpForwarder({ endpoint: opts.otlpForwardUrl, headers: opts.otlpForwardHeaders })
      : undefined;
    telemetry = new TelemetryService(telStore, forwarder);
  }

  const notifier =
    opts.notifier ??
    (opts.webhookUrl
      ? new WebhookApprovalNotifier({ url: opts.webhookUrl, secret: opts.webhookSecret })
      : undefined);

  const airlock = new AirlockService({
    store,
    encryptor: new AesGcmEncryptor(opts.encryptionSecret ?? opts.adminToken),
    enabledModules: modules,
    cli: opts.runnerUrl && opts.runnerToken ? new RemoteAirlockCliExecutor(opts.runnerUrl, opts.runnerToken) : undefined,
    pgGuard: opts.pgGuard,
    notifier,
  });

  const mcpTools = buildAirlockMcpTools(airlock, telemetry);

  const authActor = (req: IncomingMessage): { actor: AirlockActor | null; isIngest: boolean } => {
    const header = req.headers.authorization ?? "";
    const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
    if (!token) return { actor: null, isIngest: false };
    if (safeEq(token, opts.adminToken)) {
      return { actor: { scopeId, userId: "admin", callerKind: "human", role: "admin" }, isIngest: true };
    }
    if (safeEq(token, opts.agentToken)) {
      return { actor: { scopeId, userId: "agent", callerKind: "agent", role: "agent" }, isIngest: false };
    }
    if (opts.ingestToken && safeEq(token, opts.ingestToken)) {
      return { actor: null, isIngest: true };
    }
    return { actor: null, isIngest: false };
  };

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const method = (req.method ?? "GET").toUpperCase();

      if (method === "GET" && url.pathname === "/health") {
        return sendJson(res, 200, { ok: true, modules: [...airlock.enabledModules] });
      }

      const { actor, isIngest } = authActor(req);

      // ── OTLP Ingest & SDK Observation Polling (observe module) ────────────
      if (observeEnabled && telemetry) {
        if (method === "POST" && url.pathname === "/v1/traces") {
          if (!isIngest) return sendJson(res, 401, { error: "Unauthorized" });
          return sendJson(res, 200, await telemetry.ingestOtlpTraces(await readJson(req)));
        }
        if (method === "POST" && url.pathname === "/v1/logs") {
          if (!isIngest) return sendJson(res, 401, { error: "Unauthorized" });
          return sendJson(res, 200, await telemetry.ingestOtlpLogs(await readJson(req)));
        }
        if (method === "POST" && url.pathname === "/v1/metrics") {
          if (!isIngest) return sendJson(res, 401, { error: "Unauthorized" });
          return sendJson(res, 200, await telemetry.ingestOtlpMetrics(await readJson(req)));
        }
        if (method === "GET" && url.pathname === "/api/observations/poll") {
          if (!isIngest) return sendJson(res, 401, { error: "Unauthorized" });
          const service = url.searchParams.get("service") ?? "";
          const environment = url.searchParams.get("environment") ?? "development";
          if (!service) return sendJson(res, 400, { error: "Missing service query parameter" });
          return sendJson(res, 200, await airlock.pollObservations(scopeId, service, environment));
        }
      }

      if (!actor) return sendJson(res, 401, { error: "Unauthorized" });

      // ── MCP Streamable HTTP endpoint ──────────────────────────────────────
      if (method === "POST" && url.pathname === "/mcp") {
        const rpc = (await readJson(req)) as { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> };
        const reply = await handleMcpJsonRpc(rpc, actor, mcpTools);
        if (reply === null) {
          res.writeHead(204);
          res.end();
          return;
        }
        return sendJson(res, 200, reply);
      }

      // ── Targets & MCP Catalog Presets ─────────────────────────────────────
      if (method === "GET" && url.pathname === "/api/mcp-presets") {
        return sendJson(res, 200, { presets: listMcpIntegrationPresets() });
      }
      if (method === "POST" && url.pathname === "/api/targets/from-preset") {
        const b = (await readJson(req)) as {
          preset: string;
          mcpUrl: string;
          slug?: string;
          name?: string;
          extraReadTools?: string[];
          extraWriteTools?: string[];
        };
        const spec = buildTargetFromMcpPreset(b.preset, b);
        return sendJson(res, 201, { target: await airlock.createTarget(actor, spec) });
      }
      if (method === "GET" && url.pathname === "/api/targets") {
        return sendJson(res, 200, { targets: await airlock.listTargets(actor) });
      }
      if (method === "POST" && url.pathname === "/api/targets") {
        const body = (await readJson(req)) as Record<string, unknown>;
        return sendJson(res, 201, { target: await airlock.createTarget(actor, body as never) });
      }

      // ── SQL / CLI / MCP execution & approvals ────────────────────────────
      if (method === "POST" && url.pathname === "/api/sql/read") {
        const b = (await readJson(req)) as { target: string; sql: string };
        return sendJson(res, 200, await airlock.readSql(actor, b.target, b.sql));
      }
      if (method === "POST" && url.pathname === "/api/sql/propose") {
        const b = (await readJson(req)) as { target: string; sql: string; reason?: string };
        return sendJson(res, 202, { execution: await airlock.proposeWrite(actor, b.target, { kind: "postgres", sql: b.sql }, b.reason ?? "") });
      }
      if (method === "POST" && url.pathname === "/api/cli/read") {
        const b = (await readJson(req)) as { target: string; argv: string[] };
        return sendJson(res, 200, await airlock.readCli(actor, b.target, b.argv));
      }
      if (method === "POST" && url.pathname === "/api/cli/propose") {
        const b = (await readJson(req)) as { target: string; argv: string[]; reason?: string };
        return sendJson(res, 202, { execution: await airlock.proposeWrite(actor, b.target, { kind: "cli", argv: b.argv }, b.reason ?? "") });
      }
      if (method === "GET" && url.pathname === "/api/executions") {
        const status = url.searchParams.get("status") ?? undefined;
        return sendJson(res, 200, { executions: await airlock.listExecutions(actor, status as never) });
      }
      const approveMatch = /^\/api\/executions\/([^/]+)\/approve$/.exec(url.pathname);
      if (method === "POST" && approveMatch) {
        return sendJson(res, 200, { execution: await airlock.approveExecution(actor, decodeURIComponent(approveMatch[1]!)) });
      }
      const denyMatch = /^\/api\/executions\/([^/]+)\/deny$/.exec(url.pathname);
      if (method === "POST" && denyMatch) {
        return sendJson(res, 200, { execution: await airlock.denyExecution(actor, decodeURIComponent(denyMatch[1]!)) });
      }

      // ── Live Observations API ─────────────────────────────────────────────
      if (method === "POST" && url.pathname === "/api/observations/validate") {
        return sendJson(res, 200, airlock.validateObservation(await readJson(req)));
      }
      if (method === "POST" && url.pathname === "/api/observations") {
        const b = (await readJson(req)) as { spec?: unknown; reason?: string; targetSlug?: string };
        const spec = b.spec ?? b;
        const result = await airlock.publishObservation(actor, spec, { reason: b.reason, targetSlug: b.targetSlug });
        return sendJson(res, result.status === "pending_approval" ? 202 : 200, result);
      }
      if (method === "GET" && url.pathname === "/api/observations") {
        return sendJson(res, 200, {
          observations: await airlock.listObservations(actor, {
            service: url.searchParams.get("service") ?? undefined,
            environment: url.searchParams.get("environment") ?? undefined,
          }),
        });
      }
      const stopMatch = /^\/api\/observations\/([^/]+)\/stop$/.exec(url.pathname);
      if (method === "POST" && stopMatch) {
        return sendJson(res, 200, { observation: await airlock.stopObservation(actor, decodeURIComponent(stopMatch[1]!)) });
      }

      // ── Bounded Telemetry Queries ─────────────────────────────────────────
      if (observeEnabled && telemetry) {
        if (method === "POST" && url.pathname === "/api/telemetry/traces") {
          return sendJson(res, 200, { traces: await telemetry.queryTraces((await readJson(req)) as never) });
        }
        if (method === "POST" && url.pathname === "/api/telemetry/logs") {
          return sendJson(res, 200, { logs: await telemetry.queryLogs((await readJson(req)) as never) });
        }
        if (method === "POST" && url.pathname === "/api/telemetry/errors") {
          return sendJson(res, 200, { errors: await telemetry.queryErrors((await readJson(req)) as never) });
        }
        if (method === "POST" && url.pathname === "/api/telemetry/metrics") {
          return sendJson(res, 200, { metrics: await telemetry.queryMetrics((await readJson(req)) as never) });
        }
        if (method === "POST" && url.pathname === "/api/telemetry/monitor-preview") {
          return sendJson(res, 200, await telemetry.previewMonitor((await readJson(req)) as never));
        }
      }

      if (method === "GET" && url.pathname === "/api/audit") {
        return sendJson(res, 200, { events: await airlock.listAudit(actor) });
      }

      return sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      if (err instanceof AirlockError) {
        return sendJson(res, err.statusCode, { error: { code: err.code, reason: err.reasonCode, message: err.message, details: err.details } });
      }
      return sendJson(res, 500, { error: { code: "airlock/internal", message: err instanceof Error ? err.message : String(err) } });
    }
  });

  const host = opts.host ?? "127.0.0.1";
  const port = opts.port ?? 7440;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  const url = `http://${host}:${actualPort}`;

  return {
    url,
    server,
    airlock,
    telemetry,
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      ownedSqliteStore?.close();
      await ownedPgStore?.close();
      ownedSqliteTelStore?.close();
    },
  };
}

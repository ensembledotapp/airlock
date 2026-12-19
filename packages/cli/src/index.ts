#!/usr/bin/env node
/**
 * Airlock CLI:
 *   airlock serve [--port 7440] [--modules sql,cli,mcp,observe] [--db airlock.db]
 *   airlock mcp [--url http://127.0.0.1:7440] [--token ...]          (stdio JSON-RPC bridge for Claude Code / Cursor / Codex)
 *   airlock probe publish <file.json> | stop <id> | list
 *   airlock query traces|logs|errors|metrics [--service ...] [--obs ...]
 *   airlock sql <target> "<query>"
 *   airlock approve <execution-id> | deny <execution-id>
 */
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { AIRLOCK_MODULES, type AirlockModule } from "@ensemble-airlock/contracts";
import { startAirlockServer } from "@ensemble-airlock/server";

function arg(args: string[], name: string, fallback?: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx >= 0 && args[idx + 1] && !args[idx + 1]!.startsWith("--")) return args[idx + 1];
  const eq = args.find((a) => a.startsWith(`${name}=`));
  if (eq) return eq.slice(name.length + 1);
  return fallback;
}

function parseModules(raw?: string): AirlockModule[] {
  if (!raw) return [...AIRLOCK_MODULES];
  const parts = raw.split(",").map((s) => s.trim()).filter(Boolean);
  for (const p of parts) {
    if (!(AIRLOCK_MODULES as readonly string[]).includes(p)) {
      throw new Error(`Unknown module "${p}". Valid modules: ${AIRLOCK_MODULES.join(", ")}`);
    }
  }
  return parts as AirlockModule[];
}

async function apiCall(baseUrl: string, token: string, method: string, path: string, body?: unknown) {
  const res = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
    method,
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    console.error(JSON.stringify(data, null, 2));
    process.exit(1);
  }
  return data;
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];
  const baseUrl = arg(args, "--url", process.env.AIRLOCK_URL ?? "http://127.0.0.1:7440")!;
  const token = arg(args, "--token", process.env.AIRLOCK_TOKEN ?? "airlock-dev-admin")!;

  if (!cmd || cmd === "help" || cmd === "--help") {
    console.log(`Airlock CLI — Safe production access & zero-deploy Live Observations for AI agents

Commands:
  airlock serve [--port 7440] [--modules sql,cli,mcp,observe] [--db ./airlock.db]
  airlock mcp   [--url http://127.0.0.1:7440] [--token <agent-token>]
  airlock probe publish <probe.json> | stop <id> | list
  airlock query traces|logs|errors|metrics [--service <name>] [--obs <id>]
  airlock sql   <target> "<SELECT ...>"
  airlock approve <execution-id>
  airlock deny    <execution-id>`);
    return;
  }

  if (cmd === "serve") {
    const port = Number(arg(args, "--port", process.env.AIRLOCK_PORT ?? "7440"));
    const host = arg(args, "--host", process.env.AIRLOCK_HOST ?? "127.0.0.1")!;
    const modules = parseModules(arg(args, "--modules", process.env.AIRLOCK_MODULES));
    const dbPath = arg(args, "--db", process.env.AIRLOCK_DB_PATH ?? ":memory:")!;
    const telemetryDbPath = arg(args, "--telemetry-db", process.env.AIRLOCK_TELEMETRY_DB_PATH ?? (dbPath === ":memory:" ? ":memory:" : `${dbPath}.telemetry`))!;
    const adminToken = process.env.AIRLOCK_ADMIN_TOKEN ?? "airlock-dev-admin";
    const agentToken = process.env.AIRLOCK_AGENT_TOKEN ?? "airlock-dev-agent";
    const ingestToken = process.env.AIRLOCK_INGEST_TOKEN ?? "airlock-dev-ingest";

    const running = await startAirlockServer({
      host,
      port,
      modules,
      dbPath,
      databaseUrl: arg(args, "--database-url", process.env.AIRLOCK_DATABASE_URL),
      telemetryDbPath,
      clickhouseUrl: arg(args, "--clickhouse-url", process.env.AIRLOCK_CLICKHOUSE_URL),
      clickhouseDatabase: process.env.AIRLOCK_CLICKHOUSE_DATABASE,
      clickhouseUser: process.env.AIRLOCK_CLICKHOUSE_USER,
      clickhousePassword: process.env.AIRLOCK_CLICKHOUSE_PASSWORD,
      otlpForwardUrl: process.env.AIRLOCK_OTLP_FORWARD_URL,
      webhookUrl: process.env.AIRLOCK_WEBHOOK_URL,
      webhookSecret: process.env.AIRLOCK_WEBHOOK_SECRET,
      encryptionSecret: process.env.AIRLOCK_MASTER_KEY ?? adminToken,
      adminToken,
      agentToken,
      ingestToken,
      runnerUrl: process.env.AIRLOCK_RUNNER_URL,
      runnerToken: process.env.AIRLOCK_RUNNER_TOKEN,
      pgGuard: { allowPrivate: process.env.AIRLOCK_ALLOW_PRIVATE_PG === "1" },
    });
    console.log(`Airlock listening on ${running.url} (modules: ${[...running.airlock.enabledModules].join(", ")})`);
    console.log(`  MCP endpoint: ${running.url}/mcp`);
    if (running.airlock.enabledModules.has("observe")) {
      console.log(`  OTLP ingest:  ${running.url}/v1/{traces,logs,metrics}`);
    }
    return;
  }

  if (cmd === "mcp") {
    // Stdio JSON-RPC 2.0 bridge -> Airlock server's /mcp endpoint (plugs into Claude Code / Cursor / Codex)
    const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
    for await (const line of rl) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const res = await fetch(`${baseUrl.replace(/\/$/, "")}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
          body: trimmed,
        });
        if (res.status === 204) continue;
        const out = await res.text();
        if (out) process.stdout.write(`${out}\n`);
      } catch (err) {
        process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32000, message: String(err) } })}\n`);
      }
    }
    return;
  }

  if (cmd === "probe") {
    const sub = args[1];
    if (sub === "publish") {
      const file = args[2];
      if (!file) throw new Error("Usage: airlock probe publish <probe.json>");
      const spec = JSON.parse(readFileSync(file, "utf8"));
      console.log(JSON.stringify(await apiCall(baseUrl, token, "POST", "/api/observations", { spec }), null, 2));
    } else if (sub === "stop") {
      const id = args[2];
      if (!id) throw new Error("Usage: airlock probe stop <id>");
      console.log(JSON.stringify(await apiCall(baseUrl, token, "POST", `/api/observations/${encodeURIComponent(id)}/stop`), null, 2));
    } else {
      console.log(JSON.stringify(await apiCall(baseUrl, token, "GET", "/api/observations"), null, 2));
    }
    return;
  }

  if (cmd === "query") {
    const kind = args[1] ?? "errors";
    const filter = {
      ...(arg(args, "--service") ? { service: arg(args, "--service") } : {}),
      ...(arg(args, "--env") ? { environment: arg(args, "--env") } : {}),
      ...(arg(args, "--obs") ? { observationId: arg(args, "--obs") } : {}),
      ...(arg(args, "--since") ? { sinceMinutes: Number(arg(args, "--since")) } : {}),
      ...(arg(args, "--limit") ? { limit: Number(arg(args, "--limit")) } : {}),
    };
    console.log(JSON.stringify(await apiCall(baseUrl, token, "POST", `/api/telemetry/${kind}`, filter), null, 2));
    return;
  }

  if (cmd === "sql") {
    const target = args[1];
    const sql = args[2];
    if (!target || !sql) throw new Error('Usage: airlock sql <target> "<SELECT ...>"');
    console.log(JSON.stringify(await apiCall(baseUrl, token, "POST", "/api/sql/read", { target, sql }), null, 2));
    return;
  }

  if (cmd === "approve" || cmd === "deny") {
    const id = args[1];
    if (!id) throw new Error(`Usage: airlock ${cmd} <execution-id>`);
    console.log(JSON.stringify(await apiCall(baseUrl, token, "POST", `/api/executions/${encodeURIComponent(id)}/${cmd}`), null, 2));
    return;
  }

  throw new Error(`Unknown command "${cmd}". Run "airlock --help".`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});

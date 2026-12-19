# Airlock by Ensemble

**The open-source firewall and zero-deploy live telemetry layer between AI coding agents and production.**

Airlock gives Claude Code, Cursor, Codex, and custom agents safe, auditable production capabilities — and lets you enable **only the modules you want**:

- **Airlock only (`--modules=sql,cli,mcp`):** Safe read-only Postgres queries, sandboxed infra CLIs, and scoped external MCP proxies (Datadog, Sentry, Grafana) with PII/secret redaction and human-approved writes. Zero observability overhead.
- **Live Observations only (`--modules=observe`):** Attach declarative runtime probes to running Node.js/TS services without code changes or redeploys, emit standard OTLP, and query bounded telemetry over MCP.
- **Full stack (`--modules=sql,cli,mcp,observe`):** One unified policy, redaction, human-approval, audit log, and MCP server.

---

## Quick Start

```bash
pnpm install
pnpm test
pnpm demo   # 10-second end-to-end Live Observation + prod approval + PII redaction demo
```

### Run Airlock only (no observability)
```bash
pnpm --filter @ensemble-airlock/cli exec tsx src/index.ts serve --modules=sql,cli,mcp
```

### Run Live Observations only
```bash
pnpm --filter @ensemble-airlock/cli exec tsx src/index.ts serve --modules=observe
```

### Zero-code-change Node.js instrumentation
```bash
AIRLOCK_SERVICE=checkout-api \
AIRLOCK_CONTROL_URL=http://127.0.0.1:7440 \
AIRLOCK_API_KEY=airlock-dev-ingest \
  node --import @ensemble-airlock/observe-node/register server.mjs
```

### Connect to Claude Code / Cursor via MCP
```json
{
  "mcpServers": {
    "airlock": {
      "command": "airlock",
      "args": ["mcp", "--url", "http://127.0.0.1:7440", "--token", "airlock-dev-agent"]
    }
  }
}
```

---

## Packages

| Package | License | Purpose |
|---|---|---|
| `@ensemble-airlock/contracts` | MIT | Zod schemas for targets, declarative Live Observations, bounded OTLP queries |
| `@ensemble-airlock/core` | Apache-2.0 | SQL read-only guard, SSRF `pinnedSocket`, CLI allowlist policy, PII/secret redaction, approvals, SQLite/Memory stores |
| `@ensemble-airlock/observe-node` | MIT | Node.js/TS Live Observations SDK (safe getter-skipping path reads, AST load hook + Vite plugin, rate/CPU breaker, OTLP HTTP) |
| `@ensemble-airlock/telemetry` | Apache-2.0 | OTLP HTTP `/v1/{traces,logs,metrics}` ingest, bounded agent queries, monitor backtesting |
| `@ensemble-airlock/server` | Apache-2.0 | Modular HTTP + MCP server |
| `@ensemble-airlock/cli` | Apache-2.0 | CLI & stdio MCP bridge |
| `runner/` | Apache-2.0 | Stateless isolated CLI executor container |

---

## Multi-Language SDK Protocol

Live Observations are **100% language-agnostic** over two standard endpoints:
1. `GET /api/observations/poll?service=<name>&environment=<env>` — declarative JSON specs (`target.module`, `target.symbol`, `at`, `when`, `capture`, `emit`, `ttlSeconds`)
2. `POST /v1/{traces,logs,metrics}` — standard OpenTelemetry OTLP/HTTP JSON

Adding Python (`sys.monitoring`), Java (`javaagent`), Ruby (`TracePoint`), or Go/Rust SDKs requires zero server changes.

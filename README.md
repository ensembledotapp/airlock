# Airlock

**Open-source governed production access and zero-deploy Live Observations for AI coding agents — by [Ensemble](https://shipensemble.com).**

Works standalone with **any** coding agent (Claude Code, Cursor, Codex, custom MCP clients) over MCP/HTTP/CLI, and embeds cleanly into host applications.

## Four Modular Surfaces (`--modules=...`)

Enable all four (default) or any independent subset with zero unused overhead:

| Module | What it gives AI agents | Safety & Governance |
| --- | --- | --- |
| **`sql`** | Read-only Postgres queries (`SELECT` / `EXPLAIN`) + human-approved writes | AST/lexer read-only SQL guard, `denyTables`, SSRF IP pinning, row/byte/timeout caps, automatic PII & secret redaction |
| **`cli`** | Allowlisted infra CLI reads (`aws`, `hcloud`, `wrangler`, `fly`, `kubectl`, `terraform`) + human-approved writes/SSH | Per-binary subcommand & flag allowlists, secret-bearing command refusals, disposable-UID `airlock-runner` container |
| **`mcp`** | Scoped proxy for external MCP servers (presets for Datadog, Sentry, Grafana, CloudWatch, PagerDuty, Linear) | Server-side credentials, per-tool read vs human-approved write allowlists, output redaction & byte caps |
| **`observe`** | Zero-deploy **Live Observations** (declarative runtime probes) + OTLP ingest + bounded agent telemetry queries & monitor backtests | Zero `eval`, safe side-effect-free path reads, PII/secret redaction, mandatory TTLs, rate + CPU circuit breaker, human approval gate for production probes |

```bash
# Airlock only (zero observability routes, tools, or telemetry DB):
airlock serve --modules=sql,cli,mcp

# Live Observations & OTLP only:
airlock serve --modules=observe

# Everything together (default):
airlock serve
```

## Quickstart

```bash
pnpm install
pnpm build
pnpm demo
```

Or run the containerized stack:

```bash
docker compose up --build
```

## Storage & Credentials

- **Zero external DBs required out of the box:** uses built-in Node 22 SQLite (`AIRLOCK_DB_PATH` + `AIRLOCK_TELEMETRY_DB_PATH`).
- **Production HA / multi-replica:**
  - Set `AIRLOCK_DATABASE_URL=postgres://...` to use `PostgresAirlockStore`.
  - Set `AIRLOCK_CLICKHOUSE_URL=http://...` to use `ClickHouseTelemetryStore`, and/or `AIRLOCK_OTLP_FORWARD_URL=http://...` to forward OTLP to Datadog, Grafana, or an OTel Collector.
- **Credentials at rest:** target read/write credentials are stored separately and encrypted with **AES-256-GCM** using `AIRLOCK_MASTER_KEY` (held only in env / your secret manager, never written to the DB).
- **Approval webhooks (headless):** set `AIRLOCK_WEBHOOK_URL` (Slack-compatible + structured JSON) and optional `AIRLOCK_WEBHOOK_SECRET` (HMAC-SHA256 `X-Airlock-Signature-256`).

## Live Observations SDKs (MIT, zero-deploy protocol)

All SDKs speak the exact same wire protocol (`GET /api/observations/poll` + standard OTLP/HTTP JSON `/v1/{traces,logs,metrics}`):

| Language | Package / Path | Runtime Hook | External Deps |
| --- | --- | --- | --- |
| **Node.js / TypeScript** | [`packages/observe-node`](packages/observe-node) (`@ensemble-airlock/observe-node`) | Node 22 `--import .../register` (`registerHooks`), Vite, esbuild, Webpack/Next.js, `observeFn` | `typescript` (AST transform) |
| **Python 3.9–3.12+** | [`sdks/python`](sdks/python) (`airlock-observe`) | PEP 669 `sys.monitoring` (zero-code-change on 3.12+) + `@observe` | **None** (stdlib) |
| **Go 1.21+** | [`sdks/go`](sdks/go) (`github.com/ensembledotapp/airlock/sdks/go`) | `observe.Observe` / `rt.Enter` + `context.Context` W3C `traceparent` | **None** (stdlib) |
| **Rust** | [`sdks/rust`](sdks/rust) (`airlock-observe`, `#![forbid(unsafe_code)]`) | `rt.observe(...)` (zero-alloc idle fast path) | **None** (stdlib) |
| **Ruby 2.6+** | [`sdks/ruby`](sdks/ruby) (`airlock-observe`) | Built-in `TracePoint` (zero-code-change) | **None** (stdlib) |

## License

- Core, telemetry, server, CLI, runner: **Apache-2.0**
- Contracts & all Live Observations SDKs: **MIT**

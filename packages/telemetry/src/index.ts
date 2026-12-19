/**
 * OTLP/HTTP JSON ingest parser + pluggable TelemetryStore (`SqliteTelemetryStore` using Node 22 `node:sqlite`)
 * + bounded agent-first query engine + monitor backtesting/preview.
 */
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  errorsQuerySchema,
  logsQuerySchema,
  metricsQuerySchema,
  monitorPreviewSchema,
  TELEMETRY_LIMITS,
  tracesQuerySchema,
  type ErrorGroupView,
  type ErrorsQuery,
  type LogRecordView,
  type LogsQuery,
  type MetricPointView,
  type MetricsQuery,
  type MonitorPreviewRequest,
  type MonitorPreviewResult,
  type TracesQuery,
  type TraceSummary,
} from "@ensemble-airlock/contracts";

type OtlpAnyValue = { stringValue?: string; intValue?: string | number; doubleValue?: number; boolValue?: boolean };
type OtlpKeyValue = { key: string; value?: OtlpAnyValue };

function decodeAttrs(kvs?: readonly OtlpKeyValue[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const kv of kvs ?? []) {
    const v = kv.value;
    if (!v) continue;
    if (v.stringValue !== undefined) out[kv.key] = v.stringValue;
    else if (v.boolValue !== undefined) out[kv.key] = v.boolValue;
    else if (v.doubleValue !== undefined) out[kv.key] = v.doubleValue;
    else if (v.intValue !== undefined) out[kv.key] = Number(v.intValue);
  }
  return out;
}

function nanoToIso(nano?: string | number): string {
  if (!nano) return new Date().toISOString();
  try {
    const ms = Number(BigInt(String(nano)) / 1_000_000n);
    return Number.isFinite(ms) && ms > 0 ? new Date(ms).toISOString() : new Date().toISOString();
  } catch {
    return new Date().toISOString();
  }
}

function nanoDurationMs(start?: string | number, end?: string | number): number {
  if (!start || !end) return 0;
  try {
    const diff = BigInt(String(end)) - BigInt(String(start));
    return Math.max(0, Number(diff) / 1_000_000);
  } catch {
    return 0;
  }
}

export interface TelemetryStore {
  insertSpans(spans: readonly TraceSummary[]): Promise<void>;
  insertLogs(logs: readonly LogRecordView[]): Promise<void>;
  insertMetrics(metrics: readonly MetricPointView[]): Promise<void>;
  queryTraces(q: TracesQuery): Promise<TraceSummary[]>;
  getTrace(traceId: string): Promise<{ spans: TraceSummary[]; logs: LogRecordView[] }>;
  queryLogs(q: LogsQuery): Promise<LogRecordView[]>;
  queryErrors(q: ErrorsQuery): Promise<ErrorGroupView[]>;
  queryMetrics(q: MetricsQuery): Promise<MetricPointView[]>;
}

export class SqliteTelemetryStore implements TelemetryStore {
  private readonly db: DatabaseSync;

  constructor(dbPath = ":memory:") {
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS spans (
        trace_id TEXT NOT NULL,
        span_id TEXT PRIMARY KEY,
        parent_span_id TEXT,
        service TEXT NOT NULL,
        environment TEXT NOT NULL,
        name TEXT NOT NULL,
        status TEXT NOT NULL,
        duration_ms REAL NOT NULL,
        started_at TEXT NOT NULL,
        observation_id TEXT,
        attributes_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_spans_time ON spans(started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_spans_obs ON spans(observation_id, started_at DESC);

      CREATE TABLE IF NOT EXISTS logs (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        service TEXT NOT NULL,
        environment TEXT NOT NULL,
        severity TEXT NOT NULL,
        body TEXT NOT NULL,
        trace_id TEXT,
        span_id TEXT,
        observation_id TEXT,
        attributes_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_logs_time ON logs(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_logs_obs ON logs(observation_id, timestamp DESC);

      CREATE TABLE IF NOT EXISTS metrics (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        service TEXT NOT NULL,
        environment TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        value REAL NOT NULL,
        observation_id TEXT,
        attributes_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_metrics_time ON metrics(timestamp DESC);
    `);
  }

  close(): void {
    this.db.close();
  }

  async insertSpans(spans: readonly TraceSummary[]): Promise<void> {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO spans (trace_id, span_id, parent_span_id, service, environment, name, status, duration_ms, started_at, observation_id, attributes_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const s of spans) {
      stmt.run(s.traceId, s.spanId, s.parentSpanId, s.service, s.environment, s.name, s.status, s.durationMs, s.startedAt, s.observationId, JSON.stringify(s.attributes));
    }
  }

  async insertLogs(logs: readonly LogRecordView[]): Promise<void> {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO logs (id, timestamp, service, environment, severity, body, trace_id, span_id, observation_id, attributes_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const l of logs) {
      stmt.run(l.id, l.timestamp, l.service, l.environment, l.severity, l.body.slice(0, TELEMETRY_LIMITS.maxBodyChars), l.traceId, l.spanId, l.observationId, JSON.stringify(l.attributes));
    }
  }

  async insertMetrics(metrics: readonly MetricPointView[]): Promise<void> {
    const stmt = this.db.prepare(`
      INSERT INTO metrics (id, timestamp, service, environment, name, kind, value, observation_id, attributes_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const m of metrics) {
      stmt.run(randomUUID(), m.timestamp, m.service, m.environment, m.name, m.kind, m.value, m.observationId, JSON.stringify(m.attributes));
    }
  }

  private mapSpan(r: Record<string, unknown>): TraceSummary {
    return {
      traceId: String(r.trace_id),
      spanId: String(r.span_id),
      parentSpanId: r.parent_span_id ? String(r.parent_span_id) : null,
      service: String(r.service),
      environment: String(r.environment),
      name: String(r.name),
      status: r.status as TraceSummary["status"],
      durationMs: Number(r.duration_ms),
      startedAt: String(r.started_at),
      observationId: r.observation_id ? String(r.observation_id) : null,
      attributes: JSON.parse(String(r.attributes_json)) as Record<string, unknown>,
    };
  }

  private mapLog(r: Record<string, unknown>): LogRecordView {
    return {
      id: String(r.id),
      timestamp: String(r.timestamp),
      service: String(r.service),
      environment: String(r.environment),
      severity: String(r.severity),
      body: String(r.body),
      traceId: r.trace_id ? String(r.trace_id) : null,
      spanId: r.span_id ? String(r.span_id) : null,
      observationId: r.observation_id ? String(r.observation_id) : null,
      attributes: JSON.parse(String(r.attributes_json)) as Record<string, unknown>,
    };
  }

  async queryTraces(q: TracesQuery): Promise<TraceSummary[]> {
    const since = new Date(Date.now() - q.sinceMinutes * 60_000).toISOString();
    const clauses = ["started_at >= ?"];
    const args: Array<string | number> = [since];
    if (q.service) { clauses.push("service = ?"); args.push(q.service); }
    if (q.environment) { clauses.push("environment = ?"); args.push(q.environment); }
    if (q.observationId) { clauses.push("observation_id = ?"); args.push(q.observationId); }
    if (q.status !== "all") { clauses.push("status = ?"); args.push(q.status); }
    if (q.nameContains) { clauses.push("name LIKE ?"); args.push(`%${q.nameContains}%`); }
    if (q.minDurationMs !== undefined) { clauses.push("duration_ms >= ?"); args.push(q.minDurationMs); }
    args.push(q.limit);
    const rows = this.db.prepare(`SELECT * FROM spans WHERE ${clauses.join(" AND ")} ORDER BY started_at DESC LIMIT ?`).all(...args) as Record<string, unknown>[];
    return rows.map((r) => this.mapSpan(r));
  }

  async getTrace(traceId: string): Promise<{ spans: TraceSummary[]; logs: LogRecordView[] }> {
    const spanRows = this.db.prepare("SELECT * FROM spans WHERE trace_id = ? ORDER BY started_at ASC LIMIT 200").all(traceId) as Record<string, unknown>[];
    const logRows = this.db.prepare("SELECT * FROM logs WHERE trace_id = ? ORDER BY timestamp ASC LIMIT 200").all(traceId) as Record<string, unknown>[];
    return { spans: spanRows.map((r) => this.mapSpan(r)), logs: logRows.map((r) => this.mapLog(r)) };
  }

  async queryLogs(q: LogsQuery): Promise<LogRecordView[]> {
    const since = new Date(Date.now() - q.sinceMinutes * 60_000).toISOString();
    const clauses = ["timestamp >= ?"];
    const args: Array<string | number> = [since];
    if (q.service) { clauses.push("service = ?"); args.push(q.service); }
    if (q.environment) { clauses.push("environment = ?"); args.push(q.environment); }
    if (q.observationId) { clauses.push("observation_id = ?"); args.push(q.observationId); }
    if (q.severity) { clauses.push("LOWER(severity) = ?"); args.push(q.severity.toLowerCase()); }
    if (q.contains) { clauses.push("body LIKE ?"); args.push(`%${q.contains}%`); }
    if (q.traceId) { clauses.push("trace_id = ?"); args.push(q.traceId); }
    args.push(q.limit);
    const rows = this.db.prepare(`SELECT * FROM logs WHERE ${clauses.join(" AND ")} ORDER BY timestamp DESC LIMIT ?`).all(...args) as Record<string, unknown>[];
    return rows.map((r) => this.mapLog(r));
  }

  async queryErrors(q: ErrorsQuery): Promise<ErrorGroupView[]> {
    const spans = await this.queryTraces({ ...q, status: "error", limit: Math.min(200, q.limit * 4) });
    const logs = await this.queryLogs({ ...q, severity: "error", limit: Math.min(200, q.limit * 4) });
    const groups = new Map<string, ErrorGroupView>();

    for (const s of spans) {
      const msg = String(s.attributes["exception.message"] ?? s.name);
      const key = `${s.service}|${s.environment}|${s.name}|${msg}`;
      const existing = groups.get(key);
      if (existing) {
        existing.count += 1;
        if (s.startedAt > existing.lastSeenAt) existing.lastSeenAt = s.startedAt;
      } else {
        groups.set(key, {
          service: s.service,
          environment: s.environment,
          name: s.name,
          message: msg,
          count: 1,
          lastSeenAt: s.startedAt,
          sampleTraceId: s.traceId,
          observationId: s.observationId,
          sampleAttributes: s.attributes,
        });
      }
    }

    for (const l of logs) {
      const key = `${l.service}|${l.environment}|log|${l.body}`;
      const existing = groups.get(key);
      if (existing) {
        existing.count += 1;
        if (l.timestamp > existing.lastSeenAt) existing.lastSeenAt = l.timestamp;
      } else {
        groups.set(key, {
          service: l.service,
          environment: l.environment,
          name: l.observationId ?? "error_log",
          message: l.body,
          count: 1,
          lastSeenAt: l.timestamp,
          sampleTraceId: l.traceId,
          observationId: l.observationId,
          sampleAttributes: l.attributes,
        });
      }
    }

    return [...groups.values()].sort((a, b) => b.count - a.count).slice(0, q.limit);
  }

  async queryMetrics(q: MetricsQuery): Promise<MetricPointView[]> {
    const since = new Date(Date.now() - q.sinceMinutes * 60_000).toISOString();
    const clauses = ["timestamp >= ?"];
    const args: Array<string | number> = [since];
    if (q.service) { clauses.push("service = ?"); args.push(q.service); }
    if (q.environment) { clauses.push("environment = ?"); args.push(q.environment); }
    if (q.observationId) { clauses.push("observation_id = ?"); args.push(q.observationId); }
    if (q.name) { clauses.push("name = ?"); args.push(q.name); }
    args.push(q.limit);
    const rows = this.db.prepare(`SELECT * FROM metrics WHERE ${clauses.join(" AND ")} ORDER BY timestamp DESC LIMIT ?`).all(...args) as Record<string, unknown>[];
    return rows.map((r) => ({
      timestamp: String(r.timestamp),
      service: String(r.service),
      environment: String(r.environment),
      name: String(r.name),
      kind: r.kind as MetricPointView["kind"],
      value: Number(r.value),
      observationId: r.observation_id ? String(r.observation_id) : null,
      attributes: JSON.parse(String(r.attributes_json)) as Record<string, unknown>,
    }));
  }
}

import type { OtlpForwarder } from "./clickhouse.js";
export * from "./clickhouse.js";

export class TelemetryService {
  constructor(
    private readonly store: TelemetryStore,
    private readonly forwarder?: OtlpForwarder,
  ) {}

  async ingestOtlpTraces(payload: unknown): Promise<{ accepted: number }> {
    const body = payload as {
      resourceSpans?: Array<{
        resource?: { attributes?: OtlpKeyValue[] };
        scopeSpans?: Array<{
          spans?: Array<{
            traceId?: string;
            spanId?: string;
            parentSpanId?: string;
            name?: string;
            startTimeUnixNano?: string | number;
            endTimeUnixNano?: string | number;
            status?: { code?: number };
            attributes?: OtlpKeyValue[];
          }>;
        }>;
      }>;
    };
    const out: TraceSummary[] = [];
    for (const rs of body?.resourceSpans ?? []) {
      const rAttrs = decodeAttrs(rs.resource?.attributes);
      const service = String(rAttrs["service.name"] ?? "unknown");
      const environment = String(rAttrs["deployment.environment.name"] ?? rAttrs["deployment.environment"] ?? "development");
      for (const ss of rs.scopeSpans ?? []) {
        for (const sp of ss.spans ?? []) {
          const attrs = decodeAttrs(sp.attributes);
          out.push({
            traceId: sp.traceId ?? randomUUID().replace(/-/g, ""),
            spanId: sp.spanId ?? randomUUID().replace(/-/g, "").slice(0, 16),
            parentSpanId: sp.parentSpanId ?? null,
            service,
            environment,
            name: sp.name ?? "span",
            status: sp.status?.code === 2 ? "error" : sp.status?.code === 1 ? "ok" : "unset",
            durationMs: nanoDurationMs(sp.startTimeUnixNano, sp.endTimeUnixNano),
            startedAt: nanoToIso(sp.startTimeUnixNano),
            observationId: typeof attrs["airlock.observation.id"] === "string" ? attrs["airlock.observation.id"] : null,
            attributes: attrs,
          });
        }
      }
    }
    if (out.length > 0) await this.store.insertSpans(out);
    if (this.forwarder) void this.forwarder.forward("traces", payload).catch(() => undefined);
    return { accepted: out.length };
  }

  async ingestOtlpLogs(payload: unknown): Promise<{ accepted: number }> {
    const body = payload as {
      resourceLogs?: Array<{
        resource?: { attributes?: OtlpKeyValue[] };
        scopeLogs?: Array<{
          logRecords?: Array<{
            timeUnixNano?: string | number;
            severityText?: string;
            body?: OtlpAnyValue;
            traceId?: string;
            spanId?: string;
            attributes?: OtlpKeyValue[];
          }>;
        }>;
      }>;
    };
    const out: LogRecordView[] = [];
    for (const rl of body?.resourceLogs ?? []) {
      const rAttrs = decodeAttrs(rl.resource?.attributes);
      const service = String(rAttrs["service.name"] ?? "unknown");
      const environment = String(rAttrs["deployment.environment.name"] ?? rAttrs["deployment.environment"] ?? "development");
      for (const sl of rl.scopeLogs ?? []) {
        for (const lr of sl.logRecords ?? []) {
          const attrs = decodeAttrs(lr.attributes);
          const text = lr.body?.stringValue ?? (lr.body ? JSON.stringify(lr.body) : "");
          out.push({
            id: randomUUID(),
            timestamp: nanoToIso(lr.timeUnixNano),
            service,
            environment,
            severity: (lr.severityText ?? "INFO").toUpperCase(),
            body: text,
            traceId: lr.traceId ?? null,
            spanId: lr.spanId ?? null,
            observationId: typeof attrs["airlock.observation.id"] === "string" ? attrs["airlock.observation.id"] : null,
            attributes: attrs,
          });
        }
      }
    }
    if (out.length > 0) await this.store.insertLogs(out);
    if (this.forwarder) void this.forwarder.forward("logs", payload).catch(() => undefined);
    return { accepted: out.length };
  }

  async ingestOtlpMetrics(payload: unknown): Promise<{ accepted: number }> {
    const body = payload as {
      resourceMetrics?: Array<{
        resource?: { attributes?: OtlpKeyValue[] };
        scopeMetrics?: Array<{
          metrics?: Array<{
            name?: string;
            sum?: { dataPoints?: Array<{ timeUnixNano?: string | number; asDouble?: number; asInt?: string | number; attributes?: OtlpKeyValue[] }> };
            gauge?: { dataPoints?: Array<{ timeUnixNano?: string | number; asDouble?: number; asInt?: string | number; attributes?: OtlpKeyValue[] }> };
            histogram?: { dataPoints?: Array<{ timeUnixNano?: string | number; sum?: number; count?: string | number; attributes?: OtlpKeyValue[] }> };
          }>;
        }>;
      }>;
    };
    const out: MetricPointView[] = [];
    for (const rm of body?.resourceMetrics ?? []) {
      const rAttrs = decodeAttrs(rm.resource?.attributes);
      const service = String(rAttrs["service.name"] ?? "unknown");
      const environment = String(rAttrs["deployment.environment.name"] ?? rAttrs["deployment.environment"] ?? "development");
      for (const sm of rm.scopeMetrics ?? []) {
        for (const m of sm.metrics ?? []) {
          const name = m.name ?? "metric";
          for (const dp of m.sum?.dataPoints ?? []) {
            const attrs = decodeAttrs(dp.attributes);
            out.push({
              timestamp: nanoToIso(dp.timeUnixNano),
              service,
              environment,
              name,
              kind: "counter",
              value: Number(dp.asDouble ?? dp.asInt ?? 0),
              observationId: typeof attrs["airlock.observation.id"] === "string" ? attrs["airlock.observation.id"] : null,
              attributes: attrs,
            });
          }
          for (const dp of m.gauge?.dataPoints ?? []) {
            const attrs = decodeAttrs(dp.attributes);
            out.push({
              timestamp: nanoToIso(dp.timeUnixNano),
              service,
              environment,
              name,
              kind: "gauge",
              value: Number(dp.asDouble ?? dp.asInt ?? 0),
              observationId: typeof attrs["airlock.observation.id"] === "string" ? attrs["airlock.observation.id"] : null,
              attributes: attrs,
            });
          }
          for (const dp of m.histogram?.dataPoints ?? []) {
            const attrs = decodeAttrs(dp.attributes);
            out.push({
              timestamp: nanoToIso(dp.timeUnixNano),
              service,
              environment,
              name,
              kind: "histogram",
              value: Number(dp.sum ?? 0),
              observationId: typeof attrs["airlock.observation.id"] === "string" ? attrs["airlock.observation.id"] : null,
              attributes: attrs,
            });
          }
        }
      }
    }
    if (out.length > 0) await this.store.insertMetrics(out);
    if (this.forwarder) void this.forwarder.forward("metrics", payload).catch(() => undefined);
    return { accepted: out.length };
  }

  queryTraces(input: Partial<TracesQuery> = {}) {
    return this.store.queryTraces(tracesQuerySchema.parse(input));
  }

  getTrace(traceId: string) {
    return this.store.getTrace(traceId);
  }

  queryLogs(input: Partial<LogsQuery> = {}) {
    return this.store.queryLogs(logsQuerySchema.parse(input));
  }

  queryErrors(input: Partial<ErrorsQuery> = {}) {
    return this.store.queryErrors(errorsQuerySchema.parse(input));
  }

  queryMetrics(input: Partial<MetricsQuery> = {}) {
    return this.store.queryMetrics(metricsQuerySchema.parse(input));
  }

  /** Dry-run / backtest a proposed alert condition over recent history before saving a monitor. */
  async previewMonitor(input: Partial<MonitorPreviewRequest>): Promise<MonitorPreviewResult> {
    const req = monitorPreviewSchema.parse(input);
    const nowMs = Date.now();
    const bucketMs = req.bucketMinutes * 60_000;
    const count = Math.max(1, Math.ceil(req.windowMinutes / req.bucketMinutes));
    const windowStart = nowMs - count * bucketMs;

    const spans = await this.store.queryTraces({
      service: req.service,
      environment: req.environment,
      observationId: req.observationId,
      sinceMinutes: req.windowMinutes + req.bucketMinutes,
      status: req.signal === "error_count" ? "error" : "all",
      limit: 1000,
    });
    const logs =
      req.signal === "event_count"
        ? await this.store.queryLogs({
            service: req.service,
            environment: req.environment,
            observationId: req.observationId,
            sinceMinutes: req.windowMinutes + req.bucketMinutes,
            limit: 1000,
          })
        : [];

    const buckets: MonitorPreviewResult["buckets"] = [];
    for (let i = 0; i < count; i++) {
      const startMs = windowStart + i * bucketMs;
      const endMs = startMs + bucketMs;
      let value = 0;
      if (req.signal === "error_count") {
        value = spans.filter((s) => {
          const t = Date.parse(s.startedAt);
          return t >= startMs && t < endMs;
        }).length;
      } else if (req.signal === "event_count") {
        value = logs.filter((l) => {
          const t = Date.parse(l.timestamp);
          return t >= startMs && t < endMs;
        }).length;
      } else {
        const durs = spans
          .filter((s) => {
            const t = Date.parse(s.startedAt);
            return t >= startMs && t < endMs;
          })
          .map((s) => s.durationMs)
          .sort((a, b) => a - b);
        value = durs.length > 0 ? durs[Math.min(durs.length - 1, Math.floor(durs.length * 0.95))]! : 0;
      }
      buckets.push({
        start: new Date(startMs).toISOString(),
        end: new Date(endMs).toISOString(),
        value,
        breached: value >= req.threshold,
      });
    }

    const bucketsBreached = buckets.filter((b) => b.breached).length;
    return {
      signal: req.signal,
      threshold: req.threshold,
      bucketsEvaluated: buckets.length,
      bucketsBreached,
      wouldFireNow: buckets.at(-1)?.breached ?? false,
      buckets,
    };
  }
}

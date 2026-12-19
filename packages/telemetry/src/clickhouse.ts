/**
 * Production-scale ClickHouse HTTP implementation of `TelemetryStore` (zero external dependencies)
 * + optional `OtlpForwarder` for mirroring/shipping OTLP payloads to Datadog, Grafana, Honeycomb, or
 * an external OTel Collector.
 */
import type {
  ErrorGroupView,
  ErrorsQuery,
  LogRecordView,
  LogsQuery,
  MetricPointView,
  MetricsQuery,
  TracesQuery,
  TraceSummary,
} from "@ensemble-airlock/contracts";
import type { TelemetryStore } from "./index.js";

export interface ClickHouseTelemetryStoreOptions {
  /** Base HTTP URL of ClickHouse, e.g. `http://localhost:8123`. */
  url: string;
  database?: string;
  username?: string;
  password?: string;
  /** Table prefix (defaults to `airlock_`). */
  tablePrefix?: string;
  /** Retention TTL in days (defaults to 14). */
  retentionDays?: number;
  fetchImpl?: typeof fetch;
}

export class ClickHouseTelemetryStore implements TelemetryStore {
  private readonly baseUrl: string;
  private readonly db: string;
  private readonly p: string;
  private readonly retentionDays: number;
  private readonly fetchImpl: typeof fetch;
  private readonly authHeaders: Record<string, string>;
  private initialized = false;

  constructor(opts: ClickHouseTelemetryStoreOptions) {
    this.baseUrl = opts.url.replace(/\/$/, "");
    this.db = opts.database ?? "default";
    this.p = opts.tablePrefix ?? "airlock_";
    this.retentionDays = opts.retentionDays ?? 14;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(this.p) || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(this.db)) {
      throw new Error("Invalid ClickHouse database or tablePrefix");
    }
    this.authHeaders = {};
    if (opts.username) this.authHeaders["X-ClickHouse-User"] = opts.username;
    if (opts.password) this.authHeaders["X-ClickHouse-Key"] = opts.password;
  }

  private async exec(query: string, params: Record<string, string | number> = {}, body?: string): Promise<string> {
    const u = new URL(this.baseUrl);
    u.searchParams.set("database", this.db);
    if (body === undefined) {
      u.searchParams.set("query", query);
    } else {
      u.searchParams.set("query", query);
    }
    for (const [k, v] of Object.entries(params)) {
      u.searchParams.set(`param_${k}`, String(v));
    }
    const res = await this.fetchImpl(u.toString(), {
      method: "POST",
      headers: {
        ...this.authHeaders,
        ...(body !== undefined ? { "content-type": "application/x-ndjson" } : {}),
      },
      body: body ?? "",
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`ClickHouse HTTP ${res.status}: ${text.slice(0, 400)}`);
    }
    return text;
  }

  private async queryJsonRows<T>(query: string, params: Record<string, string | number> = {}): Promise<T[]> {
    const raw = await this.exec(`${query} FORMAT JSONEachRow`, params);
    return raw
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => JSON.parse(l) as T);
  }

  /** Idempotently creates ClickHouse MergeTree tables with TTL retention. */
  async init(): Promise<void> {
    if (this.initialized) return;
    const ttl = Math.max(1, Math.floor(this.retentionDays));
    await this.exec(`
      CREATE TABLE IF NOT EXISTS ${this.p}spans (
        trace_id String,
        span_id String,
        parent_span_id Nullable(String),
        service LowCardinality(String),
        environment LowCardinality(String),
        name String,
        status LowCardinality(String),
        duration_ms Float64,
        started_at DateTime64(3, 'UTC'),
        observation_id Nullable(String),
        attributes_json String
      ) ENGINE = MergeTree()
      ORDER BY (service, environment, started_at, trace_id)
      TTL toDateTime(started_at) + INTERVAL ${ttl} DAY
    `);
    await this.exec(`
      CREATE TABLE IF NOT EXISTS ${this.p}logs (
        id String,
        timestamp DateTime64(3, 'UTC'),
        service LowCardinality(String),
        environment LowCardinality(String),
        severity LowCardinality(String),
        body String,
        trace_id Nullable(String),
        span_id Nullable(String),
        observation_id Nullable(String),
        attributes_json String
      ) ENGINE = MergeTree()
      ORDER BY (service, environment, timestamp)
      TTL toDateTime(timestamp) + INTERVAL ${ttl} DAY
    `);
    await this.exec(`
      CREATE TABLE IF NOT EXISTS ${this.p}metrics (
        name LowCardinality(String),
        kind LowCardinality(String),
        service LowCardinality(String),
        environment LowCardinality(String),
        timestamp DateTime64(3, 'UTC'),
        value Float64,
        observation_id Nullable(String),
        attributes_json String
      ) ENGINE = MergeTree()
      ORDER BY (name, service, environment, timestamp)
      TTL toDateTime(timestamp) + INTERVAL ${ttl} DAY
    `);
    this.initialized = true;
  }

  private async ensureInit(): Promise<void> {
    if (!this.initialized) await this.init();
  }

  private toChDateTime64(iso: string): string {
    // ClickHouse DateTime64(3, 'UTC') accepts 'YYYY-MM-DD HH:MM:SS.mmm'
    return new Date(iso).toISOString().replace("T", " ").replace("Z", "");
  }

  async insertSpans(spans: readonly TraceSummary[]): Promise<void> {
    if (spans.length === 0) return;
    await this.ensureInit();
    const lines = spans
      .map((s) =>
        JSON.stringify({
          trace_id: s.traceId,
          span_id: s.spanId,
          parent_span_id: s.parentSpanId ?? null,
          service: s.service,
          environment: s.environment,
          name: s.name,
          status: s.status,
          duration_ms: s.durationMs,
          started_at: this.toChDateTime64(s.startedAt),
          observation_id: s.observationId ?? null,
          attributes_json: JSON.stringify(s.attributes ?? {}),
        }),
      )
      .join("\n");
    await this.exec(`INSERT INTO ${this.p}spans FORMAT JSONEachRow`, {}, lines);
  }

  async insertLogs(logs: readonly LogRecordView[]): Promise<void> {
    if (logs.length === 0) return;
    await this.ensureInit();
    const lines = logs
      .map((l) =>
        JSON.stringify({
          id: l.id,
          timestamp: this.toChDateTime64(l.timestamp),
          service: l.service,
          environment: l.environment,
          severity: l.severity,
          body: l.body,
          trace_id: l.traceId ?? null,
          span_id: l.spanId ?? null,
          observation_id: l.observationId ?? null,
          attributes_json: JSON.stringify(l.attributes ?? {}),
        }),
      )
      .join("\n");
    await this.exec(`INSERT INTO ${this.p}logs FORMAT JSONEachRow`, {}, lines);
  }

  async insertMetrics(metrics: readonly MetricPointView[]): Promise<void> {
    if (metrics.length === 0) return;
    await this.ensureInit();
    const lines = metrics
      .map((m) =>
        JSON.stringify({
          name: m.name,
          kind: m.kind,
          service: m.service,
          environment: m.environment,
          timestamp: this.toChDateTime64(m.timestamp),
          value: m.value,
          observation_id: m.observationId ?? null,
          attributes_json: JSON.stringify(m.attributes ?? {}),
        }),
      )
      .join("\n");
    await this.exec(`INSERT INTO ${this.p}metrics FORMAT JSONEachRow`, {}, lines);
  }

  private mapSpan(r: Record<string, unknown>): TraceSummary {
    return {
      traceId: String(r.trace_id),
      spanId: String(r.span_id),
      parentSpanId: r.parent_span_id ? String(r.parent_span_id) : null,
      service: String(r.service),
      environment: String(r.environment),
      name: String(r.name),
      status: String(r.status) as TraceSummary["status"],
      durationMs: Number(r.duration_ms),
      startedAt: new Date(String(r.started_at).replace(" ", "T") + (String(r.started_at).endsWith("Z") ? "" : "Z")).toISOString(),
      observationId: r.observation_id ? String(r.observation_id) : null,
      attributes: JSON.parse(String(r.attributes_json || "{}")) as Record<string, unknown>,
    };
  }

  private mapLog(r: Record<string, unknown>): LogRecordView {
    return {
      id: String(r.id),
      timestamp: new Date(String(r.timestamp).replace(" ", "T") + (String(r.timestamp).endsWith("Z") ? "" : "Z")).toISOString(),
      service: String(r.service),
      environment: String(r.environment),
      severity: String(r.severity),
      body: String(r.body),
      traceId: r.trace_id ? String(r.trace_id) : null,
      spanId: r.span_id ? String(r.span_id) : null,
      observationId: r.observation_id ? String(r.observation_id) : null,
      attributes: JSON.parse(String(r.attributes_json || "{}")) as Record<string, unknown>,
    };
  }

  async queryTraces(q: TracesQuery): Promise<TraceSummary[]> {
    await this.ensureInit();
    const since = this.toChDateTime64(new Date(Date.now() - q.sinceMinutes * 60_000).toISOString());
    const where: string[] = ["started_at >= parseDateTime64BestEffort({since:String}, 3, 'UTC')"];
    const params: Record<string, string | number> = { since, limit: q.limit };
    if (q.service) {
      where.push("service = {service:String}");
      params.service = q.service;
    }
    if (q.environment) {
      where.push("environment = {env:String}");
      params.env = q.environment;
    }
    if (q.status && q.status !== "all") {
      where.push("status = {status:String}");
      params.status = q.status;
    }
    if (q.observationId) {
      where.push("observation_id = {obs:String}");
      params.obs = q.observationId;
    }
    if (q.minDurationMs !== undefined) {
      where.push("duration_ms >= {minDur:Float64}");
      params.minDur = q.minDurationMs;
    }
    if (q.nameContains) {
      where.push("positionCaseInsensitive(name, {nameContains:String}) > 0");
      params.nameContains = q.nameContains;
    }
    const rows = await this.queryJsonRows<Record<string, unknown>>(
      `SELECT * FROM ${this.p}spans WHERE ${where.join(" AND ")} ORDER BY started_at DESC LIMIT {limit:UInt32}`,
      params,
    );
    return rows.map((r) => this.mapSpan(r));
  }

  async getTrace(traceId: string): Promise<{ spans: TraceSummary[]; logs: LogRecordView[] }> {
    await this.ensureInit();
    const [spanRows, logRows] = await Promise.all([
      this.queryJsonRows<Record<string, unknown>>(
        `SELECT * FROM ${this.p}spans WHERE trace_id = {traceId:String} ORDER BY started_at ASC LIMIT 200`,
        { traceId },
      ),
      this.queryJsonRows<Record<string, unknown>>(
        `SELECT * FROM ${this.p}logs WHERE trace_id = {traceId:String} ORDER BY timestamp ASC LIMIT 200`,
        { traceId },
      ),
    ]);
    return {
      spans: spanRows.map((r) => this.mapSpan(r)),
      logs: logRows.map((r) => this.mapLog(r)),
    };
  }

  async queryLogs(q: LogsQuery): Promise<LogRecordView[]> {
    await this.ensureInit();
    const since = this.toChDateTime64(new Date(Date.now() - q.sinceMinutes * 60_000).toISOString());
    const where: string[] = ["timestamp >= parseDateTime64BestEffort({since:String}, 3, 'UTC')"];
    const params: Record<string, string | number> = { since, limit: q.limit };
    if (q.service) {
      where.push("service = {service:String}");
      params.service = q.service;
    }
    if (q.environment) {
      where.push("environment = {env:String}");
      params.env = q.environment;
    }
    if (q.severity) {
      where.push("lower(severity) = lower({sev:String})");
      params.sev = q.severity;
    }
    if (q.observationId) {
      where.push("observation_id = {obs:String}");
      params.obs = q.observationId;
    }
    if (q.traceId) {
      where.push("trace_id = {traceId:String}");
      params.traceId = q.traceId;
    }
    if (q.contains) {
      where.push("(positionCaseInsensitive(body, {contains:String}) > 0 OR positionCaseInsensitive(attributes_json, {contains:String}) > 0)");
      params.contains = q.contains;
    }
    const rows = await this.queryJsonRows<Record<string, unknown>>(
      `SELECT * FROM ${this.p}logs WHERE ${where.join(" AND ")} ORDER BY timestamp DESC LIMIT {limit:UInt32}`,
      params,
    );
    return rows.map((r) => this.mapLog(r));
  }

  async queryErrors(q: ErrorsQuery): Promise<ErrorGroupView[]> {
    await this.ensureInit();
    const since = this.toChDateTime64(new Date(Date.now() - q.sinceMinutes * 60_000).toISOString());
    const where: string[] = ["status = 'error'", "started_at >= parseDateTime64BestEffort({since:String}, 3, 'UTC')"];
    const params: Record<string, string | number> = { since, limit: q.limit };
    if (q.service) {
      where.push("service = {service:String}");
      params.service = q.service;
    }
    if (q.environment) {
      where.push("environment = {env:String}");
      params.env = q.environment;
    }
    if (q.observationId) {
      where.push("observation_id = {obs:String}");
      params.obs = q.observationId;
    }
    const rows = await this.queryJsonRows<Record<string, unknown>>(
      `SELECT service, environment, name, count() AS cnt, max(started_at) AS last_seen, any(trace_id) AS sample_trace_id, any(observation_id) AS obs_id, any(attributes_json) AS sample_attrs
       FROM ${this.p}spans
       WHERE ${where.join(" AND ")}
       GROUP BY service, environment, name
       ORDER BY cnt DESC
       LIMIT {limit:UInt32}`,
      params,
    );
    return rows.map((r) => {
      const attrs = JSON.parse(String(r.sample_attrs || "{}")) as Record<string, unknown>;
      return {
        service: String(r.service),
        environment: String(r.environment),
        name: String(r.name),
        message: String(attrs["exception.message"] ?? attrs.error ?? r.name),
        count: Number(r.cnt),
        lastSeenAt: new Date(String(r.last_seen).replace(" ", "T") + (String(r.last_seen).endsWith("Z") ? "" : "Z")).toISOString(),
        sampleTraceId: r.sample_trace_id ? String(r.sample_trace_id) : null,
        observationId: r.obs_id ? String(r.obs_id) : null,
        sampleAttributes: attrs,
      };
    });
  }

  async queryMetrics(q: MetricsQuery): Promise<MetricPointView[]> {
    await this.ensureInit();
    const since = this.toChDateTime64(new Date(Date.now() - q.sinceMinutes * 60_000).toISOString());
    const where: string[] = ["timestamp >= parseDateTime64BestEffort({since:String}, 3, 'UTC')"];
    const params: Record<string, string | number> = { since, limit: q.limit };
    if (q.name) {
      where.push("name = {name:String}");
      params.name = q.name;
    }
    if (q.service) {
      where.push("service = {service:String}");
      params.service = q.service;
    }
    if (q.environment) {
      where.push("environment = {env:String}");
      params.env = q.environment;
    }
    if (q.observationId) {
      where.push("observation_id = {obs:String}");
      params.obs = q.observationId;
    }
    const rows = await this.queryJsonRows<Record<string, unknown>>(
      `SELECT * FROM ${this.p}metrics WHERE ${where.join(" AND ")} ORDER BY timestamp DESC LIMIT {limit:UInt32}`,
      params,
    );
    return rows.map((r) => ({
      name: String(r.name),
      kind: (String(r.kind || "gauge") as MetricPointView["kind"]),
      service: String(r.service),
      environment: String(r.environment),
      timestamp: new Date(String(r.timestamp).replace(" ", "T") + (String(r.timestamp).endsWith("Z") ? "" : "Z")).toISOString(),
      value: Number(r.value),
      observationId: r.observation_id ? String(r.observation_id) : null,
      attributes: JSON.parse(String(r.attributes_json || "{}")) as Record<string, unknown>,
    }));
  }
}

export interface OtlpForwarderOptions {
  /** Base OTLP/HTTP endpoint, e.g. `https://otlp.datadoghq.com` or `http://otel-collector:4318`. */
  endpoint: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

/** Forwards raw OTLP/HTTP JSON payloads to an external telemetry backend (Datadog, Grafana, OTel Collector). */
export class OtlpForwarder {
  private readonly base: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly headers: Record<string, string>;

  constructor(opts: OtlpForwarderOptions) {
    this.base = opts.endpoint.replace(/\/$/, "");
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? 5_000;
    this.headers = { "content-type": "application/json", ...(opts.headers ?? {}) };
  }

  async forward(signal: "traces" | "logs" | "metrics", payload: unknown): Promise<void> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      await this.fetchImpl(`${this.base}/v1/${signal}`, {
        method: "POST",
        headers: this.headers,
        body: JSON.stringify(payload),
        signal: ctrl.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }
}

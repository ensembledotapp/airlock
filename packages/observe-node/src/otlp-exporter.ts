/**
 * Lightweight, zero-dependency OTLP/HTTP JSON exporter.
 * Works with Airlock's built-in telemetry server, Ensemble's ClickHouse OTLP ingest,
 * Datadog OTLP, Grafana Alloy, Honeycomb, or Jaeger.
 */
import { randomBytes } from "node:crypto";

export interface OtlpExporterConfig {
  endpoint: string;
  headers?: Record<string, string>;
  service: string;
  environment: string;
  flushIntervalMs?: number;
}

export interface EmittedSpan {
  traceId?: string;
  spanId?: string;
  parentSpanId?: string;
  name: string;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  status: "ok" | "error" | "unset";
  attributes: Record<string, string | number | boolean>;
}

export interface EmittedLog {
  timeUnixNano: string;
  severityText: "DEBUG" | "INFO" | "WARN" | "ERROR";
  body: string;
  traceId?: string;
  spanId?: string;
  attributes: Record<string, string | number | boolean>;
}

export interface EmittedMetric {
  timeUnixNano: string;
  name: string;
  kind: "counter" | "histogram";
  value: number;
  attributes: Record<string, string | number | boolean>;
}

function toOtlpAttributes(attrs: Record<string, string | number | boolean>) {
  return Object.entries(attrs).map(([key, val]) => ({
    key,
    value:
      typeof val === "boolean"
        ? { boolValue: val }
        : typeof val === "number"
          ? Number.isInteger(val)
            ? { intValue: String(val) }
            : { doubleValue: val }
          : { stringValue: String(val) },
  }));
}

export function newTraceId(): string {
  return randomBytes(16).toString("hex");
}

export function newSpanId(): string {
  return randomBytes(8).toString("hex");
}

export function nowUnixNano(): string {
  return `${BigInt(Date.now()) * 1_000_000n}`;
}

export class OtlpHttpExporter {
  private spans: EmittedSpan[] = [];
  private logs: EmittedLog[] = [];
  private metrics: EmittedMetric[] = [];
  private timer: NodeJS.Timeout | null = null;
  private readonly baseUrl: string;

  constructor(private readonly cfg: OtlpExporterConfig) {
    this.baseUrl = cfg.endpoint.replace(/\/$/, "");
    const interval = cfg.flushIntervalMs ?? 500;
    if (interval > 0) {
      this.timer = setInterval(() => {
        void this.flush();
      }, interval);
      this.timer.unref();
    }
  }

  recordSpan(span: EmittedSpan): void {
    this.spans.push(span);
    if (this.spans.length >= 64) void this.flush();
  }

  recordLog(log: EmittedLog): void {
    this.logs.push(log);
    if (this.logs.length >= 64) void this.flush();
  }

  recordMetric(metric: EmittedMetric): void {
    this.metrics.push(metric);
    if (this.metrics.length >= 64) void this.flush();
  }

  private resource() {
    return {
      attributes: toOtlpAttributes({
        "service.name": this.cfg.service,
        "deployment.environment.name": this.cfg.environment,
        "telemetry.sdk.name": "@ensemble-airlock/observe-node",
      }),
    };
  }

  async flush(): Promise<void> {
    const spans = this.spans.splice(0, this.spans.length);
    const logs = this.logs.splice(0, this.logs.length);
    const metrics = this.metrics.splice(0, this.metrics.length);

    const reqs: Promise<unknown>[] = [];
    if (spans.length > 0) {
      reqs.push(
        this.post("/v1/traces", {
          resourceSpans: [
            {
              resource: this.resource(),
              scopeSpans: [
                {
                  scope: { name: "@ensemble-airlock/observe-node" },
                  spans: spans.map((s) => ({
                    traceId: s.traceId ?? newTraceId(),
                    spanId: s.spanId ?? newSpanId(),
                    ...(s.parentSpanId ? { parentSpanId: s.parentSpanId } : {}),
                    name: s.name,
                    kind: 1,
                    startTimeUnixNano: s.startTimeUnixNano,
                    endTimeUnixNano: s.endTimeUnixNano,
                    attributes: toOtlpAttributes(s.attributes),
                    status: { code: s.status === "error" ? 2 : s.status === "ok" ? 1 : 0 },
                  })),
                },
              ],
            },
          ],
        }),
      );
    }
    if (logs.length > 0) {
      reqs.push(
        this.post("/v1/logs", {
          resourceLogs: [
            {
              resource: this.resource(),
              scopeLogs: [
                {
                  scope: { name: "@ensemble-airlock/observe-node" },
                  logRecords: logs.map((l) => ({
                    timeUnixNano: l.timeUnixNano,
                    severityText: l.severityText,
                    body: { stringValue: l.body },
                    ...(l.traceId ? { traceId: l.traceId } : {}),
                    ...(l.spanId ? { spanId: l.spanId } : {}),
                    attributes: toOtlpAttributes(l.attributes),
                  })),
                },
              ],
            },
          ],
        }),
      );
    }
    if (metrics.length > 0) {
      reqs.push(
        this.post("/v1/metrics", {
          resourceMetrics: [
            {
              resource: this.resource(),
              scopeMetrics: [
                {
                  scope: { name: "@ensemble-airlock/observe-node" },
                  metrics: metrics.map((m) => ({
                    name: m.name,
                    ...(m.kind === "histogram"
                      ? {
                          histogram: {
                            dataPoints: [{ timeUnixNano: m.timeUnixNano, sum: m.value, count: "1", attributes: toOtlpAttributes(m.attributes) }],
                          },
                        }
                      : {
                          sum: {
                            isMonotonic: true,
                            dataPoints: [{ timeUnixNano: m.timeUnixNano, asDouble: m.value, attributes: toOtlpAttributes(m.attributes) }],
                          },
                        }),
                  })),
                },
              ],
            },
          ],
        }),
      );
    }
    await Promise.allSettled(reqs);
  }

  private async post(path: string, body: unknown): Promise<void> {
    try {
      await fetch(`${this.baseUrl}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", ...(this.cfg.headers ?? {}) },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(4_000),
      });
    } catch {
      // Observability export must never crash the host application.
    }
  }

  async shutdown(): Promise<void> {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    await this.flush();
  }
}

/**
 * Bounded, agent-first telemetry query contracts (OTLP traces, logs, errors, metrics, monitor backtests).
 * Every response has hard caps so coding agents never overflow their context window.
 */
import { z } from "zod";

export const TELEMETRY_LIMITS = {
  defaultLimit: 25,
  maxLimit: 100,
  defaultSinceMinutes: 15,
  maxSinceMinutes: 7 * 24 * 60,
  maxBodyChars: 1024,
} as const;

export const baseTelemetryFilterSchema = z.object({
  service: z.string().min(1).max(128).optional(),
  environment: z.string().min(1).max(64).optional(),
  observationId: z.string().min(1).max(128).optional(),
  sinceMinutes: z.number().int().min(1).max(TELEMETRY_LIMITS.maxSinceMinutes).default(TELEMETRY_LIMITS.defaultSinceMinutes),
  limit: z.number().int().min(1).max(TELEMETRY_LIMITS.maxLimit).default(TELEMETRY_LIMITS.defaultLimit),
});

export const tracesQuerySchema = baseTelemetryFilterSchema.extend({
  status: z.enum(["ok", "error", "all"]).default("all"),
  nameContains: z.string().max(128).optional(),
  minDurationMs: z.number().min(0).optional(),
});
export type TracesQuery = z.infer<typeof tracesQuerySchema>;

export const logsQuerySchema = baseTelemetryFilterSchema.extend({
  severity: z.enum(["debug", "info", "warn", "error"]).optional(),
  contains: z.string().max(256).optional(),
  traceId: z.string().max(64).optional(),
});
export type LogsQuery = z.infer<typeof logsQuerySchema>;

export const errorsQuerySchema = baseTelemetryFilterSchema.extend({});
export type ErrorsQuery = z.infer<typeof errorsQuerySchema>;

export const metricsQuerySchema = baseTelemetryFilterSchema.extend({
  name: z.string().min(1).max(128).optional(),
});
export type MetricsQuery = z.infer<typeof metricsQuerySchema>;

export const monitorPreviewSchema = z.object({
  service: z.string().min(1).max(128).optional(),
  environment: z.string().min(1).max(64).optional(),
  signal: z.enum(["error_count", "event_count", "p95_duration_ms"]),
  observationId: z.string().max(128).optional(),
  threshold: z.number().min(0),
  windowMinutes: z.number().int().min(1).max(1440).default(60),
  bucketMinutes: z.number().int().min(1).max(60).default(5),
});
export type MonitorPreviewRequest = z.infer<typeof monitorPreviewSchema>;

export interface TraceSummary {
  traceId: string;
  spanId: string;
  parentSpanId: string | null;
  service: string;
  environment: string;
  name: string;
  status: "ok" | "error" | "unset";
  durationMs: number;
  startedAt: string;
  observationId: string | null;
  attributes: Record<string, unknown>;
}

export interface LogRecordView {
  id: string;
  timestamp: string;
  service: string;
  environment: string;
  severity: string;
  body: string;
  traceId: string | null;
  spanId: string | null;
  observationId: string | null;
  attributes: Record<string, unknown>;
}

export interface ErrorGroupView {
  service: string;
  environment: string;
  name: string;
  message: string;
  count: number;
  lastSeenAt: string;
  sampleTraceId: string | null;
  observationId: string | null;
  sampleAttributes: Record<string, unknown>;
}

export interface MetricPointView {
  timestamp: string;
  service: string;
  environment: string;
  name: string;
  kind: "counter" | "histogram" | "gauge";
  value: number;
  observationId: string | null;
  attributes: Record<string, unknown>;
}

export interface MonitorPreviewResult {
  signal: MonitorPreviewRequest["signal"];
  threshold: number;
  bucketsEvaluated: number;
  bucketsBreached: number;
  wouldFireNow: boolean;
  buckets: Array<{ start: string; end: string; value: number; breached: boolean }>;
}

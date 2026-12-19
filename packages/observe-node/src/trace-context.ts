/**
 * W3C Trace Context (`traceparent`) propagation over `AsyncLocalStorage`.
 * Allows Live Observation spans & logs emitted deep inside async call stacks
 * to attach automatically to the incoming HTTP request's `traceId` and `parentSpanId`.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { newSpanId, newTraceId } from "./otlp-exporter.js";

export interface TraceContext {
  traceId: string;
  parentSpanId?: string;
}

const storage = new AsyncLocalStorage<TraceContext>();

const TRACEPARENT_RE = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;

/** Parses a W3C `traceparent` header (`00-<traceId>-<spanId>-<flags>`). */
export function parseTraceparent(header: string | undefined | null): TraceContext | null {
  if (!header) return null;
  const m = TRACEPARENT_RE.exec(header.trim());
  if (!m) return null;
  const traceId = m[2]!.toLowerCase();
  const parentSpanId = m[3]!.toLowerCase();
  if (/^0+$/.test(traceId) || /^0+$/.test(parentSpanId)) return null;
  return { traceId, parentSpanId };
}

export function formatTraceparent(ctx: { traceId: string; spanId: string }): string {
  return `00-${ctx.traceId}-${ctx.spanId}-01`;
}

export function getActiveTraceContext(): TraceContext | undefined {
  return storage.getStore();
}

export function runWithTraceContext<T>(ctx: TraceContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

/** Express / Connect / Fastify / Node `http` middleware that binds W3C `traceparent` into AsyncLocalStorage. */
export function createTraceContextMiddleware() {
  return function airlockTraceMiddleware(
    req: { headers?: Record<string, string | string[] | undefined> },
    res: { setHeader?: (k: string, v: string) => unknown },
    next: () => void,
  ): void {
    const raw = req.headers?.["traceparent"];
    const header = Array.isArray(raw) ? raw[0] : raw;
    const parsed = parseTraceparent(header);
    const traceId = parsed?.traceId ?? newTraceId();
    const spanId = newSpanId();
    res.setHeader?.("traceparent", formatTraceparent({ traceId, spanId }));
    storage.run({ traceId, parentSpanId: parsed?.parentSpanId ?? spanId }, next);
  };
}

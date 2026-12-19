/**
 * Live Observations Runtime Engine:
 * - O(1) fast-path check (`enter`) with zero allocations when no probe targets `(module, symbol)`.
 * - Polls the Airlock control plane for active probes (automatically expiring TTL overlays).
 * - Per-probe rate limiter + CPU overhead circuit breaker so a probe can never hurt prod latency.
 * - Emits standard OTLP spans, events, and metrics.
 */
import type { ActiveObservationRecord, ObservationPollResponse, ObservationSpec } from "@ensemble-airlock/contracts";
import { newSpanId, newTraceId, nowUnixNano, OtlpHttpExporter } from "./otlp-exporter.js";
import { captureAttributes, evaluatePredicates, readSafePath, type ProbeEvalContext } from "./safe-eval.js";
import { getActiveTraceContext } from "./trace-context.js";

export interface ObserveInitOptions {
  service: string;
  environment?: string;
  /** Airlock control plane URL for polling Live Observations (e.g. `http://127.0.0.1:7440`). */
  controlUrl?: string;
  /** Standard OTLP HTTP endpoint (defaults to `controlUrl` or `OTEL_EXPORTER_OTLP_ENDPOINT`). */
  otlpEndpoint?: string;
  apiKey?: string;
  pollIntervalMs?: number;
  flushIntervalMs?: number;
  redactAttributes?: string[];
  /** Circuit breaker: disable a probe if evaluation spends more than this many ms in a 1s window (default 25ms). */
  maxProbeCpuMsPerSec?: number;
}

export interface ProbeInvocationHandle {
  onReturn(result: unknown): void;
  onThrow(error: unknown): void;
}

interface ProbeGuardState {
  windowStartMs: number;
  eventsInWindow: number;
  cpuMsInWindow: number;
  trippedUntilMs: number;
}

declare global {
  // eslint-disable-next-line no-var
  var __airlockObserveEnter: ((modulePath: string, symbol: string, args: unknown[], self?: unknown) => ProbeInvocationHandle | null) | undefined;
}

export class ObservationRuntime {
  private byTarget = new Map<string, ActiveObservationRecord[]>();
  private guardState = new Map<string, ProbeGuardState>();
  private pollTimer: NodeJS.Timeout | null = null;
  private exporter: OtlpHttpExporter | null = null;
  private cfg: ObserveInitOptions | null = null;
  private revision = 0;

  init(opts: ObserveInitOptions): void {
    this.cfg = {
      environment: "development",
      pollIntervalMs: 2_000,
      flushIntervalMs: 500,
      maxProbeCpuMsPerSec: 25,
      ...opts,
    };
    const otlpEndpoint = opts.otlpEndpoint ?? process.env.OTEL_EXPORTER_OTLP_ENDPOINT ?? opts.controlUrl;
    const headers: Record<string, string> = {};
    if (opts.apiKey) headers.authorization = `Bearer ${opts.apiKey}`;
    if (otlpEndpoint) {
      this.exporter = new OtlpHttpExporter({
        endpoint: otlpEndpoint,
        headers,
        service: opts.service,
        environment: this.cfg.environment!,
        flushIntervalMs: this.cfg.flushIntervalMs,
      });
    }
    globalThis.__airlockObserveEnter = (mod, sym, args, self) => this.enter(mod, sym, args, self);

    if (opts.controlUrl) {
      void this.pollNow();
      this.pollTimer = setInterval(() => {
        void this.pollNow();
      }, this.cfg.pollIntervalMs!);
      this.pollTimer.unref();
    }
  }

  /** Directly installs active observations (useful for tests or push-based control planes). */
  setObservations(records: readonly ActiveObservationRecord[]): void {
    const next = new Map<string, ActiveObservationRecord[]>();
    const nowMs = Date.now();
    for (const r of records) {
      if (r.status !== "active") continue;
      if (r.expiresAt && new Date(r.expiresAt).getTime() <= nowMs) continue;
      const key = `${normalizeMod(r.spec.target.module)}#${r.spec.target.symbol}`;
      const list = next.get(key) ?? [];
      list.push(r);
      next.set(key, list);
    }
    this.byTarget = next;
  }

  activeCount(): number {
    let n = 0;
    for (const list of this.byTarget.values()) n += list.length;
    return n;
  }

  async pollNow(): Promise<void> {
    if (!this.cfg?.controlUrl) return;
    try {
      const url = new URL("/api/observations/poll", this.cfg.controlUrl);
      url.searchParams.set("service", this.cfg.service);
      url.searchParams.set("environment", this.cfg.environment ?? "development");
      const headers: Record<string, string> = {};
      if (this.cfg.apiKey) headers.authorization = `Bearer ${this.cfg.apiKey}`;
      const res = await fetch(url, { headers, signal: AbortSignal.timeout(3_000) });
      if (!res.ok) return;
      const data = (await res.json()) as ObservationPollResponse;
      if (data.revision !== this.revision || this.byTarget.size !== data.observations.length) {
        this.revision = data.revision;
        this.setObservations(data.observations);
      }
    } catch {
      // Never fail host app if control plane is temporarily unreachable.
    }
  }

  /** Fast-path entry point injected into instrumented functions. Returns `null` immediately when no probe matches. */
  enter(modulePath: string, symbol: string, args: unknown[], self?: unknown): ProbeInvocationHandle | null {
    if (this.byTarget.size === 0) return null;
    const key = `${normalizeMod(modulePath)}#${symbol}`;
    const list = this.byTarget.get(key);
    if (!list || list.length === 0) return null;

    const nowMs = Date.now();
    const active = list.filter((r) => !r.expiresAt || new Date(r.expiresAt).getTime() > nowMs);
    if (active.length === 0) return null;

    const startNano = nowUnixNano();
    const startHr = performance.now();
    const activeCtx = getActiveTraceContext();
    const traceId = activeCtx?.traceId ?? newTraceId();
    const parentSpanId = activeCtx?.parentSpanId;
    const spanId = newSpanId();

    for (const rec of active) {
      if (rec.spec.at === "enter") {
        this.evaluateAndEmit(rec.spec, { args, this: self }, { traceId, spanId, parentSpanId, startNano, endNano: startNano, durationMs: 0, isError: false });
      }
    }

    return {
      onReturn: (result: unknown) => {
        const endNano = nowUnixNano();
        const durationMs = performance.now() - startHr;
        for (const rec of active) {
          if (rec.spec.at === "return" || rec.spec.at === "span") {
            this.evaluateAndEmit(rec.spec, { args, result, this: self }, { traceId, spanId, parentSpanId, startNano, endNano, durationMs, isError: false });
          }
        }
      },
      onThrow: (error: unknown) => {
        const endNano = nowUnixNano();
        const durationMs = performance.now() - startHr;
        for (const rec of active) {
          if (rec.spec.at === "unwind" || rec.spec.at === "span") {
            this.evaluateAndEmit(rec.spec, { args, error, this: self }, { traceId, spanId, parentSpanId, startNano, endNano, durationMs, isError: true });
          }
        }
      },
    };
  }

  private checkRateAndBreaker(spec: ObservationSpec): ProbeGuardState | null {
    const nowMs = Date.now();
    let st = this.guardState.get(spec.id);
    if (!st) {
      st = { windowStartMs: nowMs, eventsInWindow: 0, cpuMsInWindow: 0, trippedUntilMs: 0 };
      this.guardState.set(spec.id, st);
    }
    if (st.trippedUntilMs > nowMs) return null;
    if (nowMs - st.windowStartMs >= 1_000) {
      st.windowStartMs = nowMs;
      st.eventsInWindow = 0;
      st.cpuMsInWindow = 0;
    }
    if (st.eventsInWindow >= spec.maxEventsPerSec) return null;
    st.eventsInWindow += 1;
    return st;
  }

  private evaluateAndEmit(
    spec: ObservationSpec,
    ctx: ProbeEvalContext,
    timing: { traceId: string; spanId: string; parentSpanId?: string; startNano: string; endNano: string; durationMs: number; isError: boolean },
  ): void {
    const guard = this.checkRateAndBreaker(spec);
    if (!guard) return;
    const t0 = performance.now();
    try {
      if (spec.when.length > 0 && !evaluatePredicates(ctx, spec.when)) return;
      const captured = captureAttributes(ctx, spec.capture, {
        redactPii: spec.redactPii,
        extraRedactKeys: this.cfg?.redactAttributes,
      });
      const baseAttrs: Record<string, string | number | boolean> = {
        "airlock.observation.id": spec.id,
        "code.filepath": spec.target.module,
        "code.function": spec.target.symbol,
        "airlock.observation.at": spec.at,
        ...captured,
      };
      if (timing.isError && ctx.error instanceof Error) {
        baseAttrs["exception.type"] = ctx.error.name;
        baseAttrs["exception.message"] = ctx.error.message.slice(0, 512);
      }

      if (spec.emit.span) {
        this.exporter?.recordSpan({
          traceId: timing.traceId,
          spanId: timing.spanId,
          parentSpanId: timing.parentSpanId,
          name: spec.emit.event ?? `${spec.target.symbol}`,
          startTimeUnixNano: timing.startNano,
          endTimeUnixNano: timing.endNano,
          status: timing.isError ? "error" : "ok",
          attributes: baseAttrs,
        });
      }
      if (spec.emit.event) {
        this.exporter?.recordLog({
          timeUnixNano: timing.endNano,
          severityText: timing.isError ? "ERROR" : "INFO",
          body: `${spec.emit.event}${timing.isError && ctx.error instanceof Error ? `: ${ctx.error.message}` : ""}`,
          traceId: timing.traceId,
          spanId: timing.spanId,
          attributes: baseAttrs,
        });
      }
      if (spec.emit.metric) {
        let val = 1;
        if (spec.emit.metric.kind === "histogram") {
          const readVal = spec.emit.metric.valuePath ? Number(readSafePath(ctx, spec.emit.metric.valuePath)) : timing.durationMs;
          val = Number.isFinite(readVal) ? readVal : timing.durationMs;
        }
        this.exporter?.recordMetric({
          timeUnixNano: timing.endNano,
          name: spec.emit.metric.name,
          kind: spec.emit.metric.kind,
          value: val,
          attributes: baseAttrs,
        });
      }
    } finally {
      const elapsed = performance.now() - t0;
      guard.cpuMsInWindow += elapsed;
      const cap = this.cfg?.maxProbeCpuMsPerSec ?? 25;
      if (guard.cpuMsInWindow > cap) {
        // Trip circuit breaker for 30s if probe evaluation exceeds CPU budget.
        guard.trippedUntilMs = Date.now() + 30_000;
      }
    }
  }

  /** Manual wrapper for functions in environments without build/load hooks. */
  wrap<T extends (...args: never[]) => unknown>(modulePath: string, symbol: string, fn: T): T {
    const rt = this;
    return function wrapped(this: unknown, ...args: unknown[]) {
      const h = rt.enter(modulePath, symbol, args, this);
      if (!h) return fn.apply(this, args as never);
      try {
        const res = fn.apply(this, args as never);
        if (res && typeof (res as PromiseLike<unknown>).then === "function") {
          return (res as Promise<unknown>).then(
            (v) => {
              h.onReturn(v);
              return v;
            },
            (err) => {
              h.onThrow(err);
              throw err;
            },
          );
        }
        h.onReturn(res);
        return res;
      } catch (err) {
        h.onThrow(err);
        throw err;
      }
    } as unknown as T;
  }

  async flush(): Promise<void> {
    await this.exporter?.flush();
  }

  async shutdown(): Promise<void> {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    await this.exporter?.shutdown();
    this.byTarget.clear();
  }
}

function normalizeMod(p: string): string {
  // Normalize separators, leading `./`, compiled `dist/` prefix, and `.js`/`.mjs`/`.ts`/`.tsx` extensions
  // so a probe written against `src/checkout.ts` matches `dist/checkout.js` transparently.
  return p
    .replace(/\\/g, "/")
    .replace(/^\.\//, "")
    .replace(/^(dist|build)\//, "src/")
    .replace(/\.[cm]?[jt]sx?$/, "");
}

export const defaultRuntime = new ObservationRuntime();
export const initObservations = (opts: ObserveInitOptions) => defaultRuntime.init(opts);
export const observeFn = <T extends (...args: never[]) => unknown>(modulePath: string, symbol: string, fn: T) =>
  defaultRuntime.wrap(modulePath, symbol, fn);

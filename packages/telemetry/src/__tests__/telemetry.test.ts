import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ClickHouseTelemetryStore, OtlpForwarder, SqliteTelemetryStore, TelemetryService } from "../index.js";

describe("@ensemble-airlock/telemetry", () => {
  it("ingests OTLP traces/logs/metrics, groups errors, and previews monitors", async () => {
    const store = new SqliteTelemetryStore(":memory:");
    const svc = new TelemetryService(store);
    const nowNano = `${BigInt(Date.now()) * 1_000_000n}`;
    const endNano = `${BigInt(Date.now() + 42) * 1_000_000n}`;

    await svc.ingestOtlpTraces({
      resourceSpans: [
        {
          resource: { attributes: [{ key: "service.name", value: { stringValue: "billing" } }] },
          scopeSpans: [
            {
              spans: [
                {
                  traceId: "t1",
                  spanId: "s1",
                  name: "chargeCard",
                  startTimeUnixNano: nowNano,
                  endTimeUnixNano: endNano,
                  status: { code: 2 },
                  attributes: [{ key: "exception.message", value: { stringValue: "card_declined" } }],
                },
              ],
            },
          ],
        },
      ],
    });

    const traces = await svc.queryTraces({ service: "billing", status: "error" });
    assert.equal(traces.length, 1);
    assert.equal(traces[0]!.name, "chargeCard");

    const errors = await svc.queryErrors({ service: "billing" });
    assert.equal(errors.length, 1);
    assert.equal(errors[0]!.message, "card_declined");

    const preview = await svc.previewMonitor({ service: "billing", signal: "error_count", threshold: 1, windowMinutes: 15, bucketMinutes: 5 });
    assert.equal(preview.wouldFireNow, true);
    store.close();
  });

  it("ClickHouseTelemetryStore issues parameterized queries and OtlpForwarder forwards signals", async () => {
    const calls: Array<{ url: string; body: string }> = [];
    const ch = new ClickHouseTelemetryStore({
      url: "http://ch.local:8123",
      database: "obs",
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        const u = String(url);
        calls.push({ url: u, body: String(init?.body ?? "") });
        if (u.includes("SELECT")) {
          return new Response(
            JSON.stringify({
              trace_id: "t1",
              span_id: "s1",
              parent_span_id: null,
              service: "api",
              environment: "production",
              name: "validateOrder",
              status: "ok",
              duration_ms: 4.5,
              started_at: "2026-12-19 12:00:00.000",
              observation_id: "obs.1",
              attributes_json: '{"postal":""}',
            }) + "\n",
            { status: 200 },
          );
        }
        return new Response("", { status: 200 });
      }) as typeof fetch,
    });

    await ch.insertSpans([
      {
        traceId: "t1",
        spanId: "s1",
        parentSpanId: null,
        service: "api",
        environment: "production",
        name: "validateOrder",
        status: "ok",
        durationMs: 4.5,
        startedAt: "2026-12-19T12:00:00.000Z",
        observationId: "obs.1",
        attributes: { postal: "" },
      },
    ]);
    const rows = await ch.queryTraces({ service: "api", status: "all", sinceMinutes: 15, limit: 10 });
    assert.equal(rows.length, 1);
    assert.equal(rows[0]!.observationId, "obs.1");
    assert.ok(calls.some((c) => c.url.includes("param_service=api")), "must bind ClickHouse HTTP query parameters");

    const forwarded: string[] = [];
    const fwd = new OtlpForwarder({
      endpoint: "http://otel.local:4318",
      fetchImpl: (async (url: string | URL | Request) => {
        forwarded.push(String(url));
        return new Response("{}", { status: 200 });
      }) as typeof fetch,
    });
    await fwd.forward("traces", { resourceSpans: [] });
    assert.deepEqual(forwarded, ["http://otel.local:4318/v1/traces"]);
  });
});

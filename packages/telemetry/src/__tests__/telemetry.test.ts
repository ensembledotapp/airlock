import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { SqliteTelemetryStore, TelemetryService } from "../index.js";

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
});

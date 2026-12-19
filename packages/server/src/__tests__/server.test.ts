import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ObservationRuntime } from "@ensemble-airlock/observe-node";
import { startAirlockServer } from "../index.js";

describe("@ensemble-airlock/server modular HTTP + MCP + Live Observations end-to-end", () => {
  it("runs Airlock-only mode (--modules sql,cli) with zero observe/telemetry endpoints or MCP tools", async () => {
    const srv = await startAirlockServer({
      port: 0,
      modules: ["sql", "cli"],
      adminToken: "adm",
      agentToken: "agt",
    });
    try {
      assert.equal(srv.telemetry, null, "no telemetry store initialized when observe module is off");
      const res = await fetch(`${srv.url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer agt" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      const rpc = (await res.json()) as { result: { tools: Array<{ name: string }> } };
      const names = rpc.result.tools.map((t) => t.name);
      assert.ok(names.includes("airlock_sql_read"));
      assert.ok(names.includes("airlock_cli_read"));
      assert.ok(!names.includes("observe_publish"), "observe tools absent in airlock-only mode");
      assert.ok(!names.includes("telemetry_query_traces"), "telemetry tools absent in airlock-only mode");
    } finally {
      await srv.close();
    }
  });

  it("end-to-end zero-deploy Live Observation: publish via MCP -> approve prod -> capture -> query redacted telemetry & monitor preview", async () => {
    const srv = await startAirlockServer({
      port: 0,
      modules: ["observe"],
      adminToken: "adm-tok",
      agentToken: "agt-tok",
      ingestToken: "ing-tok",
    });
    const rt = new ObservationRuntime();
    try {
      rt.init({
        service: "checkout-api",
        environment: "production",
        controlUrl: srv.url,
        otlpEndpoint: srv.url,
        apiKey: "ing-tok",
        pollIntervalMs: 60_000,
        flushIntervalMs: 0,
      });

      const validateOrder = rt.wrap("src/checkout.ts", "validateOrder", (order: { postalCode: string; email: string }) => {
        if (!order.postalCode) return { ok: false, code: "INVALID_POSTAL" };
        return { ok: true };
      });

      // 1. Before probe: running function produces zero telemetry
      validateOrder({ postalCode: "", email: "alice@example.com" });
      await rt.flush();
      assert.equal((await srv.telemetry!.queryLogs({ service: "checkout-api" })).length, 0);

      // 2. Agent proposes a Live Observation via MCP on production -> enters pending_approval
      const mcpCall = async (token: string, name: string, args: Record<string, unknown>) => {
        const res = await fetch(`${srv.url}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
        });
        const body = (await res.json()) as { result: { content: Array<{ text: string }> } };
        return JSON.parse(body.result.content[0]!.text);
      };

      const pub = await mcpCall("agt-tok", "observe_publish", {
        spec: {
          id: "checkout.validate",
          description: "Capture failed checkout validations without redeploying",
          service: "checkout-api",
          environment: "production",
          mode: "overlay",
          ttlSeconds: 600,
          target: { module: "src/checkout.ts", symbol: "validateOrder" },
          at: "return",
          when: [{ path: "result.ok", eq: false }],
          capture: {
            postalCode: { path: "args.0.postalCode", type: "string" },
            email: { path: "args.0.email", type: "string" },
            code: { path: "result.code", type: "string" },
          },
          emit: {
            event: "checkout.validation_failed",
            span: true,
            metric: { name: "checkout.validation_failures", kind: "counter" },
          },
        },
      });
      assert.equal(pub.status, "pending_approval");

      // 3. Human admin approves the production probe
      const approveRes = await fetch(`${srv.url}/api/executions/${pub.execution.id}/approve`, {
        method: "POST",
        headers: { authorization: "Bearer adm-tok" },
      });
      assert.equal(approveRes.status, 200);

      // 4. Running service picks up probe with ZERO redeploy!
      await rt.pollNow();
      assert.equal(rt.activeCount(), 1);

      // 5. Trigger traffic: 1 valid (filtered out by `when`), 2 invalid (captured!)
      validateOrder({ postalCode: "94107", email: "ok@example.com" });
      validateOrder({ postalCode: "", email: "alice@example.com" });
      validateOrder({ postalCode: "", email: "bob@example.com" });
      await rt.flush();

      // 6. Agent queries logs, traces, metrics, and previews a monitor via MCP
      const logs = await mcpCall("agt-tok", "telemetry_query_logs", { observationId: "checkout.validate" });
      assert.equal(logs.length, 2);
      assert.equal(logs[0].attributes.postalCode, "");
      assert.equal(logs[0].attributes.code, "INVALID_POSTAL");
      assert.equal(logs[0].attributes.email, "[REDACTED]", "PII email automatically redacted");

      const metrics = await mcpCall("agt-tok", "telemetry_query_metrics", { name: "checkout.validation_failures" });
      assert.equal(metrics.length, 2);

      const preview = await mcpCall("agt-tok", "telemetry_preview_monitor", {
        service: "checkout-api",
        observationId: "checkout.validate",
        signal: "event_count",
        threshold: 2,
        windowMinutes: 15,
        bucketMinutes: 5,
      });
      assert.equal(preview.wouldFireNow, true);
      assert.ok(preview.bucketsBreached >= 1);
    } finally {
      await rt.shutdown();
      await srv.close();
    }
  });
});

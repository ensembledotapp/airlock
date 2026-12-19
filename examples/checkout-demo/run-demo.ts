/**
 * Runnable 10-second end-to-end demo:
 *   pnpm demo
 *
 * Shows a live `checkout-api` failing with no debug logs -> an AI agent attaches a zero-deploy
 * Live Observation probe over MCP -> human approves on production -> the next request immediately
 * streams structured, PII-redacted telemetry back to the agent!
 */
import { ObservationRuntime } from "../../packages/observe-node/src/index.js";
import { startAirlockServer } from "../../packages/server/src/index.js";

async function main() {
  const srv = await startAirlockServer({
    port: 0,
    modules: ["sql", "cli", "mcp", "observe"],
    adminToken: "demo-admin",
    agentToken: "demo-agent",
    ingestToken: "demo-ingest",
  });
  const runtime = new ObservationRuntime();

  try {
    console.log(`\n[1] Airlock server listening at ${srv.url} (MCP + OTLP + Approvals)`);
    runtime.init({
      service: "checkout-api",
      environment: "production",
      controlUrl: srv.url,
      otlpEndpoint: srv.url,
      apiKey: "demo-ingest",
      pollIntervalMs: 1_000,
      flushIntervalMs: 0,
    });

    const validateOrder = runtime.wrap(
      "src/checkout/validate.ts",
      "validateOrder",
      (order: { id: string; postalCode: string; customerEmail: string }) => {
        if (!order.postalCode.trim()) return { ok: false, code: "INVALID_POSTAL" };
        return { ok: true, code: "OK" };
      },
    );

    const mcp = async (tool: string, args: Record<string, unknown>) => {
      const res = await fetch(`${srv.url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer demo-agent" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: args } }),
      });
      const body = (await res.json()) as { result: { content: Array<{ text: string }> } };
      return JSON.parse(body.result.content[0]!.text);
    };

    console.log("[2] Bug hits production — no validation logs exist yet.");
    validateOrder({ id: "ord_100", postalCode: "", customerEmail: "alice@example.com" });
    await runtime.flush();
    console.log("    Logs before probe:", (await mcp("telemetry_query_logs", { service: "checkout-api" })).length);

    console.log("[3] Coding agent publishes Live Observation probe via MCP (zero redeploy)...");
    const pub = await mcp("observe_publish", {
      spec: {
        id: "checkout.validate_postal",
        description: "Capture failed checkout validations",
        service: "checkout-api",
        environment: "production",
        mode: "overlay",
        ttlSeconds: 900,
        target: { module: "src/checkout/validate.ts", symbol: "validateOrder" },
        at: "return",
        when: [{ path: "result.ok", eq: false }],
        capture: {
          orderId: { path: "args.0.id", type: "string" },
          postalCode: { path: "args.0.postalCode", type: "string" },
          customerEmail: { path: "args.0.customerEmail", type: "string" },
          errorCode: { path: "result.code", type: "string" },
        },
        emit: { event: "checkout.validation_failed", span: true, metric: { name: "checkout.validation_failures", kind: "counter" } },
      },
    });
    console.log(`    Production gate triggered -> status="${pub.status}" (execution ${pub.execution.id})`);

    console.log("[4] Human operator approves production probe...");
    await fetch(`${srv.url}/api/executions/${pub.execution.id}/approve`, {
      method: "POST",
      headers: { authorization: "Bearer demo-admin" },
    });
    await runtime.pollNow();
    console.log(`    Active probes on running checkout-api: ${runtime.activeCount()}`);

    console.log("[5] Live traffic arrives (zero restart, zero redeploy)...");
    validateOrder({ id: "ord_101", postalCode: "94107", customerEmail: "good@example.com" });
    validateOrder({ id: "ord_102", postalCode: "", customerEmail: "victim@example.com" });
    await runtime.flush();

    const captured = await mcp("telemetry_query_logs", { observationId: "checkout.validate_postal" });
    console.log("[6] Agent queries captured telemetry via MCP:");
    console.log(JSON.stringify(captured, null, 2));
  } finally {
    await runtime.shutdown();
    await srv.close();
  }
}

main();

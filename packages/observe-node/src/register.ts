/**
 * Zero-code-change Node.js 22+ preload:
 *   AIRLOCK_SERVICE=checkout-api AIRLOCK_CONTROL_URL=http://127.0.0.1:7440 \
 *     node --import @ensemble-airlock/observe-node/register server.mjs
 *
 * Registers an ESM/TS module load hook that instruments user modules under `process.cwd()`
 * (skipping `node_modules`) and starts polling the Airlock control plane for Live Observations.
 */
import { registerHooks } from "node:module";
import { fileURLToPath } from "node:url";
import { relative } from "node:path";
import { initObservations } from "./runtime.js";
import { instrumentSource } from "./transform.js";

const enabled = process.env.AIRLOCK_OBSERVE !== "off" && process.env.AIRLOCK_OBSERVE !== "0";

if (enabled) {
  const service = process.env.AIRLOCK_SERVICE ?? process.env.OTEL_SERVICE_NAME ?? "node-app";
  const environment = process.env.AIRLOCK_ENV ?? process.env.NODE_ENV ?? "development";
  const controlUrl = process.env.AIRLOCK_CONTROL_URL;
  const otlpEndpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT ?? controlUrl;
  const apiKey = process.env.AIRLOCK_API_KEY;
  const rootDir = process.env.AIRLOCK_ROOT_DIR ?? process.cwd();

  initObservations({
    service,
    environment,
    controlUrl,
    otlpEndpoint,
    apiKey,
    pollIntervalMs: process.env.AIRLOCK_POLL_MS ? Number(process.env.AIRLOCK_POLL_MS) : 2_000,
  });

  if (typeof registerHooks === "function") {
    registerHooks({
      load(url, context, nextLoad) {
        const res = nextLoad(url, context);
        if (!url.startsWith("file://")) return res;
        if (url.includes("/node_modules/") || url.includes("/packages/observe-node/")) return res;
        const abs = fileURLToPath(url);
        const rel = relative(rootDir, abs).replace(/\\/g, "/");
        if (rel.startsWith("..")) return res;
        if (res.source && (typeof res.source === "string" || Buffer.isBuffer(res.source) || res.source instanceof Uint8Array)) {
          const text = typeof res.source === "string" ? res.source : Buffer.from(res.source).toString("utf8");
          const transformed = instrumentSource(text, rel);
          if (transformed.instrumentedSymbols.length > 0) {
            return { ...res, source: transformed.code };
          }
        }
        return res;
      },
    });
  }
}

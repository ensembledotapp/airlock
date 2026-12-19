import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  captureAttributes,
  evaluatePredicates,
  getActiveTraceContext,
  instrumentSource,
  parseTraceparent,
  readSafePath,
  runWithTraceContext,
} from "../index.js";

describe("@ensemble-airlock/observe-node safety and AST instrumentation", () => {
  it("readSafePath reads plain data, skips JS getters (zero side effects), and blocks prototype/env access", () => {
    let getterCalled = 0;
    const order = {
      postalCode: "94107",
      get computed() {
        getterCalled++;
        return "side-effect";
      },
    };
    assert.equal(readSafePath({ args: [order] }, "args.0.postalCode"), "94107");
    assert.equal(readSafePath({ args: [order] }, "args.0.computed"), undefined);
    assert.equal(getterCalled, 0, "getter must never be invoked by a probe");
    assert.equal(readSafePath({ args: [order] }, "args.0.__proto__"), undefined);
    assert.equal(readSafePath({ args: [order] }, "args.0.constructor"), undefined);
    assert.equal(readSafePath({ args: [order] }, "process.env"), undefined);
  });

  it("evaluatePredicates and captureAttributes enforce typing, maxLen, and PII/secret redaction", () => {
    const ctx = {
      args: [{ postalCode: "", customerEmail: "alice@example.com", apiToken: "sk_live_abcdefghijkl1234" }],
      result: { ok: false, code: "INVALID_POSTAL" },
    };
    assert.equal(evaluatePredicates(ctx, [{ path: "result.ok", eq: false }]), true);
    assert.equal(evaluatePredicates(ctx, [{ path: "result.ok", eq: true }]), false);

    const attrs = captureAttributes(
      ctx,
      {
        postal: { path: "args.0.postalCode", type: "string", maxLen: 32 },
        customerEmail: { path: "args.0.customerEmail", type: "string", maxLen: 64 },
        note: { path: "args.0.apiToken", type: "string", maxLen: 64 },
        code: { path: "result.code", type: "string", maxLen: 32 },
      },
      { redactPii: true },
    );
    assert.equal(attrs.postal, "");
    assert.equal(attrs.code, "INVALID_POSTAL");
    assert.equal(attrs.customerEmail, "[REDACTED]");
    assert.equal(attrs.note, "[REDACTED]");
  });

  it("instrumentSource wraps functions, class methods, and named arrow functions accurately", () => {
    const src = `
export function validateOrder(order: { postalCode: string }) {
  if (!order.postalCode) return { ok: false, code: "INVALID_POSTAL" };
  return { ok: true };
}
export class CheckoutService {
  async saveOrder(order: unknown) {
    return { saved: true };
  }
}
const normalize = (s: string) => {
  return s.trim();
};
`;
    const res = instrumentSource(src, "src/checkout/validate.ts");
    assert.deepEqual(res.instrumentedSymbols, ["validateOrder", "CheckoutService.saveOrder", "normalize"]);
    assert.match(res.code, /__airlockObserveEnter\?\.\("src\/checkout\/validate\.ts", "validateOrder"/);
    assert.match(res.code, /__airlockObserveEnter\?\.\("src\/checkout\/validate\.ts", "CheckoutService\.saveOrder"/);
    assert.match(res.code, /__ap\?\.onReturn\(__ar\)/);
    assert.match(res.code, /__ap\?\.onThrow\(__ae\)/);
  });

  it("parses W3C traceparent and propagates AsyncLocalStorage trace context", () => {
    const parsed = parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    assert.deepEqual(parsed, {
      traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
      parentSpanId: "00f067aa0ba902b7",
    });
    assert.equal(parseTraceparent("invalid"), null);

    const seen = runWithTraceContext(parsed!, () => getActiveTraceContext());
    assert.equal(seen?.traceId, "4bf92f3577b34da6a3ce929d0e0e4736");
  });
});

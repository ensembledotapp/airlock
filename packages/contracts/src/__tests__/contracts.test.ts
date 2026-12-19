import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { observationSpecSchema, safeReadPathSchema } from "../index.js";

describe("@ensemble-airlock/contracts", () => {
  it("validates safe read paths and rejects forbidden prototype/env traversal", () => {
    assert.equal(safeReadPathSchema.safeParse("args.0.postalCode").success, true);
    assert.equal(safeReadPathSchema.safeParse("result.ok").success, true);
    assert.equal(safeReadPathSchema.safeParse("args.0.__proto__").success, false);
    assert.equal(safeReadPathSchema.safeParse("process.env.SECRET").success, false);
    assert.equal(safeReadPathSchema.safeParse("args.0.constructor.prototype").success, false);
  });

  it("supports multi-language runtimes and rejects reading result at enter", () => {
    for (const runtime of ["node", "python", "go", "java", "ruby", "dotnet", "rust"] as const) {
      const ok = observationSpecSchema.safeParse({
        runtime,
        id: "orders.save",
        description: "Track order saves",
        service: "orders-api",
        target: { module: "src/orders.ts", symbol: "saveOrder" },
        at: "return",
        emit: { event: "orders.saved" },
      });
      assert.equal(ok.success, true, runtime);
    }
    const bad = observationSpecSchema.safeParse({
      id: "orders.bad",
      description: "Invalid enter capture",
      service: "orders-api",
      target: { module: "src/orders.ts", symbol: "saveOrder" },
      at: "enter",
      capture: { res: { path: "result.ok", type: "boolean" } },
      emit: { event: "orders.bad" },
    });
    assert.equal(bad.success, false);
  });
});

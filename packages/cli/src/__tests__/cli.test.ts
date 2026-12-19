import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

describe("@ensemble-airlock/cli", () => {
  it("prints help cleanly", () => {
    const entry = fileURLToPath(new URL("../index.ts", import.meta.url));
    const out = execFileSync(process.execPath, ["--import", "tsx", entry, "--help"], { encoding: "utf8" });
    assert.match(out, /airlock serve/);
    assert.match(out, /airlock probe/);
    assert.match(out, /airlock mcp/);
  });
});

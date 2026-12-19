import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  AesGcmEncryptor,
  AirlockError,
  AirlockService,
  assertAllowedCliCommand,
  assertReadOnlySql,
  checkPgTarget,
  isPublicAddress,
  redactRows,
  SqliteAirlockStore,
} from "../index.js";

describe("@ensemble-airlock/core security invariants", () => {
  it("SQL guard blocks writes, multi-statement, EXPLAIN ANALYZE, FOR UPDATE, and denied tables", () => {
    assert.doesNotThrow(() => assertReadOnlySql("SELECT id, email FROM orders WHERE total > 10", ["secrets"]));
    assert.throws(() => assertReadOnlySql("DELETE FROM orders"), (e: unknown) => e instanceof AirlockError && e.reasonCode === "sql_not_read_only");
    assert.throws(() => assertReadOnlySql("SELECT 1; DROP TABLE orders"), (e: unknown) => e instanceof AirlockError && e.reasonCode === "sql_not_read_only");
    assert.throws(() => assertReadOnlySql("EXPLAIN ANALYZE SELECT 1"), (e: unknown) => e instanceof AirlockError && e.reasonCode === "sql_not_read_only");
    assert.throws(() => assertReadOnlySql("SELECT * FROM orders FOR UPDATE"), (e: unknown) => e instanceof AirlockError && e.reasonCode === "sql_not_read_only");
    assert.throws(() => assertReadOnlySql("SELECT * FROM public.secrets", ["secrets"]), (e: unknown) => e instanceof AirlockError && e.reasonCode === "table_denied");
  });

  it("SSRF guard rejects loopback, RFC1918, metadata, and IPv4-mapped IPv6 addresses", async () => {
    assert.equal(isPublicAddress("127.0.0.1"), false);
    assert.equal(isPublicAddress("10.0.0.1"), false);
    assert.equal(isPublicAddress("169.254.169.254"), false);
    assert.equal(isPublicAddress("::ffff:127.0.0.1"), false);
    assert.equal(isPublicAddress("93.184.216.34"), true);

    await assert.rejects(
      checkPgTarget("postgres://u:p@127.0.0.1:5432/db"),
      (e: unknown) => e instanceof AirlockError && e.reasonCode === "address_not_allowed",
    );
    const ok = await checkPgTarget("postgres://u:p@127.0.0.1:5432/db", { allowPrivate: true });
    assert.equal(ok.address, "127.0.0.1");
  });

  it("CLI policy enforces allowlisted subcommands and blocks secret-bearing commands", () => {
    assert.doesNotThrow(() => assertAllowedCliCommand("aws", ["aws", "ec2", "describe-instances"], "read"));
    assert.throws(
      () => assertAllowedCliCommand("aws", ["aws", "configure", "export-credentials"], "read"),
      (e: unknown) => e instanceof AirlockError && e.reasonCode === "cli_not_allowed",
    );
    assert.throws(
      () => assertAllowedCliCommand("ssh", ["ssh", "prod", "ls"], "read"),
      (e: unknown) => e instanceof AirlockError && e.reasonCode === "cli_not_allowed",
    );
  });

  it("redaction strips secret columns, PII columns, JWTs, emails, and API keys", () => {
    const res = redactRows(
      ["id", "email", "password_hash", "note"],
      [{ id: 1, email: "alice@example.com", password_hash: "abc", note: "token sk_live_1234567890abcdef for bob@example.com" }],
      { redactPii: true },
      64 * 1024,
    );
    assert.equal(res.rows[0]!.email, "[REDACTED]");
    assert.equal(res.rows[0]!.password_hash, "[REDACTED]");
    assert.match(String(res.rows[0]!.note), /\[REDACTED_KEY\]/);
    assert.match(String(res.rows[0]!.note), /\[REDACTED_EMAIL\]/);
  });

  it("AES-256-GCM encryptor round-trips credentials cleanly", () => {
    const enc = new AesGcmEncryptor("test-secret-material");
    const cipher = enc.encrypt('{"connectionString":"postgres://u:secret@db.example.com/app"}');
    assert.ok(!cipher.includes("secret"));
    assert.equal(enc.decrypt(cipher), '{"connectionString":"postgres://u:secret@db.example.com/app"}');
  });

  it("enforces module isolation (--modules=sql,cli vs --modules=observe) and prod Live Observation human approvals", async () => {
    const store = new SqliteAirlockStore(":memory:");
    const sqlOnly = new AirlockService({ store, encryptor: new AesGcmEncryptor("k"), enabledModules: ["sql", "cli"] });
    const admin = { scopeId: "s1", userId: "u1", callerKind: "human" as const, role: "admin" as const };
    const agent = { scopeId: "s1", userId: "a1", callerKind: "agent" as const, role: "agent" as const };

    assert.throws(
      () => sqlOnly.validateObservation({ id: "x.y" }),
      (e: unknown) => e instanceof AirlockError && e.reasonCode === "module_disabled",
    );

    const observeSvc = new AirlockService({ store, encryptor: new AesGcmEncryptor("k"), enabledModules: ["observe"] });
    const probeSpec = {
      id: "checkout.validate_postal",
      description: "Capture empty postal codes",
      service: "checkout-api",
      environment: "production",
      mode: "overlay" as const,
      ttlSeconds: 900,
      target: { module: "src/checkout.ts", symbol: "validateOrder" },
      at: "return" as const,
      capture: { postal: { path: "args.0.postalCode", type: "string" as const } },
      emit: { event: "checkout.validation_failed", span: true },
    };

    // Agent publishing to production MUST require human approval
    const pending = await observeSvc.publishObservation(agent, probeSpec);
    assert.equal(pending.status, "pending_approval");

    // Agent CANNOT self-approve
    await assert.rejects(
      observeSvc.approveExecution(agent, pending.execution.id),
      (e: unknown) => e instanceof AirlockError && e.reasonCode === "agent_cannot_approve",
    );

    // Human approves -> probe becomes active in poll endpoint
    const approved = await observeSvc.approveExecution(admin, pending.execution.id);
    assert.equal(approved.status, "succeeded");
    const polled = await observeSvc.pollObservations("s1", "checkout-api", "production");
    assert.equal(polled.observations.length, 1);
    assert.equal(polled.observations[0]!.id, "checkout.validate_postal");
    store.close();
  });
});

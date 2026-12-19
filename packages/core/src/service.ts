/**
 * Unified, modular AirlockService:
 * Supports enabling any subset of modules (`sql`, `cli`, `mcp`, `observe`) so users can run:
 * - Airlock-only (`--modules=sql,cli,mcp`, zero observability overhead)
 * - Live Observations only (`--modules=observe`, zero SQL/CLI runner required)
 * - Both together (default: all four surfaces sharing one policy, redaction, approval, and audit core).
 */
import { randomUUID } from "node:crypto";
import {
  AIRLOCK_DEFAULTS,
  AIRLOCK_MODULES,
  airlockCredentialPayloadSchema,
  airlockTargetConfigSchema,
  createAirlockTargetSchema,
  OBSERVATION_LIMITS,
  observationSpecSchema,
  type ActiveObservationRecord,
  type AirlockCallerKind,
  type AirlockCliProvider,
  type AirlockCredentialPayload,
  type AirlockExecutionView,
  type AirlockModule,
  type AirlockPermissionLevel,
  type AirlockTargetView,
  type CreateAirlockTargetBody,
  type ObservationPollResponse,
  type ObservationSpec,
} from "@ensemble-airlock/contracts";
import { assertAllowedCliCommand, assertAllowedCliEnv } from "./cli-policy.js";
import type { AirlockEncryptor } from "./crypto.js";
import { AirlockError } from "./errors.js";
import {
  HttpAirlockMcpExecutor,
  PgAirlockPostgresExecutor,
  UnconfiguredAirlockCliExecutor,
  type AirlockCliExecutor,
  type AirlockMcpProxyExecutor,
  type AirlockPostgresExecutor,
} from "./executors.js";
import { checkPgTarget, type PgTargetGuardOptions } from "./pg-target-guard.js";
import type { AirlockApprovalNotifier } from "./notifier.js";
import { assertReadOnlySql } from "./sql-guard.js";
import type { AirlockStore, StoredExecution, StoredTarget } from "./store.js";

export interface AirlockActor {
  scopeId: string;
  userId: string | null;
  callerKind: AirlockCallerKind;
  /** Role within the scope: `admin` can manage targets & approve; `approver` can approve; `member` can read/propose; `agent` can read/propose only. */
  role: "admin" | "approver" | "member" | "agent";
}

export interface AirlockServiceDeps {
  store: AirlockStore;
  encryptor: AirlockEncryptor;
  enabledModules?: readonly AirlockModule[];
  postgres?: AirlockPostgresExecutor;
  cli?: AirlockCliExecutor;
  mcpProxy?: AirlockMcpProxyExecutor;
  pgGuard?: PgTargetGuardOptions;
  notifier?: AirlockApprovalNotifier;
  now?: () => Date;
}

const PERM_RANK: Record<AirlockPermissionLevel, number> = { none: 0, read: 1, propose: 2, approve: 3 };

function targetToView(t: StoredTarget): AirlockTargetView {
  return {
    id: t.id,
    scopeId: t.scopeId,
    slug: t.slug,
    name: t.name,
    kind: t.kind,
    provider: t.provider,
    config: t.config,
    hasReadCredentials: Boolean(t.readCredentialsEnc),
    hasWriteCredentials: Boolean(t.writeCredentialsEnc),
    createdAt: t.createdAt,
    updatedAt: t.updatedAt,
  };
}

function execToView(e: StoredExecution): AirlockExecutionView {
  return { ...e };
}

export class AirlockService {
  readonly enabledModules: ReadonlySet<AirlockModule>;
  private readonly pg: AirlockPostgresExecutor;
  private readonly cli: AirlockCliExecutor;
  private readonly mcpProxy: AirlockMcpProxyExecutor;
  private readonly now: () => Date;

  constructor(private readonly d: AirlockServiceDeps) {
    this.enabledModules = new Set(d.enabledModules ?? AIRLOCK_MODULES);
    this.pg = d.postgres ?? new PgAirlockPostgresExecutor(d.pgGuard);
    this.cli = d.cli ?? new UnconfiguredAirlockCliExecutor();
    this.mcpProxy = d.mcpProxy ?? new HttpAirlockMcpExecutor();
    this.now = d.now ?? (() => new Date());
  }

  private requireModule(mod: AirlockModule): void {
    if (!this.enabledModules.has(mod)) {
      throw new AirlockError("module_disabled", `Airlock module "${mod}" is not enabled on this server.`);
    }
  }

  private async assertLevel(actor: AirlockActor, target: StoredTarget, need: AirlockPermissionLevel): Promise<void> {
    if (actor.callerKind === "agent") {
      if (!target.config.allowAgents) throw new AirlockError("forbidden", `Target "${target.slug}" does not allow agent access.`);
      if (need === "approve") throw new AirlockError("agent_cannot_approve", "AI agents can never approve Airlock proposals.");
      if (need === "propose" && !target.config.allowAgentWrites) {
        throw new AirlockError("forbidden", `Target "${target.slug}" does not allow agent write proposals.`);
      }
      return;
    }
    if (actor.role === "admin") return;
    if (actor.role === "approver" && PERM_RANK.approve >= PERM_RANK[need]) return;
    const explicit = actor.userId ? await this.d.store.getPermission(actor.scopeId, target.id, actor.userId) : null;
    const effective: AirlockPermissionLevel = explicit ?? (actor.role === "member" ? "propose" : "none");
    if (PERM_RANK[effective] < PERM_RANK[need]) {
      throw new AirlockError("forbidden", `Requires "${need}" permission on target "${target.slug}".`);
    }
  }

  private async encryptCreds(obj: Record<string, unknown> | undefined): Promise<string | null> {
    if (!obj || Object.keys(obj).length === 0) return null;
    return await this.d.encryptor.encrypt(JSON.stringify(obj));
  }

  private async decryptCreds<T>(enc: string | null): Promise<T | null> {
    if (!enc) return null;
    return JSON.parse(await this.d.encryptor.decrypt(enc)) as T;
  }

  // ── Targets ────────────────────────────────────────────────────────────────

  async createTarget(actor: AirlockActor, input: CreateAirlockTargetBody): Promise<AirlockTargetView> {
    if (actor.role !== "admin" || actor.callerKind === "agent") {
      throw new AirlockError("forbidden", "Only scope admins can create Airlock targets.");
    }
    const parsed = createAirlockTargetSchema.safeParse(input);
    if (!parsed.success) throw new AirlockError("invalid_input", parsed.error.issues[0]?.message ?? "Invalid target.");
    const data = parsed.data;
    const mod: AirlockModule = data.kind === "postgres" ? "sql" : data.kind;
    this.requireModule(mod);

    const existing = await this.d.store.getTargetBySlug(actor.scopeId, data.slug);
    if (existing) throw new AirlockError("conflict", `Target "${data.slug}" already exists.`);

    const config = airlockTargetConfigSchema.parse(data.config);
    const creds: AirlockCredentialPayload = data.credentials ? airlockCredentialPayloadSchema.parse(data.credentials) : {};

    if (data.kind === "postgres") {
      if (creds.readConnectionString) await checkPgTarget(creds.readConnectionString, this.d.pgGuard);
      if (creds.writeConnectionString) await checkPgTarget(creds.writeConnectionString, this.d.pgGuard);
    }
    if (data.kind === "cli") {
      if (creds.readEnv) assertAllowedCliEnv(data.provider as AirlockCliProvider, creds.readEnv);
      if (creds.writeEnv) assertAllowedCliEnv(data.provider as AirlockCliProvider, creds.writeEnv);
    }

    const nowIso = this.now().toISOString();
    const readCredObj =
      data.kind === "postgres" && creds.readConnectionString
        ? { connectionString: creds.readConnectionString }
        : data.kind === "cli" && creds.readEnv
          ? { env: creds.readEnv }
          : data.kind === "mcp" && creds.mcpHeaders
            ? { headers: creds.mcpHeaders }
            : undefined;
    const writeCredObj =
      data.kind === "postgres" && creds.writeConnectionString
        ? { connectionString: creds.writeConnectionString }
        : data.kind === "cli" && creds.writeEnv
          ? { env: creds.writeEnv }
          : undefined;

    const saved = await this.d.store.saveTarget({
      id: randomUUID(),
      scopeId: actor.scopeId,
      slug: data.slug,
      name: data.name,
      kind: data.kind,
      provider: data.provider,
      config,
      readCredentialsEnc: await this.encryptCreds(readCredObj),
      writeCredentialsEnc: await this.encryptCreds(writeCredObj),
      createdAt: nowIso,
      updatedAt: nowIso,
    });
    await this.d.store.appendAudit({
      scopeId: actor.scopeId,
      action: "airlock.target.create",
      actorId: actor.userId,
      callerKind: actor.callerKind,
      targetSlug: saved.slug,
      details: { kind: saved.kind, provider: saved.provider },
    });
    return targetToView(saved);
  }

  async listTargets(actor: AirlockActor): Promise<AirlockTargetView[]> {
    const list = await this.d.store.listTargets(actor.scopeId);
    return list.map(targetToView);
  }

  private async getTargetOrThrow(scopeId: string, slug: string): Promise<StoredTarget> {
    const t = await this.d.store.getTargetBySlug(scopeId, slug);
    if (!t) throw new AirlockError("not_found", `Airlock target "${slug}" was not found.`);
    return t;
  }

  // ── Read SQL / CLI / MCP ──────────────────────────────────────────────────

  async readSql(actor: AirlockActor, targetSlug: string, sql: string) {
    this.requireModule("sql");
    const target = await this.getTargetOrThrow(actor.scopeId, targetSlug);
    if (target.kind !== "postgres") throw new AirlockError("invalid_input", `Target "${targetSlug}" is not a postgres target.`);
    await this.assertLevel(actor, target, "read");
    assertReadOnlySql(sql, target.config.denyTables);

    const creds = await this.decryptCreds<{ connectionString: string }>(target.readCredentialsEnc);
    if (!creds?.connectionString) throw new AirlockError("credentials_missing", `Target "${targetSlug}" has no read database credentials.`);

    const result = await this.pg.queryReadOnly({
      connectionString: creds.connectionString,
      sql,
      maxRows: target.config.maxRows,
      timeoutMs: target.config.timeoutMs,
      maxOutputBytes: target.config.maxOutputBytes,
      redactPii: actor.callerKind === "agent" ? true : target.config.redactPii,
      redactColumns: target.config.redactColumns,
    });
    await this.d.store.appendAudit({
      scopeId: actor.scopeId,
      action: "airlock.sql.read",
      actorId: actor.userId,
      callerKind: actor.callerKind,
      targetSlug: target.slug,
      details: { rowCount: result.rowCount, truncated: result.truncated, redactedMatches: result.redactedMatches },
    });
    return result;
  }

  async readCli(actor: AirlockActor, targetSlug: string, argv: string[]) {
    this.requireModule("cli");
    const target = await this.getTargetOrThrow(actor.scopeId, targetSlug);
    if (target.kind !== "cli") throw new AirlockError("invalid_input", `Target "${targetSlug}" is not a cli target.`);
    await this.assertLevel(actor, target, "read");
    assertAllowedCliCommand(target.provider as AirlockCliProvider, argv, "read");

    const creds = await this.decryptCreds<{ env: Record<string, string> }>(target.readCredentialsEnc);
    const env = creds?.env ?? {};
    assertAllowedCliEnv(target.provider as AirlockCliProvider, env);

    const result = await this.cli.run({
      argv,
      env,
      timeoutMs: target.config.timeoutMs,
      maxOutputBytes: target.config.maxOutputBytes,
      redactPii: actor.callerKind === "agent" ? true : target.config.redactPii,
    });
    await this.d.store.appendAudit({
      scopeId: actor.scopeId,
      action: "airlock.cli.read",
      actorId: actor.userId,
      callerKind: actor.callerKind,
      targetSlug: target.slug,
      details: { binary: argv[0], exitCode: result.exitCode, redactedMatches: result.redactedMatches },
    });
    return result;
  }

  async callMcpTool(actor: AirlockActor, targetSlug: string, tool: string, args: Record<string, unknown>, reason?: string) {
    this.requireModule("mcp");
    const target = await this.getTargetOrThrow(actor.scopeId, targetSlug);
    if (target.kind !== "mcp") throw new AirlockError("invalid_input", `Target "${targetSlug}" is not an mcp target.`);
    if (!target.config.mcpUrl) throw new AirlockError("credentials_missing", `MCP target "${targetSlug}" has no mcpUrl configured.`);

    const isAllowedRead = target.config.mcpAllowedReadTools.includes(tool);
    const isAllowedWrite = target.config.mcpAllowedWriteTools.includes(tool);
    if (!isAllowedRead && !isAllowedWrite) {
      throw new AirlockError("mcp_tool_not_allowed", `MCP tool "${tool}" is not allowlisted on target "${targetSlug}".`);
    }
    if (isAllowedWrite && !isAllowedRead) {
      return {
        pendingApproval: true,
        execution: await this.proposeWrite(actor, targetSlug, { kind: "mcp", tool, args }, reason ?? `Run MCP tool ${tool}`),
      };
    }
    await this.assertLevel(actor, target, "read");
    const creds = await this.decryptCreds<{ headers: Record<string, string> }>(target.readCredentialsEnc);
    const result = await this.mcpProxy.callTool({
      mcpUrl: target.config.mcpUrl,
      headers: creds?.headers ?? {},
      tool,
      args,
      timeoutMs: target.config.timeoutMs,
      maxOutputBytes: target.config.maxOutputBytes,
      redactPii: actor.callerKind === "agent" ? true : target.config.redactPii,
    });
    await this.d.store.appendAudit({
      scopeId: actor.scopeId,
      action: "airlock.mcp.read",
      actorId: actor.userId,
      callerKind: actor.callerKind,
      targetSlug: target.slug,
      details: { tool, redactedMatches: result.redactedMatches },
    });
    return { pendingApproval: false, result };
  }

  // ── Write Proposals & Human Approvals ──────────────────────────────────────

  async proposeWrite(
    actor: AirlockActor,
    targetSlug: string,
    payload: StoredExecution["payload"],
    reason: string,
  ): Promise<AirlockExecutionView> {
    const mod: AirlockModule = payload.kind === "postgres" ? "sql" : payload.kind;
    this.requireModule(mod);
    const target = await this.getTargetOrThrow(actor.scopeId, targetSlug);
    await this.assertLevel(actor, target, "propose");

    if (payload.kind === "cli") {
      assertAllowedCliCommand(target.provider as AirlockCliProvider, payload.argv, "write");
    }

    const now = this.now();
    const expiresAt = new Date(now.getTime() + AIRLOCK_DEFAULTS.approvalTtlMinutes * 60_000).toISOString();
    const exec = await this.d.store.createExecution({
      id: randomUUID(),
      scopeId: actor.scopeId,
      targetId: target.id,
      targetSlug: target.slug,
      mode: "write",
      status: "pending_approval",
      callerKind: actor.callerKind,
      requestedBy: actor.userId,
      approvedBy: null,
      deniedBy: null,
      reason: reason.trim() || null,
      payload,
      result: null,
      expiresAt,
      createdAt: now.toISOString(),
      decidedAt: null,
      completedAt: null,
    });
    await this.d.store.appendAudit({
      scopeId: actor.scopeId,
      action: "airlock.execution.propose",
      actorId: actor.userId,
      callerKind: actor.callerKind,
      targetSlug: target.slug,
      details: { executionId: exec.id, kind: payload.kind },
    });
    const view = execToView(exec);
    void this.d.notifier?.notify({
      type: "approval.requested",
      execution: view,
      summary: view.reason ?? `${payload.kind} proposal on ${target.slug}`,
    }).catch(() => undefined);
    return view;
  }

  async approveExecution(actor: AirlockActor, executionId: string): Promise<AirlockExecutionView> {
    if (actor.callerKind === "agent") {
      throw new AirlockError("agent_cannot_approve", "AI agents can never approve Airlock write proposals.");
    }
    const exec = await this.d.store.getExecution(actor.scopeId, executionId);
    if (!exec) throw new AirlockError("not_found", `Execution "${executionId}" not found.`);
    const target = await this.d.store.getTargetById(actor.scopeId, exec.targetId);
    if (!target) throw new AirlockError("not_found", `Target "${exec.targetSlug}" no longer exists.`);
    await this.assertLevel(actor, target, "approve");

    if (exec.status !== "pending_approval") {
      throw new AirlockError("approval_already_decided", `Execution "${executionId}" is already "${exec.status}".`);
    }
    if (exec.expiresAt && new Date(exec.expiresAt).getTime() < this.now().getTime()) {
      await this.d.store.updateExecution(actor.scopeId, exec.id, { status: "expired", decidedAt: this.now().toISOString() });
      throw new AirlockError("approval_expired", "Approval window expired.");
    }

    const decidedAt = this.now().toISOString();
    await this.d.store.updateExecution(actor.scopeId, exec.id, { status: "running", approvedBy: actor.userId, decidedAt });

    try {
      let result: unknown;
      if (exec.payload.kind === "postgres") {
        const creds = await this.decryptCreds<{ connectionString: string }>(target.writeCredentialsEnc);
        if (!creds?.connectionString) throw new AirlockError("credentials_missing", `Target "${target.slug}" has no separate write credentials.`);
        result = await this.pg.executeWrite({
          connectionString: creds.connectionString,
          sql: exec.payload.sql,
          timeoutMs: target.config.timeoutMs,
          maxOutputBytes: target.config.maxOutputBytes,
          redactPii: target.config.redactPii,
          redactColumns: target.config.redactColumns,
        });
      } else if (exec.payload.kind === "cli") {
        assertAllowedCliCommand(target.provider as AirlockCliProvider, exec.payload.argv, "write");
        const creds = await this.decryptCreds<{ env: Record<string, string> }>(target.writeCredentialsEnc);
        if (!creds?.env) throw new AirlockError("credentials_missing", `Target "${target.slug}" has no separate write CLI credentials.`);
        assertAllowedCliEnv(target.provider as AirlockCliProvider, creds.env);
        result = await this.cli.run({
          argv: exec.payload.argv,
          env: creds.env,
          timeoutMs: target.config.timeoutMs,
          maxOutputBytes: target.config.maxOutputBytes,
          redactPii: target.config.redactPii,
        });
      } else if (exec.payload.kind === "mcp") {
        if (!target.config.mcpUrl) throw new AirlockError("credentials_missing", `MCP target "${target.slug}" has no mcpUrl.`);
        const creds = await this.decryptCreds<{ headers: Record<string, string> }>(target.readCredentialsEnc);
        result = await this.mcpProxy.callTool({
          mcpUrl: target.config.mcpUrl,
          headers: creds?.headers ?? {},
          tool: exec.payload.tool,
          args: exec.payload.args,
          timeoutMs: target.config.timeoutMs,
          maxOutputBytes: target.config.maxOutputBytes,
          redactPii: target.config.redactPii,
        });
      } else if (exec.payload.kind === "observe") {
        if (exec.payload.action === "publish" && exec.payload.probeJson) {
          const spec = observationSpecSchema.parse(JSON.parse(exec.payload.probeJson));
          result = await this.activateObservation(actor.scopeId, spec, exec.requestedBy, actor.userId);
        } else {
          result = await this.deactivateObservation(actor.scopeId, exec.payload.probeId);
        }
      }

      const done = await this.d.store.updateExecution(actor.scopeId, exec.id, {
        status: "succeeded",
        result,
        completedAt: this.now().toISOString(),
      });
      await this.d.store.appendAudit({
        scopeId: actor.scopeId,
        action: "airlock.execution.approve",
        actorId: actor.userId,
        callerKind: actor.callerKind,
        targetSlug: target.slug,
        details: { executionId: exec.id, status: "succeeded" },
      });
      const view = execToView(done!);
      void this.d.notifier?.notify({
        type: "approval.decided",
        decision: "approved",
        execution: view,
        summary: view.reason ?? `Approved execution ${view.id}`,
      }).catch(() => undefined);
      return view;
    } catch (err) {
      await this.d.store.updateExecution(actor.scopeId, exec.id, {
        status: "failed",
        result: { error: err instanceof Error ? err.message : String(err) },
        completedAt: this.now().toISOString(),
      });
      throw err;
    }
  }

  async denyExecution(actor: AirlockActor, executionId: string): Promise<AirlockExecutionView> {
    if (actor.callerKind === "agent") throw new AirlockError("agent_cannot_approve", "Agents cannot deny or approve proposals.");
    const exec = await this.d.store.getExecution(actor.scopeId, executionId);
    if (!exec) throw new AirlockError("not_found", `Execution "${executionId}" not found.`);
    if (exec.status !== "pending_approval") throw new AirlockError("approval_already_decided", `Execution is already "${exec.status}".`);
    const updated = await this.d.store.updateExecution(actor.scopeId, exec.id, {
      status: "denied",
      deniedBy: actor.userId,
      decidedAt: this.now().toISOString(),
    });
    const view = execToView(updated!);
    void this.d.notifier?.notify({
      type: "approval.decided",
      decision: "denied",
      execution: view,
      summary: view.reason ?? `Denied execution ${view.id}`,
    }).catch(() => undefined);
    return view;
  }

  async listExecutions(actor: AirlockActor, status?: StoredExecution["status"]): Promise<AirlockExecutionView[]> {
    return (await this.d.store.listExecutions(actor.scopeId, { status })).map(execToView);
  }

  // ── Live Observations (Dynamic Telemetry Control Plane) ───────────────────

  validateObservation(raw: unknown): { valid: true; spec: ObservationSpec } | { valid: false; errors: string[] } {
    this.requireModule("observe");
    const parsed = observationSpecSchema.safeParse(raw);
    if (parsed.success) return { valid: true, spec: parsed.data };
    return { valid: false, errors: parsed.error.issues.map((i) => `${i.path.join(".") || "root"}: ${i.message}`) };
  }

  /**
   * Publishes a Live Observation probe.
   * - In `development`/`staging` (or when target doesn't require prod approval): activates immediately.
   * - In `production` for agents (or when `requireApprovalForProbes` is true on an observe target): creates an
   *   Airlock approval proposal so a human approves before the running service picks it up!
   */
  async publishObservation(
    actor: AirlockActor,
    rawSpec: unknown,
    opts?: { targetSlug?: string; reason?: string },
  ): Promise<{ status: "active"; observation: ActiveObservationRecord } | { status: "pending_approval"; execution: AirlockExecutionView }> {
    this.requireModule("observe");
    const v = this.validateObservation(rawSpec);
    if (!v.valid) throw new AirlockError("invalid_input", `Invalid Live Observation spec: ${v.errors.join("; ")}`);
    const spec = v.spec;

    const isProd = spec.environment.toLowerCase() === "production" || spec.environment.toLowerCase() === "prod";
    let target = opts?.targetSlug ? await this.d.store.getTargetBySlug(actor.scopeId, opts.targetSlug) : null;
    if (!target) {
      const all = await this.d.store.listTargets(actor.scopeId);
      target = all.find((t) => t.kind === "observe" && t.config.serviceName === spec.service && t.config.environment === spec.environment) ?? null;
    }

    const needsApproval =
      actor.callerKind === "agent" &&
      (target ? target.config.requireApprovalForProbes : isProd);

    if (needsApproval) {
      // Ensure an observe target exists for tracking the approval
      if (!target) {
        const slug = `observe-${spec.service.toLowerCase().replace(/[^a-z0-9_-]/g, "-")}-${spec.environment.toLowerCase().replace(/[^a-z0-9_-]/g, "-")}`.slice(0, 62);
        const nowIso = this.now().toISOString();
        target = await this.d.store.saveTarget({
          id: randomUUID(),
          scopeId: actor.scopeId,
          slug,
          name: `${spec.service} (${spec.environment})`,
          kind: "observe",
          provider: spec.runtime === "python" ? "observe_python" : "observe_node",
          config: airlockTargetConfigSchema.parse({ environment: isProd ? "production" : "development", serviceName: spec.service, requireApprovalForProbes: true }),
          readCredentialsEnc: null,
          writeCredentialsEnc: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        });
      }
      const execution = await this.proposeWrite(
        actor,
        target.slug,
        { kind: "observe", action: "publish", probeId: spec.id, probeJson: JSON.stringify(spec) },
        opts?.reason ?? `Publish Live Observation "${spec.id}" on ${spec.service}/${spec.environment}: ${spec.description}`,
      );
      return { status: "pending_approval", execution };
    }

    const observation = await this.activateObservation(actor.scopeId, spec, actor.userId, actor.callerKind === "human" ? actor.userId : null);
    await this.d.store.appendAudit({
      scopeId: actor.scopeId,
      action: "airlock.observe.publish",
      actorId: actor.userId,
      callerKind: actor.callerKind,
      targetSlug: target?.slug ?? null,
      details: { probeId: spec.id, service: spec.service, environment: spec.environment, mode: spec.mode, expiresAt: observation.expiresAt },
    });
    return { status: "active", observation };
  }

  private async activateObservation(
    scopeId: string,
    spec: ObservationSpec,
    publishedBy: string | null,
    approvedBy: string | null,
  ): Promise<ActiveObservationRecord> {
    const now = this.now();
    const ttl = spec.mode === "overlay" ? (spec.ttlSeconds ?? OBSERVATION_LIMITS.defaultOverlayTtlSeconds) : spec.ttlSeconds;
    const expiresAt = ttl ? new Date(now.getTime() + ttl * 1000).toISOString() : null;
    const revision = await this.d.store.nextObservationRevision(scopeId, spec.service, spec.environment);
    return await this.d.store.upsertObservation(scopeId, {
      id: spec.id,
      revision,
      spec,
      status: "active",
      publishedBy,
      approvedBy,
      createdAt: now.toISOString(),
      expiresAt,
      stoppedAt: null,
    });
  }

  private async deactivateObservation(scopeId: string, id: string): Promise<ActiveObservationRecord> {
    const cur = await this.d.store.getObservation(scopeId, id);
    if (!cur) throw new AirlockError("not_found", `Observation "${id}" not found.`);
    const revision = await this.d.store.nextObservationRevision(scopeId, cur.spec.service, cur.spec.environment);
    return await this.d.store.upsertObservation(scopeId, {
      ...cur,
      revision,
      status: "stopped",
      stoppedAt: this.now().toISOString(),
    });
  }

  async stopObservation(actor: AirlockActor, probeId: string): Promise<ActiveObservationRecord> {
    this.requireModule("observe");
    const stopped = await this.deactivateObservation(actor.scopeId, probeId);
    await this.d.store.appendAudit({
      scopeId: actor.scopeId,
      action: "airlock.observe.stop",
      actorId: actor.userId,
      callerKind: actor.callerKind,
      targetSlug: null,
      details: { probeId },
    });
    return stopped;
  }

  async listObservations(actor: AirlockActor, filter?: { service?: string; environment?: string }): Promise<ActiveObservationRecord[]> {
    this.requireModule("observe");
    await this.expireStaleObservations(actor.scopeId, filter?.service, filter?.environment);
    return this.d.store.listObservations(actor.scopeId, filter);
  }

  /** Called by `@ensemble-airlock/observe-node` SDKs running inside customer services. */
  async pollObservations(scopeId: string, service: string, environment: string): Promise<ObservationPollResponse> {
    this.requireModule("observe");
    await this.expireStaleObservations(scopeId, service, environment);
    const active = await this.d.store.listObservations(scopeId, { service, environment, status: "active" });
    const maxRev = active.reduce((acc, o) => Math.max(acc, o.revision), 0);
    return {
      service,
      environment,
      revision: maxRev,
      observations: active,
      serverTime: this.now().toISOString(),
    };
  }

  private async expireStaleObservations(scopeId: string, service?: string, environment?: string): Promise<void> {
    const nowMs = this.now().getTime();
    const active = await this.d.store.listObservations(scopeId, { service, environment, status: "active" });
    for (const o of active) {
      if (o.expiresAt && new Date(o.expiresAt).getTime() <= nowMs) {
        const rev = await this.d.store.nextObservationRevision(scopeId, o.spec.service, o.spec.environment);
        await this.d.store.upsertObservation(scopeId, { ...o, revision: rev, status: "expired" });
      }
    }
  }

  async listAudit(actor: AirlockActor, limit = 100) {
    return this.d.store.listAudit(actor.scopeId, limit);
  }
}

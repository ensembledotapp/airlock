/**
 * Production-durable PostgreSQL implementation of `AirlockStore`.
 * Supports multi-replica HA deployments with zero extra dependencies beyond `postgres`.
 * Call `await store.init()` once at startup to idempotently create tables and indexes.
 */
import { randomUUID } from "node:crypto";
import postgres, { type Sql } from "postgres";
import type {
  ActiveObservationRecord,
  AirlockCallerKind,
  AirlockExecutionMode,
  AirlockExecutionPayload,
  AirlockExecutionStatus,
  AirlockPermissionLevel,
  AirlockProvider,
  AirlockTargetConfig,
  AirlockTargetKind,
  ObservationSpec,
} from "@ensemble-airlock/contracts";
import type { AirlockStore, AuditEventRecord, StoredExecution, StoredTarget } from "./store.js";

export interface PostgresAirlockStoreOptions {
  connectionString: string;
  /** Table prefix (defaults to `airlock_`). Must be alphanumeric + underscore. */
  tablePrefix?: string;
  maxConnections?: number;
}

function asIso(v: unknown): string {
  if (v instanceof Date) return v.toISOString();
  return String(v);
}

function asIsoOrNull(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  return asIso(v);
}

function parseJson<T>(v: unknown): T {
  if (typeof v === "string") return JSON.parse(v) as T;
  return v as T;
}

export class PostgresAirlockStore implements AirlockStore {
  private readonly sql: Sql;
  private readonly p: string;
  private initialized = false;

  constructor(opts: PostgresAirlockStoreOptions) {
    const prefix = opts.tablePrefix ?? "airlock_";
    if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(prefix)) {
      throw new Error(`Invalid Airlock tablePrefix "${prefix}"`);
    }
    this.p = prefix;
    this.sql = postgres(opts.connectionString, {
      max: opts.maxConnections ?? 10,
      idle_timeout: 20,
      connect_timeout: 10,
    });
  }

  /** Idempotently creates Airlock control-plane tables and indexes. */
  async init(): Promise<void> {
    if (this.initialized) return;
    const tTargets = `${this.p}targets`;
    const tPerms = `${this.p}permissions`;
    const tExecs = `${this.p}executions`;
    const tObs = `${this.p}observations`;
    const tObsRev = `${this.p}observation_revisions`;
    const tAudit = `${this.p}audit_events`;

    await this.sql.unsafe(`
      CREATE TABLE IF NOT EXISTS ${tTargets} (
        id TEXT PRIMARY KEY,
        scope_id TEXT NOT NULL,
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        provider TEXT NOT NULL,
        config_json JSONB NOT NULL,
        read_credentials_enc TEXT,
        write_credentials_enc TEXT,
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        UNIQUE(scope_id, slug)
      );
      CREATE INDEX IF NOT EXISTS idx_${tTargets}_scope ON ${tTargets}(scope_id);

      CREATE TABLE IF NOT EXISTS ${tPerms} (
        scope_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        level TEXT NOT NULL,
        PRIMARY KEY(scope_id, target_id, user_id)
      );

      CREATE TABLE IF NOT EXISTS ${tExecs} (
        id TEXT PRIMARY KEY,
        scope_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        target_slug TEXT NOT NULL,
        mode TEXT NOT NULL,
        status TEXT NOT NULL,
        caller_kind TEXT NOT NULL,
        requested_by TEXT,
        approved_by TEXT,
        denied_by TEXT,
        reason TEXT,
        payload_json JSONB NOT NULL,
        result_json JSONB,
        expires_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL,
        decided_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ
      );
      CREATE INDEX IF NOT EXISTS idx_${tExecs}_scope_created ON ${tExecs}(scope_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_${tExecs}_scope_status ON ${tExecs}(scope_id, status, created_at DESC);

      CREATE TABLE IF NOT EXISTS ${tObs} (
        scope_id TEXT NOT NULL,
        id TEXT NOT NULL,
        service TEXT NOT NULL,
        environment TEXT NOT NULL,
        status TEXT NOT NULL,
        revision INTEGER NOT NULL,
        spec_json JSONB NOT NULL,
        published_by TEXT,
        approved_by TEXT,
        created_at TIMESTAMPTZ NOT NULL,
        expires_at TIMESTAMPTZ,
        stopped_at TIMESTAMPTZ,
        PRIMARY KEY(scope_id, id)
      );
      CREATE INDEX IF NOT EXISTS idx_${tObs}_poll ON ${tObs}(scope_id, service, environment, status);

      CREATE TABLE IF NOT EXISTS ${tObsRev} (
        scope_id TEXT NOT NULL,
        service TEXT NOT NULL,
        environment TEXT NOT NULL,
        revision INTEGER NOT NULL,
        PRIMARY KEY(scope_id, service, environment)
      );

      CREATE TABLE IF NOT EXISTS ${tAudit} (
        id TEXT PRIMARY KEY,
        scope_id TEXT NOT NULL,
        action TEXT NOT NULL,
        actor_id TEXT,
        caller_kind TEXT NOT NULL,
        target_slug TEXT,
        details_json JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_${tAudit}_scope_created ON ${tAudit}(scope_id, created_at DESC);
    `);
    this.initialized = true;
  }

  private async ensureInit(): Promise<void> {
    if (!this.initialized) await this.init();
  }

  private mapTarget(r: Record<string, unknown>): StoredTarget {
    return {
      id: String(r.id),
      scopeId: String(r.scope_id),
      slug: String(r.slug),
      name: String(r.name),
      kind: String(r.kind) as AirlockTargetKind,
      provider: String(r.provider) as AirlockProvider,
      config: parseJson<AirlockTargetConfig>(r.config_json),
      readCredentialsEnc: r.read_credentials_enc ? String(r.read_credentials_enc) : null,
      writeCredentialsEnc: r.write_credentials_enc ? String(r.write_credentials_enc) : null,
      createdAt: asIso(r.created_at),
      updatedAt: asIso(r.updated_at),
    };
  }

  private mapExec(r: Record<string, unknown>): StoredExecution {
    return {
      id: String(r.id),
      scopeId: String(r.scope_id),
      targetId: String(r.target_id),
      targetSlug: String(r.target_slug),
      mode: String(r.mode) as AirlockExecutionMode,
      status: String(r.status) as AirlockExecutionStatus,
      callerKind: String(r.caller_kind) as AirlockCallerKind,
      requestedBy: r.requested_by ? String(r.requested_by) : null,
      approvedBy: r.approved_by ? String(r.approved_by) : null,
      deniedBy: r.denied_by ? String(r.denied_by) : null,
      reason: r.reason ? String(r.reason) : null,
      payload: parseJson<AirlockExecutionPayload>(r.payload_json),
      result: r.result_json === null || r.result_json === undefined ? null : parseJson<unknown>(r.result_json),
      expiresAt: asIsoOrNull(r.expires_at),
      createdAt: asIso(r.created_at),
      decidedAt: asIsoOrNull(r.decided_at),
      completedAt: asIsoOrNull(r.completed_at),
    };
  }

  private mapObs(r: Record<string, unknown>): ActiveObservationRecord {
    return {
      id: String(r.id),
      spec: parseJson<ObservationSpec>(r.spec_json),
      status: String(r.status) as ActiveObservationRecord["status"],
      revision: Number(r.revision),
      publishedBy: r.published_by ? String(r.published_by) : null,
      approvedBy: r.approved_by ? String(r.approved_by) : null,
      createdAt: asIso(r.created_at),
      expiresAt: asIsoOrNull(r.expires_at),
      stoppedAt: asIsoOrNull(r.stopped_at),
    };
  }

  async listTargets(scopeId: string): Promise<StoredTarget[]> {
    await this.ensureInit();
    const rows = await this.sql.unsafe(`SELECT * FROM ${this.p}targets WHERE scope_id = $1 ORDER BY slug ASC`, [scopeId]);
    return rows.map((r) => this.mapTarget(r));
  }

  async getTargetBySlug(scopeId: string, slug: string): Promise<StoredTarget | null> {
    await this.ensureInit();
    const rows = await this.sql.unsafe(`SELECT * FROM ${this.p}targets WHERE scope_id = $1 AND slug = $2 LIMIT 1`, [scopeId, slug]);
    return rows[0] ? this.mapTarget(rows[0]) : null;
  }

  async getTargetById(scopeId: string, id: string): Promise<StoredTarget | null> {
    await this.ensureInit();
    const rows = await this.sql.unsafe(`SELECT * FROM ${this.p}targets WHERE scope_id = $1 AND id = $2 LIMIT 1`, [scopeId, id]);
    return rows[0] ? this.mapTarget(rows[0]) : null;
  }

  async saveTarget(t: StoredTarget): Promise<StoredTarget> {
    await this.ensureInit();
    await this.sql.unsafe(
      `INSERT INTO ${this.p}targets
       (id, scope_id, slug, name, kind, provider, config_json, read_credentials_enc, write_credentials_enc, created_at, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11)
       ON CONFLICT (id) DO UPDATE SET
         slug = EXCLUDED.slug,
         name = EXCLUDED.name,
         kind = EXCLUDED.kind,
         provider = EXCLUDED.provider,
         config_json = EXCLUDED.config_json,
         read_credentials_enc = EXCLUDED.read_credentials_enc,
         write_credentials_enc = EXCLUDED.write_credentials_enc,
         updated_at = EXCLUDED.updated_at`,
      [
        t.id,
        t.scopeId,
        t.slug,
        t.name,
        t.kind,
        t.provider,
        JSON.stringify(t.config),
        t.readCredentialsEnc,
        t.writeCredentialsEnc,
        t.createdAt,
        t.updatedAt,
      ],
    );
    return t;
  }

  async deleteTarget(scopeId: string, slug: string): Promise<boolean> {
    await this.ensureInit();
    const res = await this.sql.unsafe(`DELETE FROM ${this.p}targets WHERE scope_id = $1 AND slug = $2 RETURNING id`, [scopeId, slug]);
    return res.length > 0;
  }

  async getPermission(scopeId: string, targetId: string, userId: string): Promise<AirlockPermissionLevel | null> {
    await this.ensureInit();
    const rows = await this.sql.unsafe(
      `SELECT level FROM ${this.p}permissions WHERE scope_id = $1 AND target_id = $2 AND user_id = $3 LIMIT 1`,
      [scopeId, targetId, userId],
    );
    return rows[0] ? (String(rows[0].level) as AirlockPermissionLevel) : null;
  }

  async setPermission(scopeId: string, targetId: string, userId: string, level: AirlockPermissionLevel): Promise<void> {
    await this.ensureInit();
    await this.sql.unsafe(
      `INSERT INTO ${this.p}permissions (scope_id, target_id, user_id, level)
       VALUES ($1,$2,$3,$4)
       ON CONFLICT (scope_id, target_id, user_id) DO UPDATE SET level = EXCLUDED.level`,
      [scopeId, targetId, userId, level],
    );
  }

  async createExecution(e: StoredExecution): Promise<StoredExecution> {
    await this.ensureInit();
    await this.sql.unsafe(
      `INSERT INTO ${this.p}executions
       (id, scope_id, target_id, target_slug, mode, status, caller_kind, requested_by, approved_by, denied_by, reason, payload_json, result_json, expires_at, created_at, decided_at, completed_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13::jsonb,$14,$15,$16,$17)`,
      [
        e.id,
        e.scopeId,
        e.targetId,
        e.targetSlug,
        e.mode,
        e.status,
        e.callerKind,
        e.requestedBy,
        e.approvedBy,
        e.deniedBy,
        e.reason,
        JSON.stringify(e.payload),
        e.result === null ? null : JSON.stringify(e.result),
        e.expiresAt,
        e.createdAt,
        e.decidedAt,
        e.completedAt,
      ],
    );
    return e;
  }

  async getExecution(scopeId: string, id: string): Promise<StoredExecution | null> {
    await this.ensureInit();
    const rows = await this.sql.unsafe(`SELECT * FROM ${this.p}executions WHERE scope_id = $1 AND id = $2 LIMIT 1`, [scopeId, id]);
    return rows[0] ? this.mapExec(rows[0]) : null;
  }

  async listExecutions(scopeId: string, opts?: { status?: AirlockExecutionStatus; limit?: number }): Promise<StoredExecution[]> {
    await this.ensureInit();
    const limit = Math.min(opts?.limit ?? 50, 200);
    const rows = opts?.status
      ? await this.sql.unsafe(
          `SELECT * FROM ${this.p}executions WHERE scope_id = $1 AND status = $2 ORDER BY created_at DESC LIMIT $3`,
          [scopeId, opts.status, limit],
        )
      : await this.sql.unsafe(
          `SELECT * FROM ${this.p}executions WHERE scope_id = $1 ORDER BY created_at DESC LIMIT $2`,
          [scopeId, limit],
        );
    return rows.map((r) => this.mapExec(r));
  }

  async updateExecution(scopeId: string, id: string, patch: Partial<StoredExecution>): Promise<StoredExecution | null> {
    await this.ensureInit();
    const cur = await this.getExecution(scopeId, id);
    if (!cur) return null;
    const next: StoredExecution = { ...cur, ...patch };
    await this.sql.unsafe(
      `UPDATE ${this.p}executions
       SET status = $1, approved_by = $2, denied_by = $3, result_json = $4::jsonb, decided_at = $5, completed_at = $6
       WHERE scope_id = $7 AND id = $8`,
      [
        next.status,
        next.approvedBy,
        next.deniedBy,
        next.result === null ? null : JSON.stringify(next.result),
        next.decidedAt,
        next.completedAt,
        scopeId,
        id,
      ],
    );
    return next;
  }

  async upsertObservation(scopeId: string, record: ActiveObservationRecord): Promise<ActiveObservationRecord> {
    await this.ensureInit();
    await this.sql.unsafe(
      `INSERT INTO ${this.p}observations
       (scope_id, id, service, environment, status, revision, spec_json, published_by, approved_by, created_at, expires_at, stopped_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12)
       ON CONFLICT (scope_id, id) DO UPDATE SET
         service = EXCLUDED.service,
         environment = EXCLUDED.environment,
         status = EXCLUDED.status,
         revision = EXCLUDED.revision,
         spec_json = EXCLUDED.spec_json,
         approved_by = EXCLUDED.approved_by,
         expires_at = EXCLUDED.expires_at,
         stopped_at = EXCLUDED.stopped_at`,
      [
        scopeId,
        record.id,
        record.spec.service,
        record.spec.environment,
        record.status,
        record.revision,
        JSON.stringify(record.spec),
        record.publishedBy,
        record.approvedBy,
        record.createdAt,
        record.expiresAt,
        record.stoppedAt,
      ],
    );
    return record;
  }

  async getObservation(scopeId: string, id: string): Promise<ActiveObservationRecord | null> {
    await this.ensureInit();
    const rows = await this.sql.unsafe(`SELECT * FROM ${this.p}observations WHERE scope_id = $1 AND id = $2 LIMIT 1`, [scopeId, id]);
    return rows[0] ? this.mapObs(rows[0]) : null;
  }

  async listObservations(
    scopeId: string,
    filter?: { service?: string; environment?: string; status?: ActiveObservationRecord["status"] },
  ): Promise<ActiveObservationRecord[]> {
    await this.ensureInit();
    const clauses = ["scope_id = $1"];
    const params: unknown[] = [scopeId];
    if (filter?.service) {
      params.push(filter.service);
      clauses.push(`service = $${params.length}`);
    }
    if (filter?.environment) {
      params.push(filter.environment);
      clauses.push(`environment = $${params.length}`);
    }
    if (filter?.status) {
      params.push(filter.status);
      clauses.push(`status = $${params.length}`);
    }
    const rows = await this.sql.unsafe(
      `SELECT * FROM ${this.p}observations WHERE ${clauses.join(" AND ")} ORDER BY created_at DESC`,
      params as never[],
    );
    return rows.map((r) => this.mapObs(r));
  }

  async nextObservationRevision(scopeId: string, service: string, environment: string): Promise<number> {
    await this.ensureInit();
    const rows = await this.sql.unsafe(
      `INSERT INTO ${this.p}observation_revisions (scope_id, service, environment, revision)
       VALUES ($1, $2, $3, 1)
       ON CONFLICT (scope_id, service, environment)
       DO UPDATE SET revision = ${this.p}observation_revisions.revision + 1
       RETURNING revision`,
      [scopeId, service, environment],
    );
    return Number(rows[0]!.revision);
  }

  async appendAudit(event: Omit<AuditEventRecord, "id" | "createdAt">): Promise<AuditEventRecord> {
    await this.ensureInit();
    const rec: AuditEventRecord = { ...event, id: randomUUID(), createdAt: new Date().toISOString() };
    await this.sql.unsafe(
      `INSERT INTO ${this.p}audit_events (id, scope_id, action, actor_id, caller_kind, target_slug, details_json, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8)`,
      [rec.id, rec.scopeId, rec.action, rec.actorId, rec.callerKind, rec.targetSlug, JSON.stringify(rec.details), rec.createdAt],
    );
    return rec;
  }

  async listAudit(scopeId: string, limit = 100): Promise<AuditEventRecord[]> {
    await this.ensureInit();
    const rows = await this.sql.unsafe(
      `SELECT * FROM ${this.p}audit_events WHERE scope_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [scopeId, Math.min(limit, 500)],
    );
    return rows.map((r) => ({
      id: String(r.id),
      scopeId: String(r.scope_id),
      action: String(r.action),
      actorId: r.actor_id ? String(r.actor_id) : null,
      callerKind: String(r.caller_kind) as AirlockCallerKind,
      targetSlug: r.target_slug ? String(r.target_slug) : null,
      details: parseJson<Record<string, unknown>>(r.details_json),
      createdAt: asIso(r.created_at),
    }));
  }

  async close(): Promise<void> {
    await this.sql.end();
  }
}

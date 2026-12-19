/**
 * Pluggable persistence layer for Airlock targets, approvals/executions, Live Observations, and audit trail.
 * Ships with:
 * - `MemoryAirlockStore` (unit tests / ephemeral runs)
 * - `SqliteAirlockStore` (zero-dependency standalone persistence using Node 22's built-in `node:sqlite`)
 */
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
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

export interface StoredTarget {
  id: string;
  scopeId: string;
  slug: string;
  name: string;
  kind: AirlockTargetKind;
  provider: AirlockProvider;
  config: AirlockTargetConfig;
  readCredentialsEnc: string | null;
  writeCredentialsEnc: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface StoredExecution {
  id: string;
  scopeId: string;
  targetId: string;
  targetSlug: string;
  mode: AirlockExecutionMode;
  status: AirlockExecutionStatus;
  callerKind: AirlockCallerKind;
  requestedBy: string | null;
  approvedBy: string | null;
  deniedBy: string | null;
  reason: string | null;
  payload: AirlockExecutionPayload;
  result: unknown;
  expiresAt: string | null;
  createdAt: string;
  decidedAt: string | null;
  completedAt: string | null;
}

export interface AuditEventRecord {
  id: string;
  scopeId: string;
  action: string;
  actorId: string | null;
  callerKind: AirlockCallerKind;
  targetSlug: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface AirlockStore {
  listTargets(scopeId: string): Promise<StoredTarget[]>;
  getTargetBySlug(scopeId: string, slug: string): Promise<StoredTarget | null>;
  getTargetById(scopeId: string, id: string): Promise<StoredTarget | null>;
  saveTarget(target: StoredTarget): Promise<StoredTarget>;
  deleteTarget(scopeId: string, slug: string): Promise<boolean>;

  getPermission(scopeId: string, targetId: string, userId: string): Promise<AirlockPermissionLevel | null>;
  setPermission(scopeId: string, targetId: string, userId: string, level: AirlockPermissionLevel): Promise<void>;

  createExecution(exec: StoredExecution): Promise<StoredExecution>;
  getExecution(scopeId: string, id: string): Promise<StoredExecution | null>;
  listExecutions(scopeId: string, opts?: { status?: AirlockExecutionStatus; limit?: number }): Promise<StoredExecution[]>;
  updateExecution(scopeId: string, id: string, patch: Partial<StoredExecution>): Promise<StoredExecution | null>;

  upsertObservation(scopeId: string, record: ActiveObservationRecord): Promise<ActiveObservationRecord>;
  getObservation(scopeId: string, id: string): Promise<ActiveObservationRecord | null>;
  listObservations(scopeId: string, filter?: { service?: string; environment?: string; status?: ActiveObservationRecord["status"] }): Promise<ActiveObservationRecord[]>;
  nextObservationRevision(scopeId: string, service: string, environment: string): Promise<number>;

  appendAudit(event: Omit<AuditEventRecord, "id" | "createdAt">): Promise<AuditEventRecord>;
  listAudit(scopeId: string, limit?: number): Promise<AuditEventRecord[]>;
}

export class MemoryAirlockStore implements AirlockStore {
  private readonly targets = new Map<string, StoredTarget>();
  private readonly perms = new Map<string, AirlockPermissionLevel>();
  private readonly execs = new Map<string, StoredExecution>();
  private readonly obs = new Map<string, ActiveObservationRecord>();
  private readonly obsRevs = new Map<string, number>();
  private readonly audits: AuditEventRecord[] = [];

  async listTargets(scopeId: string) {
    return [...this.targets.values()].filter((t) => t.scopeId === scopeId);
  }
  async getTargetBySlug(scopeId: string, slug: string) {
    return [...this.targets.values()].find((t) => t.scopeId === scopeId && t.slug === slug) ?? null;
  }
  async getTargetById(scopeId: string, id: string) {
    const t = this.targets.get(id);
    return t && t.scopeId === scopeId ? t : null;
  }
  async saveTarget(target: StoredTarget) {
    this.targets.set(target.id, target);
    return target;
  }
  async deleteTarget(scopeId: string, slug: string) {
    const t = await this.getTargetBySlug(scopeId, slug);
    if (!t) return false;
    return this.targets.delete(t.id);
  }

  async getPermission(scopeId: string, targetId: string, userId: string) {
    return this.perms.get(`${scopeId}:${targetId}:${userId}`) ?? null;
  }
  async setPermission(scopeId: string, targetId: string, userId: string, level: AirlockPermissionLevel) {
    this.perms.set(`${scopeId}:${targetId}:${userId}`, level);
  }

  async createExecution(exec: StoredExecution) {
    this.execs.set(exec.id, exec);
    return exec;
  }
  async getExecution(scopeId: string, id: string) {
    const e = this.execs.get(id);
    return e && e.scopeId === scopeId ? e : null;
  }
  async listExecutions(scopeId: string, opts?: { status?: AirlockExecutionStatus; limit?: number }) {
    let list = [...this.execs.values()].filter((e) => e.scopeId === scopeId);
    if (opts?.status) list = list.filter((e) => e.status === opts.status);
    list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return list.slice(0, opts?.limit ?? 50);
  }
  async updateExecution(scopeId: string, id: string, patch: Partial<StoredExecution>) {
    const cur = await this.getExecution(scopeId, id);
    if (!cur) return null;
    const next = { ...cur, ...patch };
    this.execs.set(id, next);
    return next;
  }

  async upsertObservation(scopeId: string, record: ActiveObservationRecord) {
    this.obs.set(`${scopeId}:${record.id}`, record);
    return record;
  }
  async getObservation(scopeId: string, id: string) {
    return this.obs.get(`${scopeId}:${id}`) ?? null;
  }
  async listObservations(scopeId: string, filter?: { service?: string; environment?: string; status?: ActiveObservationRecord["status"] }) {
    const prefix = `${scopeId}:`;
    let out: ActiveObservationRecord[] = [];
    for (const [k, v] of this.obs.entries()) {
      if (!k.startsWith(prefix)) continue;
      if (filter?.service && v.spec.service !== filter.service) continue;
      if (filter?.environment && v.spec.environment !== filter.environment) continue;
      if (filter?.status && v.status !== filter.status) continue;
      out.push(v);
    }
    return out;
  }
  async nextObservationRevision(scopeId: string, service: string, environment: string) {
    const k = `${scopeId}:${service}:${environment}`;
    const next = (this.obsRevs.get(k) ?? 0) + 1;
    this.obsRevs.set(k, next);
    return next;
  }

  async appendAudit(event: Omit<AuditEventRecord, "id" | "createdAt">) {
    const rec: AuditEventRecord = { id: randomUUID(), createdAt: new Date().toISOString(), ...event };
    this.audits.unshift(rec);
    return rec;
  }
  async listAudit(scopeId: string, limit = 100) {
    return this.audits.filter((a) => a.scopeId === scopeId).slice(0, limit);
  }
}

export class SqliteAirlockStore implements AirlockStore {
  private readonly db: DatabaseSync;

  constructor(dbPath = ":memory:") {
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS targets (
        id TEXT PRIMARY KEY,
        scope_id TEXT NOT NULL,
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        provider TEXT NOT NULL,
        config_json TEXT NOT NULL,
        read_cred_enc TEXT,
        write_cred_enc TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(scope_id, slug)
      );
      CREATE TABLE IF NOT EXISTS permissions (
        scope_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        level TEXT NOT NULL,
        PRIMARY KEY (scope_id, target_id, user_id)
      );
      CREATE TABLE IF NOT EXISTS executions (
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
        payload_json TEXT NOT NULL,
        result_json TEXT,
        expires_at TEXT,
        created_at TEXT NOT NULL,
        decided_at TEXT,
        completed_at TEXT
      );
      CREATE TABLE IF NOT EXISTS observations (
        scope_id TEXT NOT NULL,
        id TEXT NOT NULL,
        service TEXT NOT NULL,
        environment TEXT NOT NULL,
        revision INTEGER NOT NULL,
        status TEXT NOT NULL,
        spec_json TEXT NOT NULL,
        published_by TEXT,
        approved_by TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT,
        stopped_at TEXT,
        PRIMARY KEY (scope_id, id)
      );
      CREATE TABLE IF NOT EXISTS observation_revisions (
        scope_id TEXT NOT NULL,
        service TEXT NOT NULL,
        environment TEXT NOT NULL,
        revision INTEGER NOT NULL,
        PRIMARY KEY (scope_id, service, environment)
      );
      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        scope_id TEXT NOT NULL,
        action TEXT NOT NULL,
        actor_id TEXT,
        caller_kind TEXT NOT NULL,
        target_slug TEXT,
        details_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);
  }

  close(): void {
    this.db.close();
  }

  private mapTarget(r: Record<string, unknown>): StoredTarget {
    return {
      id: String(r.id),
      scopeId: String(r.scope_id),
      slug: String(r.slug),
      name: String(r.name),
      kind: r.kind as AirlockTargetKind,
      provider: r.provider as AirlockProvider,
      config: JSON.parse(String(r.config_json)) as AirlockTargetConfig,
      readCredentialsEnc: r.read_cred_enc ? String(r.read_cred_enc) : null,
      writeCredentialsEnc: r.write_cred_enc ? String(r.write_cred_enc) : null,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapExec(r: Record<string, unknown>): StoredExecution {
    return {
      id: String(r.id),
      scopeId: String(r.scope_id),
      targetId: String(r.target_id),
      targetSlug: String(r.target_slug),
      mode: r.mode as AirlockExecutionMode,
      status: r.status as AirlockExecutionStatus,
      callerKind: r.caller_kind as AirlockCallerKind,
      requestedBy: r.requested_by ? String(r.requested_by) : null,
      approvedBy: r.approved_by ? String(r.approved_by) : null,
      deniedBy: r.denied_by ? String(r.denied_by) : null,
      reason: r.reason ? String(r.reason) : null,
      payload: JSON.parse(String(r.payload_json)) as AirlockExecutionPayload,
      result: r.result_json ? JSON.parse(String(r.result_json)) : null,
      expiresAt: r.expires_at ? String(r.expires_at) : null,
      createdAt: String(r.created_at),
      decidedAt: r.decided_at ? String(r.decided_at) : null,
      completedAt: r.completed_at ? String(r.completed_at) : null,
    };
  }

  private mapObs(r: Record<string, unknown>): ActiveObservationRecord {
    return {
      id: String(r.id),
      revision: Number(r.revision),
      status: r.status as ActiveObservationRecord["status"],
      spec: JSON.parse(String(r.spec_json)) as ObservationSpec,
      publishedBy: r.published_by ? String(r.published_by) : null,
      approvedBy: r.approved_by ? String(r.approved_by) : null,
      createdAt: String(r.created_at),
      expiresAt: r.expires_at ? String(r.expires_at) : null,
      stoppedAt: r.stopped_at ? String(r.stopped_at) : null,
    };
  }

  async listTargets(scopeId: string) {
    const rows = this.db.prepare("SELECT * FROM targets WHERE scope_id = ? ORDER BY name ASC").all(scopeId) as Record<string, unknown>[];
    return rows.map((r) => this.mapTarget(r));
  }
  async getTargetBySlug(scopeId: string, slug: string) {
    const r = this.db.prepare("SELECT * FROM targets WHERE scope_id = ? AND slug = ?").get(scopeId, slug) as Record<string, unknown> | undefined;
    return r ? this.mapTarget(r) : null;
  }
  async getTargetById(scopeId: string, id: string) {
    const r = this.db.prepare("SELECT * FROM targets WHERE scope_id = ? AND id = ?").get(scopeId, id) as Record<string, unknown> | undefined;
    return r ? this.mapTarget(r) : null;
  }
  async saveTarget(t: StoredTarget) {
    this.db
      .prepare(`
        INSERT INTO targets (id, scope_id, slug, name, kind, provider, config_json, read_cred_enc, write_cred_enc, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name=excluded.name, config_json=excluded.config_json,
          read_cred_enc=excluded.read_cred_enc, write_cred_enc=excluded.write_cred_enc,
          updated_at=excluded.updated_at
      `)
      .run(t.id, t.scopeId, t.slug, t.name, t.kind, t.provider, JSON.stringify(t.config), t.readCredentialsEnc, t.writeCredentialsEnc, t.createdAt, t.updatedAt);
    return t;
  }
  async deleteTarget(scopeId: string, slug: string) {
    const res = this.db.prepare("DELETE FROM targets WHERE scope_id = ? AND slug = ?").run(scopeId, slug);
    return Number(res.changes) > 0;
  }

  async getPermission(scopeId: string, targetId: string, userId: string) {
    const r = this.db.prepare("SELECT level FROM permissions WHERE scope_id = ? AND target_id = ? AND user_id = ?").get(scopeId, targetId, userId) as { level?: string } | undefined;
    return (r?.level as AirlockPermissionLevel | undefined) ?? null;
  }
  async setPermission(scopeId: string, targetId: string, userId: string, level: AirlockPermissionLevel) {
    this.db
      .prepare("INSERT INTO permissions (scope_id, target_id, user_id, level) VALUES (?, ?, ?, ?) ON CONFLICT(scope_id, target_id, user_id) DO UPDATE SET level = excluded.level")
      .run(scopeId, targetId, userId, level);
  }

  async createExecution(e: StoredExecution) {
    this.db
      .prepare(`
        INSERT INTO executions (id, scope_id, target_id, target_slug, mode, status, caller_kind, requested_by, approved_by, denied_by, reason, payload_json, result_json, expires_at, created_at, decided_at, completed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(e.id, e.scopeId, e.targetId, e.targetSlug, e.mode, e.status, e.callerKind, e.requestedBy, e.approvedBy, e.deniedBy, e.reason, JSON.stringify(e.payload), e.result ? JSON.stringify(e.result) : null, e.expiresAt, e.createdAt, e.decidedAt, e.completedAt);
    return e;
  }
  async getExecution(scopeId: string, id: string) {
    const r = this.db.prepare("SELECT * FROM executions WHERE scope_id = ? AND id = ?").get(scopeId, id) as Record<string, unknown> | undefined;
    return r ? this.mapExec(r) : null;
  }
  async listExecutions(scopeId: string, opts?: { status?: AirlockExecutionStatus; limit?: number }) {
    const limit = opts?.limit ?? 50;
    const rows = opts?.status
      ? (this.db.prepare("SELECT * FROM executions WHERE scope_id = ? AND status = ? ORDER BY created_at DESC LIMIT ?").all(scopeId, opts.status, limit) as Record<string, unknown>[])
      : (this.db.prepare("SELECT * FROM executions WHERE scope_id = ? ORDER BY created_at DESC LIMIT ?").all(scopeId, limit) as Record<string, unknown>[]);
    return rows.map((r) => this.mapExec(r));
  }
  async updateExecution(scopeId: string, id: string, patch: Partial<StoredExecution>) {
    const cur = await this.getExecution(scopeId, id);
    if (!cur) return null;
    const next = { ...cur, ...patch };
    this.db
      .prepare("UPDATE executions SET status=?, approved_by=?, denied_by=?, result_json=?, decided_at=?, completed_at=? WHERE scope_id=? AND id=?")
      .run(next.status, next.approvedBy, next.deniedBy, next.result ? JSON.stringify(next.result) : null, next.decidedAt, next.completedAt, scopeId, id);
    return next;
  }

  async upsertObservation(scopeId: string, rec: ActiveObservationRecord) {
    this.db
      .prepare(`
        INSERT INTO observations (scope_id, id, service, environment, revision, status, spec_json, published_by, approved_by, created_at, expires_at, stopped_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(scope_id, id) DO UPDATE SET
          service=excluded.service, environment=excluded.environment, revision=excluded.revision,
          status=excluded.status, spec_json=excluded.spec_json, published_by=excluded.published_by,
          approved_by=excluded.approved_by, expires_at=excluded.expires_at, stopped_at=excluded.stopped_at
      `)
      .run(scopeId, rec.id, rec.spec.service, rec.spec.environment, rec.revision, rec.status, JSON.stringify(rec.spec), rec.publishedBy, rec.approvedBy, rec.createdAt, rec.expiresAt, rec.stoppedAt);
    return rec;
  }
  async getObservation(scopeId: string, id: string) {
    const r = this.db.prepare("SELECT * FROM observations WHERE scope_id = ? AND id = ?").get(scopeId, id) as Record<string, unknown> | undefined;
    return r ? this.mapObs(r) : null;
  }
  async listObservations(scopeId: string, filter?: { service?: string; environment?: string; status?: ActiveObservationRecord["status"] }) {
    const clauses = ["scope_id = ?"];
    const args: Array<string | number> = [scopeId];
    if (filter?.service) {
      clauses.push("service = ?");
      args.push(filter.service);
    }
    if (filter?.environment) {
      clauses.push("environment = ?");
      args.push(filter.environment);
    }
    if (filter?.status) {
      clauses.push("status = ?");
      args.push(filter.status);
    }
    const rows = this.db.prepare(`SELECT * FROM observations WHERE ${clauses.join(" AND ")} ORDER BY created_at DESC`).all(...args) as Record<string, unknown>[];
    return rows.map((r) => this.mapObs(r));
  }
  async nextObservationRevision(scopeId: string, service: string, environment: string) {
    const cur = this.db
      .prepare("SELECT revision FROM observation_revisions WHERE scope_id = ? AND service = ? AND environment = ?")
      .get(scopeId, service, environment) as { revision?: number } | undefined;
    const next = (cur?.revision ?? 0) + 1;
    this.db
      .prepare("INSERT INTO observation_revisions (scope_id, service, environment, revision) VALUES (?, ?, ?, ?) ON CONFLICT(scope_id, service, environment) DO UPDATE SET revision = excluded.revision")
      .run(scopeId, service, environment, next);
    return next;
  }

  async appendAudit(event: Omit<AuditEventRecord, "id" | "createdAt">) {
    const rec: AuditEventRecord = { id: randomUUID(), createdAt: new Date().toISOString(), ...event };
    this.db
      .prepare("INSERT INTO audit_events (id, scope_id, action, actor_id, caller_kind, target_slug, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(rec.id, rec.scopeId, rec.action, rec.actorId, rec.callerKind, rec.targetSlug, JSON.stringify(rec.details), rec.createdAt);
    return rec;
  }
  async listAudit(scopeId: string, limit = 100) {
    const rows = this.db.prepare("SELECT * FROM audit_events WHERE scope_id = ? ORDER BY created_at DESC LIMIT ?").all(scopeId, limit) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      scopeId: String(r.scope_id),
      action: String(r.action),
      actorId: r.actor_id ? String(r.actor_id) : null,
      callerKind: r.caller_kind as AirlockCallerKind,
      targetSlug: r.target_slug ? String(r.target_slug) : null,
      details: JSON.parse(String(r.details_json)) as Record<string, unknown>,
      createdAt: String(r.created_at),
    }));
  }
}

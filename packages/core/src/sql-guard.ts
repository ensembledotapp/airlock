/**
 * Strict read-only SQL guard for Airlock Postgres read queries.
 * Defense-in-depth layer paired with `BEGIN TRANSACTION READ ONLY` and a read-only DB role.
 */
import { AirlockError } from "./errors.js";

const FORBIDDEN_READ_KEYWORDS = [
  "INSERT",
  "UPDATE",
  "DELETE",
  "DROP",
  "ALTER",
  "TRUNCATE",
  "CREATE",
  "GRANT",
  "REVOKE",
  "COPY",
  "CALL",
  "DO",
  "SET",
  "RESET",
  "LOCK",
  "MERGE",
  "VACUUM",
  "REINDEX",
  "CLUSTER",
  "DISCARD",
  "PREPARE",
  "EXECUTE",
  "DEALLOCATE",
  "LISTEN",
  "NOTIFY",
  "PG_TERMINATE_BACKEND",
  "PG_CANCEL_BACKEND",
  "PG_RELOAD_CONF",
  "LO_IMPORT",
  "LO_EXPORT",
];

export function stripSqlCommentsAndStrings(sql: string): string {
  let out = "";
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const ch = sql[i]!;
    const next = sql[i + 1];
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < n && sql[i] !== "\n") i += 1;
      out += " ";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(sql[i] === "*" && sql[i + 1] === "/")) i += 1;
      i += 2;
      out += " ";
      continue;
    }
    if (ch === "'") {
      i += 1;
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
        } else if (sql[i] === "'") {
          i += 1;
          break;
        } else {
          i += 1;
        }
      }
      out += " '' ";
      continue;
    }
    if (ch === "$") {
      const m = /^\$([A-Za-z0-9_]*)\$/.exec(sql.slice(i));
      if (m) {
        const tag = m[0];
        const end = sql.indexOf(tag, i + tag.length);
        if (end >= 0) {
          i = end + tag.length;
          out += " '' ";
          continue;
        }
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

export function assertReadOnlySql(sql: string, denyTables: readonly string[] = []): string {
  const trimmed = sql.trim().replace(/;+\s*$/, "");
  if (!trimmed) throw new AirlockError("invalid_input", "SQL query cannot be empty.");

  const stripped = stripSqlCommentsAndStrings(trimmed).trim();
  if (stripped.includes(";")) {
    throw new AirlockError("sql_not_read_only", "Multi-statement SQL queries are not allowed in read-only mode.");
  }

  const upper = stripped.toUpperCase();
  if (!/^(?:\(*\s*)?(SELECT|WITH|EXPLAIN|SHOW|VALUES)\b/.test(upper)) {
    throw new AirlockError("sql_not_read_only", "Read-only queries must start with SELECT, WITH, EXPLAIN, SHOW, or VALUES.");
  }

  if (/\bEXPLAIN\b[\s\S]*\bANALYZE\b/.test(upper)) {
    throw new AirlockError("sql_not_read_only", "EXPLAIN ANALYZE is disallowed in read-only mode because it executes the statement.");
  }

  for (const kw of FORBIDDEN_READ_KEYWORDS) {
    if (new RegExp(`\\b${kw}\\b`).test(upper)) {
      throw new AirlockError("sql_not_read_only", `Keyword "${kw}" is not allowed in read-only queries.`);
    }
  }

  if (/\bSELECT\b[\s\S]*\bINTO\b/.test(upper)) {
    throw new AirlockError("sql_not_read_only", "SELECT ... INTO is not allowed in read-only mode.");
  }
  if (/\bFOR\s+(?:UPDATE|NO\s+KEY\s+UPDATE|SHARE|KEY\s+SHARE)\b/.test(upper)) {
    throw new AirlockError("sql_not_read_only", "Row-locking FOR UPDATE / FOR SHARE clauses are not allowed in read-only mode.");
  }

  const normalizedTables = denyTables
    .map((t) => t.trim().toLowerCase().replace(/^"|"$/g, ""))
    .filter(Boolean);
  if (normalizedTables.length > 0) {
    const refRe = /(?:(?:\b(?:FROM|JOIN|TABLE)\s+(?:ONLY\s+)?)|,\s*)([A-Za-z0-9_."]+)/gi;
    let m: RegExpExecArray | null;
    while ((m = refRe.exec(stripped)) !== null) {
      const ref = m[1]!.replace(/"/g, "").toLowerCase();
      const base = ref.includes(".") ? ref.slice(ref.lastIndexOf(".") + 1) : ref;
      if (normalizedTables.includes(ref) || normalizedTables.includes(base)) {
        throw new AirlockError("table_denied", `Access to table "${ref}" is denied by Airlock target policy.`, { table: ref });
      }
    }
  }

  return trimmed;
}

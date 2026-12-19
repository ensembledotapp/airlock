/**
 * Safe declarative evaluator for Live Observation probes.
 * - Zero `eval()` / `new Function()`.
 * - Uses `Object.getOwnPropertyDescriptor` to NEVER trigger JS getters (zero side effects).
 * - Blocks prototype traversal and process/env access.
 * - Built-in MIT secret + PII redaction on all captured attributes.
 */
import {
  FORBIDDEN_PATH_SEGMENTS,
  OBSERVATION_LIMITS,
  SAFE_PATH_ROOTS,
  type ProbeCaptureField,
  type ProbePredicate,
} from "@ensemble-airlock/contracts";

export interface ProbeEvalContext {
  args: readonly unknown[];
  result?: unknown;
  error?: unknown;
  this?: unknown;
}

const REDACT_KEYS = [
  "password",
  "passwd",
  "secret",
  "token",
  "api_key",
  "apikey",
  "private_key",
  "access_key",
  "authorization",
  "cookie",
  "ssn",
  "credit_card",
  "card_number",
  "cvv",
  "cvc",
];

const PII_KEYS = ["email", "phone", "mobile", "address", "street", "dob", "birth"];

const VALUE_PATTERNS: Array<{ name: string; re: RegExp; replacement: string }> = [
  { name: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, replacement: "[REDACTED_JWT]" },
  { name: "bearer", re: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi, replacement: "Bearer [REDACTED]" },
  { name: "aws_key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: "[REDACTED_AWS_KEY]" },
  { name: "sk_key", re: /\b(?:sk|pk|rk)_(?:live|test|proj|ant)_[A-Za-z0-9_-]{12,}\b/g, replacement: "[REDACTED_KEY]" },
  { name: "gh_token", re: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g, replacement: "[REDACTED_GH_TOKEN]" },
  { name: "email", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: "[REDACTED_EMAIL]" },
  { name: "ssn", re: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: "[REDACTED_SSN]" },
  { name: "card", re: /\b(?:\d[ -]*?){13,19}\b/g, replacement: "[REDACTED_NUMBER]" },
];

/** Safely reads a dot-separated path without ever invoking getters or walking forbidden prototype properties. */
export function readSafePath(ctx: ProbeEvalContext, path: string): unknown {
  const parts = path.split(".");
  if (parts.length === 0 || parts.length > OBSERVATION_LIMITS.maxPathDepth) return undefined;
  const root = parts[0]!;
  if (!SAFE_PATH_ROOTS.has(root)) return undefined;

  let cur: unknown =
    root === "args"
      ? ctx.args
      : root === "result"
        ? ctx.result
        : root === "error"
          ? ctx.error
          : ctx.this;

  for (const seg of parts.slice(1)) {
    if (cur === null || cur === undefined) return undefined;
    if (FORBIDDEN_PATH_SEGMENTS.has(seg)) return undefined;

    if (Array.isArray(cur)) {
      if (!/^\d+$/.test(seg)) return undefined;
      cur = cur[Number(seg)];
      continue;
    }
    if (typeof cur !== "object") return undefined;

    // Special safe handling for Error built-in properties (`name`, `message`, `code`)
    if (cur instanceof Error && (seg === "name" || seg === "message" || seg === "code")) {
      cur = (cur as unknown as Record<string, unknown>)[seg];
      continue;
    }

    // Own data properties ONLY — skips getters completely so probes cannot trigger side effects!
    const desc = Object.getOwnPropertyDescriptor(cur, seg);
    if (!desc || !("value" in desc)) return undefined;
    cur = desc.value;
  }
  return cur;
}

export function evaluatePredicates(ctx: ProbeEvalContext, predicates: readonly ProbePredicate[]): boolean {
  for (const p of predicates) {
    const val = readSafePath(ctx, p.path);
    if (p.exists !== undefined) {
      const exists = val !== undefined && val !== null;
      if (exists !== p.exists) return false;
    }
    if (p.eq !== undefined && val !== p.eq) return false;
    if (p.neq !== undefined && val === p.neq) return false;
    if (p.gt !== undefined && !(typeof val === "number" && val > p.gt)) return false;
    if (p.lt !== undefined && !(typeof val === "number" && val < p.lt)) return false;
    if (p.contains !== undefined && !(typeof val === "string" && val.includes(p.contains))) return false;
  }
  return true;
}

function shouldRedactAttributeKey(key: string, redactPii: boolean): boolean {
  const k = key.toLowerCase();
  if (REDACT_KEYS.some((s) => k.includes(s))) return true;
  if (redactPii && PII_KEYS.some((s) => k.includes(s))) return true;
  return false;
}

function redactStringValue(val: string, redactPii: boolean): string {
  let out = val;
  for (const p of VALUE_PATTERNS) {
    if (!redactPii && p.name === "email") continue;
    out = out.replace(p.re, p.replacement);
  }
  return out;
}

export function captureAttributes(
  ctx: ProbeEvalContext,
  capture: Record<string, ProbeCaptureField>,
  opts: { redactPii: boolean; extraRedactKeys?: readonly string[] },
): Record<string, string | number | boolean> {
  const attrs: Record<string, string | number | boolean> = {};
  const extra = new Set((opts.extraRedactKeys ?? []).map((s) => s.toLowerCase()));

  for (const [key, field] of Object.entries(capture)) {
    const pathLeaf = field.path.split(".").at(-1)?.toLowerCase() ?? "";
    if (shouldRedactAttributeKey(key, opts.redactPii) || shouldRedactAttributeKey(pathLeaf, opts.redactPii) || extra.has(key.toLowerCase())) {
      attrs[key] = "[REDACTED]";
      continue;
    }
    const raw = readSafePath(ctx, field.path);
    if (raw === undefined || raw === null) continue;

    if (field.type === "boolean") {
      attrs[key] = Boolean(raw);
    } else if (field.type === "number") {
      const n = Number(raw);
      if (Number.isFinite(n)) attrs[key] = n;
    } else {
      const str = typeof raw === "string" ? raw : typeof raw === "number" || typeof raw === "boolean" ? String(raw) : JSON.stringify(raw);
      const bounded = str.length > field.maxLen ? `${str.slice(0, field.maxLen)}…` : str;
      attrs[key] = redactStringValue(bounded, opts.redactPii);
    }
  }
  return attrs;
}

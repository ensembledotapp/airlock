/**
 * Airlock PII & secret redaction engine.
 * Shared across Postgres rows, CLI stdout/stderr, external MCP responses, and Live Observation attributes.
 */

const SECRET_COLUMN_SUBSTRINGS = [
  "password",
  "passwd",
  "secret",
  "token",
  "api_key",
  "apikey",
  "private_key",
  "access_key",
  "refresh_key",
  "authorization",
  "cookie",
  "hash",
  "salt",
  "ssn",
  "tax_id",
  "credit_card",
  "card_number",
  "cvv",
  "cvc",
];

const PII_COLUMN_SUBSTRINGS = [
  "email",
  "phone",
  "mobile",
  "address",
  "street",
  "postal",
  "zip",
  "dob",
  "birth",
  "ip_address",
  "last_ip",
];

const VALUE_PATTERNS: Array<{ name: string; re: RegExp; replacement: string; keepPrefix?: boolean }> = [
  { name: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, replacement: "[REDACTED_JWT]" },
  { name: "bearer", re: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi, replacement: "Bearer [REDACTED]" },
  {
    name: "secret_assignment",
    re: /\b((?:AWS_)?SECRET_ACCESS_KEY|SecretAccessKey|aws_secret_access_key|(?:AWS_)?SESSION_TOKEN|SessionToken|aws_session_token|[A-Z0-9_]*(?:API_TOKEN|API_KEY|PASSWORD))("?\s*[:=]\s*"?)([^\s"',]{4,})/g,
    replacement: "[REDACTED]",
    keepPrefix: true,
  },
  { name: "aws_key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: "[REDACTED_AWS_KEY]" },
  { name: "sk_key", re: /\b(?:sk|pk|rk)_(?:live|test|proj|ant)_[A-Za-z0-9_-]{12,}\b/g, replacement: "[REDACTED_KEY]" },
  { name: "gh_token", re: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g, replacement: "[REDACTED_GH_TOKEN]" },
  { name: "private_key", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replacement: "[REDACTED_PRIVATE_KEY]" },
  { name: "db_url", re: /\b(?:postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?):\/\/[^:\s]+:[^@\s]+@/gi, replacement: "db://[REDACTED]@" },
  { name: "email", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: "[REDACTED_EMAIL]" },
  { name: "ssn", re: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: "[REDACTED_SSN]" },
  { name: "card", re: /\b(?:\d[ -]*?){13,19}\b/g, replacement: "[REDACTED_NUMBER]" },
  { name: "phone", re: /(?<!\w)(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)/g, replacement: "[REDACTED_PHONE]" },
];

export interface RedactionOptions {
  redactPii: boolean;
  extraColumns?: readonly string[];
}

export function shouldRedactKey(keyName: string, opts: RedactionOptions): boolean {
  const key = keyName.toLowerCase();
  if (SECRET_COLUMN_SUBSTRINGS.some((s) => key.includes(s))) return true;
  if (opts.redactPii && PII_COLUMN_SUBSTRINGS.some((s) => key.includes(s))) return true;
  for (const rule of opts.extraColumns ?? []) {
    const norm = rule.trim().toLowerCase();
    if (!norm) continue;
    const dot = norm.indexOf(".");
    const ruleCol = dot >= 0 ? norm.slice(dot + 1) : norm;
    if (key === ruleCol || key.includes(ruleCol)) return true;
  }
  return false;
}

export function redactText(input: string, opts: Pick<RedactionOptions, "redactPii">): { text: string; matches: number } {
  let text = input;
  let matches = 0;
  for (const p of VALUE_PATTERNS) {
    if (!opts.redactPii && (p.name === "email" || p.name === "phone")) continue;
    text = text.replace(p.re, (...m: string[]) => {
      matches += 1;
      return p.keepPrefix ? `${m[1]}${m[2]}${p.replacement}` : p.replacement;
    });
  }
  return { text, matches };
}

export function redactValue(value: unknown, opts: Pick<RedactionOptions, "redactPii">): { value: unknown; matches: number } {
  if (value === null || value === undefined) return { value, matches: 0 };
  if (typeof value === "string") {
    const res = redactText(value, opts);
    return { value: res.text, matches: res.matches };
  }
  if (Array.isArray(value)) {
    let matches = 0;
    const out = value.map((item) => {
      const r = redactValue(item, opts);
      matches += r.matches;
      return r.value;
    });
    return { value: out, matches };
  }
  if (value instanceof Date) return { value: value.toISOString(), matches: 0 };
  if (typeof value === "object") {
    let matches = 0;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (shouldRedactKey(k, { redactPii: opts.redactPii })) {
        out[k] = "[REDACTED]";
        matches += 1;
      } else {
        const r = redactValue(v, opts);
        out[k] = r.value;
        matches += r.matches;
      }
    }
    return { value: out, matches };
  }
  return { value, matches: 0 };
}

export function redactRows(
  columns: readonly string[],
  rows: readonly Record<string, unknown>[],
  opts: RedactionOptions,
  maxBytes: number,
): {
  rows: Array<Record<string, unknown>>;
  redactedColumns: string[];
  redactedMatches: number;
  truncatedByBytes: boolean;
} {
  const redactedColSet = new Set(columns.filter((c) => shouldRedactKey(c, opts)));
  let redactedMatches = 0;
  let totalBytes = 2;
  let truncatedByBytes = false;
  const out: Array<Record<string, unknown>> = [];

  for (const row of rows) {
    const clean: Record<string, unknown> = {};
    for (const col of columns) {
      if (redactedColSet.has(col)) {
        clean[col] = "[REDACTED]";
        redactedMatches += 1;
      } else {
        const r = redactValue(row[col], opts);
        clean[col] = r.value;
        redactedMatches += r.matches;
      }
    }
    const rowBytes = Buffer.byteLength(JSON.stringify(clean), "utf8") + 1;
    if (out.length > 0 && totalBytes + rowBytes > maxBytes) {
      truncatedByBytes = true;
      break;
    }
    totalBytes += rowBytes;
    out.push(clean);
  }

  return { rows: out, redactedColumns: [...redactedColSet], redactedMatches, truncatedByBytes };
}

/** Redacts a flat attribute map (used for Live Observations and MCP tool outputs). */
export function redactAttributes(
  attrs: Record<string, unknown>,
  opts: RedactionOptions,
): { attributes: Record<string, unknown>; redactedMatches: number } {
  const out: Record<string, unknown> = {};
  let redactedMatches = 0;
  for (const [k, v] of Object.entries(attrs)) {
    if (shouldRedactKey(k, opts)) {
      out[k] = "[REDACTED]";
      redactedMatches += 1;
    } else {
      const r = redactValue(v, opts);
      out[k] = r.value;
      redactedMatches += r.matches;
    }
  }
  return { attributes: out, redactedMatches };
}

/** Scrubs known credential secret values from text (defense-in-depth for CLI/MCP outputs). */
export function scrubSecretValues(text: string, secrets: Iterable<string>): { text: string; matches: number } {
  let out = text;
  let matches = 0;
  for (const secret of secrets) {
    if (!secret || secret.length < 6) continue;
    if (out.includes(secret)) {
      const parts = out.split(secret);
      matches += parts.length - 1;
      out = parts.join("[REDACTED_CREDENTIAL]");
    }
  }
  return { text: out, matches };
}

export function capOutputBytes(text: string, maxBytes: number): { text: string; truncated: boolean } {
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return { text, truncated: false };
  let slice = text.slice(0, maxBytes);
  while (Buffer.byteLength(slice, "utf8") > maxBytes) {
    slice = slice.slice(0, Math.floor(slice.length * 0.9));
  }
  return { text: `${slice}\n...[truncated by Airlock byte cap]`, truncated: true };
}

export const shouldRedactColumn = shouldRedactKey;
export const truncateBytes = capOutputBytes;

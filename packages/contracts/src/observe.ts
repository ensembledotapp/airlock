/**
 * Declarative Live Observation contracts (zero-deploy runtime probes for Node.js/TS and Python).
 *
 * Security invariants:
 * - Declarative JSON only — never arbitrary JS/Python code or `eval()`.
 * - Safe property-path reads only (`args.0.postalCode`, `result.ok`, `error.name`); blocks prototype
 *   chain traversal (`__proto__`, `constructor`, `prototype`) and `process.env`.
 * - Short-lived overlays MUST carry a bounded `ttlSeconds` (default 1800s, max 86400s) so debug
 *   probes automatically expire.
 */
import { z } from "zod";

export const OBSERVATION_RUNTIMES = ["node", "python", "go", "java", "ruby", "dotnet", "rust"] as const;
export type ObservationRuntime = (typeof OBSERVATION_RUNTIMES)[number];

export const OBSERVATION_MODES = ["overlay", "baseline"] as const;
export type ObservationMode = (typeof OBSERVATION_MODES)[number];

export const OBSERVATION_POINTS = ["enter", "return", "unwind", "span"] as const;
export type ObservationPoint = (typeof OBSERVATION_POINTS)[number];

export const OBSERVATION_CAPTURE_TYPES = ["string", "number", "boolean"] as const;
export type ObservationCaptureType = (typeof OBSERVATION_CAPTURE_TYPES)[number];

export const OBSERVATION_ID_RE = /^[a-z][a-z0-9_.-]{1,95}$/;
export const SAFE_PATH_SEGMENT_RE = /^[A-Za-z0-9_$][A-Za-z0-9_$-]{0,63}$/;
export const FORBIDDEN_PATH_SEGMENTS = new Set([
  "__proto__",
  "prototype",
  "constructor",
  "__defineGetter__",
  "__defineSetter__",
  "__lookupGetter__",
  "__lookupSetter__",
  "env",
  "process",
  "global",
  "globalThis",
  "require",
  "module",
]);

export const SAFE_PATH_ROOTS = new Set(["args", "result", "error", "this"]);

export const OBSERVATION_LIMITS = {
  maxCaptureFields: 16,
  maxPathDepth: 6,
  maxStringLen: 512,
  defaultStringLen: 128,
  defaultOverlayTtlSeconds: 1800,
  maxOverlayTtlSeconds: 86_400,
  minOverlayTtlSeconds: 30,
  defaultMaxEventsPerSec: 50,
  maxEventsPerSecCeiling: 500,
  maxPredicates: 8,
} as const;

/** Validates a declarative read path such as `args.0.postalCode`, `result.ok`, or `error.message`. */
export const safeReadPathSchema = z
  .string()
  .min(1)
  .max(256)
  .superRefine((val, ctx) => {
    const parts = val.split(".");
    if (parts.length < 1 || parts.length > OBSERVATION_LIMITS.maxPathDepth) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `Path "${val}" must have 1 to ${OBSERVATION_LIMITS.maxPathDepth} dot-separated segments.`,
      });
      return;
    }
    const root = parts[0]!;
    if (!SAFE_PATH_ROOTS.has(root)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `Path "${val}" must start with one of: ${[...SAFE_PATH_ROOTS].join(", ")}.`,
      });
      return;
    }
    for (const seg of parts.slice(1)) {
      if (FORBIDDEN_PATH_SEGMENTS.has(seg)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `Path segment "${seg}" is forbidden in Live Observations.`,
        });
        return;
      }
      if (!SAFE_PATH_SEGMENT_RE.test(seg)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `Invalid path segment "${seg}" in "${val}".`,
        });
        return;
      }
    }
  });

export const probePredicateSchema = z
  .object({
    path: safeReadPathSchema,
    eq: z.union([z.string().max(256), z.number(), z.boolean(), z.null()]).optional(),
    neq: z.union([z.string().max(256), z.number(), z.boolean(), z.null()]).optional(),
    gt: z.number().optional(),
    lt: z.number().optional(),
    contains: z.string().min(1).max(128).optional(),
    exists: z.boolean().optional(),
  })
  .refine(
    (p) =>
      p.eq !== undefined ||
      p.neq !== undefined ||
      p.gt !== undefined ||
      p.lt !== undefined ||
      p.contains !== undefined ||
      p.exists !== undefined,
    { message: "A predicate must specify at least one operator (eq, neq, gt, lt, contains, exists)." },
  );
export type ProbePredicate = z.infer<typeof probePredicateSchema>;

export const probeCaptureFieldSchema = z.object({
  path: safeReadPathSchema,
  type: z.enum(OBSERVATION_CAPTURE_TYPES).default("string"),
  maxLen: z.number().int().min(1).max(OBSERVATION_LIMITS.maxStringLen).default(OBSERVATION_LIMITS.defaultStringLen),
});
export type ProbeCaptureField = z.infer<typeof probeCaptureFieldSchema>;

export const probeEmitSchema = z.object({
  event: z.string().regex(OBSERVATION_ID_RE).optional(),
  span: z.boolean().default(false),
  metric: z
    .object({
      name: z.string().regex(OBSERVATION_ID_RE),
      kind: z.enum(["counter", "histogram"]).default("counter"),
      valuePath: safeReadPathSchema.optional(),
    })
    .optional(),
});
export type ProbeEmit = z.infer<typeof probeEmitSchema>;

export const observationSpecSchema = z
  .object({
    version: z.literal("0.1.0").default("0.1.0"),
    runtime: z.enum(OBSERVATION_RUNTIMES).default("node"),
    id: z.string().regex(OBSERVATION_ID_RE, "Observation ID must be lowercase dotted/underscored identifier."),
    description: z.string().min(1).max(512),
    service: z.string().min(1).max(128),
    environment: z.string().min(1).max(64).default("development"),
    mode: z.enum(OBSERVATION_MODES).default("overlay"),
    ttlSeconds: z
      .number()
      .int()
      .min(OBSERVATION_LIMITS.minOverlayTtlSeconds)
      .max(OBSERVATION_LIMITS.maxOverlayTtlSeconds)
      .optional(),
    target: z.object({
      /** Relative module path (e.g. `src/checkout/validate.ts` or `services.refunds`). */
      module: z
        .string()
        .min(1)
        .max(256)
        .refine((m) => !m.includes("..") && !m.startsWith("/"), "Module path must be relative with no '..'."),
      /** Function or method symbol name (e.g. `validateOrder` or `CheckoutService.saveOrder`). */
      symbol: z.string().min(1).max(128).regex(/^[A-Za-z_$][A-Za-z0-9_$.]*$/, "Invalid symbol identifier."),
    }),
    at: z.enum(OBSERVATION_POINTS).default("return"),
    when: z.array(probePredicateSchema).max(OBSERVATION_LIMITS.maxPredicates).default([]),
    capture: z
      .record(z.string().regex(/^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$/), probeCaptureFieldSchema)
      .default({})
      .refine((c) => Object.keys(c).length <= OBSERVATION_LIMITS.maxCaptureFields, {
        message: `At most ${OBSERVATION_LIMITS.maxCaptureFields} capture fields per observation.`,
      }),
    emit: probeEmitSchema.refine((e) => Boolean(e.event || e.span || e.metric), {
      message: "An observation must emit at least one of: event, span, or metric.",
    }),
    maxEventsPerSec: z
      .number()
      .int()
      .min(1)
      .max(OBSERVATION_LIMITS.maxEventsPerSecCeiling)
      .default(OBSERVATION_LIMITS.defaultMaxEventsPerSec),
    redactPii: z.boolean().default(true),
  })
  .superRefine((spec, ctx) => {
    if (spec.mode === "overlay" && spec.ttlSeconds === undefined) {
      // Allowed — server fills defaultOverlayTtlSeconds
    }
    if (spec.at === "enter") {
      for (const [k, f] of Object.entries(spec.capture)) {
        if (f.path.startsWith("result") || f.path.startsWith("error")) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: `Capture field "${k}" cannot read "${f.path}" at "enter".`,
          });
        }
      }
    }
  });
export type ObservationSpec = z.infer<typeof observationSpecSchema>;

export interface ActiveObservationRecord {
  id: string;
  revision: number;
  spec: ObservationSpec;
  status: "active" | "pending_approval" | "stopped" | "expired";
  publishedBy: string | null;
  approvedBy: string | null;
  createdAt: string;
  expiresAt: string | null;
  stoppedAt: string | null;
}

export interface ObservationPollResponse {
  service: string;
  environment: string;
  revision: number;
  observations: ActiveObservationRecord[];
  serverTime: string;
}

/**
 * Approval & Live-Observation webhook notifier (headless integration).
 * Sends Slack-compatible + structured JSON payloads when an agent proposes a write
 * or production Live Observation, and when a human approves or denies it.
 */
import { createHmac } from "node:crypto";
import type { AirlockExecutionView } from "@ensemble-airlock/contracts";

export type AirlockNotificationEvent =
  | {
      type: "approval.requested";
      execution: AirlockExecutionView;
      summary: string;
    }
  | {
      type: "approval.decided";
      decision: "approved" | "denied";
      execution: AirlockExecutionView;
      summary: string;
    };

export interface AirlockApprovalNotifier {
  notify(event: AirlockNotificationEvent): Promise<void>;
}

export interface WebhookNotifierOptions {
  url: string;
  /** Optional HMAC-SHA256 signing secret (sent as `X-Airlock-Signature-256: sha256=<hex>`). */
  secret?: string;
  /** Optional base URL of the host application or Airlock API to link in text summaries. */
  approvalBaseUrl?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export class WebhookApprovalNotifier implements AirlockApprovalNotifier {
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(private readonly opts: WebhookNotifierOptions) {
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? 5_000;
  }

  async notify(event: AirlockNotificationEvent): Promise<void> {
    const approveHint = this.opts.approvalBaseUrl
      ? ` — ${this.opts.approvalBaseUrl.replace(/\/$/, "")}/api/executions/${event.execution.id}`
      : ` — run \`airlock approve ${event.execution.id}\` or \`airlock deny ${event.execution.id}\``;

    const text =
      event.type === "approval.requested"
        ? `[Airlock] Approval requested (${event.execution.targetSlug}): ${event.summary}${approveHint}`
        : `[Airlock] Execution ${event.decision} (${event.execution.targetSlug}): ${event.summary}`;

    const body = JSON.stringify({
      // Top-level `text` makes the same payload work natively with Slack/Mattermost/Discord-compat webhooks.
      text,
      event: event.type,
      decision: event.type === "approval.decided" ? event.decision : undefined,
      execution: {
        id: event.execution.id,
        scopeId: event.execution.scopeId,
        targetSlug: event.execution.targetSlug,
        status: event.execution.status,
        callerKind: event.execution.callerKind,
        requestedBy: event.execution.requestedBy,
        approvedBy: event.execution.approvedBy,
        deniedBy: event.execution.deniedBy,
        reason: event.execution.reason,
        expiresAt: event.execution.expiresAt,
        createdAt: event.execution.createdAt,
      },
      summary: event.summary,
    });

    const headers: Record<string, string> = {
      "content-type": "application/json",
      "x-airlock-event": event.type,
    };
    if (this.opts.secret) {
      const sig = createHmac("sha256", this.opts.secret).update(body).digest("hex");
      headers["x-airlock-signature-256"] = `sha256=${sig}`;
    }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      await this.fetchImpl(this.opts.url, {
        method: "POST",
        headers,
        body,
        signal: ctrl.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }
}

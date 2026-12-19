export type AirlockErrorCode =
  | "invalid_input"
  | "not_found"
  | "conflict"
  | "forbidden"
  | "module_disabled"
  | "credentials_missing"
  | "sql_not_read_only"
  | "table_denied"
  | "cli_not_allowed"
  | "mcp_tool_not_allowed"
  | "approval_required"
  | "approval_expired"
  | "approval_already_decided"
  | "agent_cannot_approve"
  | "execution_failed"
  | "timeout"
  | "runner_not_configured"
  | "address_not_allowed";

const STATUS_BY_CODE: Record<AirlockErrorCode, number> = {
  invalid_input: 400,
  not_found: 404,
  conflict: 409,
  forbidden: 403,
  module_disabled: 404,
  credentials_missing: 400,
  sql_not_read_only: 400,
  table_denied: 403,
  cli_not_allowed: 400,
  mcp_tool_not_allowed: 403,
  approval_required: 403,
  approval_expired: 409,
  approval_already_decided: 409,
  agent_cannot_approve: 403,
  execution_failed: 502,
  timeout: 408,
  runner_not_configured: 503,
  address_not_allowed: 403,
};

export class AirlockError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(
    readonly reasonCode: AirlockErrorCode,
    message: string,
    readonly details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "AirlockError";
    this.code = `airlock/${reasonCode}`;
    this.statusCode = STATUS_BY_CODE[reasonCode];
  }
}

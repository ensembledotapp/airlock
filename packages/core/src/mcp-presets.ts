/**
 * Curated MCP Integration Catalog presets for Airlock's `mcp` proxy module.
 * Each preset defines safe default read-only tools vs human-approval-gated write tools
 * so teams can plug Datadog, Sentry, Grafana, CloudWatch, Linear, or PagerDuty into
 * Airlock without giving coding agents raw API keys or unrestricted mutations.
 */
import type { CreateAirlockTargetBody } from "@ensemble-airlock/contracts";

export interface McpIntegrationPreset {
  id: string;
  name: string;
  description: string;
  defaultSlug: string;
  docsUrl: string;
  requiredHeaders: readonly string[];
  defaultAllowedReadTools: readonly string[];
  defaultAllowedWriteTools: readonly string[];
  agentHint: string;
}

export const MCP_INTEGRATION_PRESETS: Record<string, McpIntegrationPreset> = {
  datadog: {
    id: "datadog",
    name: "Datadog MCP",
    description: "Read-only logs, metrics, APM traces, and monitors; mutating monitors/incidents require human approval.",
    defaultSlug: "datadog-prod",
    docsUrl: "https://docs.datadoghq.com/",
    requiredHeaders: ["DD-API-KEY", "DD-APPLICATION-KEY"],
    defaultAllowedReadTools: [
      "search_logs",
      "query_metrics",
      "list_monitors",
      "get_monitor",
      "list_incidents",
      "get_trace",
      "search_spans",
    ],
    defaultAllowedWriteTools: ["mute_monitor", "unmute_monitor", "create_incident"],
    agentHint: "Use search_logs and query_metrics with tight time windows (<=1h). Monitor mutations require human approval.",
  },
  sentry: {
    id: "sentry",
    name: "Sentry MCP",
    description: "Inspect issues, events, stack traces, and releases; resolving or assigning issues requires approval.",
    defaultSlug: "sentry-prod",
    docsUrl: "https://docs.sentry.io/",
    requiredHeaders: ["Authorization"],
    defaultAllowedReadTools: [
      "list_issues",
      "get_issue",
      "get_issue_events",
      "get_event",
      "list_releases",
      "search_events",
    ],
    defaultAllowedWriteTools: ["update_issue", "resolve_issue"],
    agentHint: "Start with list_issues or get_issue to retrieve stack frames before proposing a Live Observation or fix.",
  },
  grafana: {
    id: "grafana",
    name: "Grafana MCP",
    description: "Query Prometheus/Loki/Tempo datasources and dashboards read-only; alert rule changes require approval.",
    defaultSlug: "grafana-prod",
    docsUrl: "https://grafana.com/docs/",
    requiredHeaders: ["Authorization"],
    defaultAllowedReadTools: [
      "list_dashboards",
      "get_dashboard",
      "query_prometheus",
      "query_loki_logs",
      "get_tempo_trace",
      "list_alert_rules",
    ],
    defaultAllowedWriteTools: ["silence_alert", "update_alert_rule"],
    agentHint: "Prefer bounded PromQL / LogQL queries with explicit service labels.",
  },
  cloudwatch: {
    id: "cloudwatch",
    name: "AWS CloudWatch MCP",
    description: "Run Logs Insights queries, read metric statistics and alarms; alarm actions require approval.",
    defaultSlug: "cloudwatch-prod",
    docsUrl: "https://docs.aws.amazon.com/cloudwatch/",
    requiredHeaders: ["Authorization"],
    defaultAllowedReadTools: [
      "describe_log_groups",
      "execute_log_insights_query",
      "get_metric_data",
      "describe_alarms",
    ],
    defaultAllowedWriteTools: ["set_alarm_state", "put_metric_alarm"],
    agentHint: "Scope Logs Insights queries to a single log group and short lookback window.",
  },
  pagerduty: {
    id: "pagerduty",
    name: "PagerDuty MCP",
    description: "Read active incidents, on-call schedules, and service health; acknowledging/resolving requires approval.",
    defaultSlug: "pagerduty-prod",
    docsUrl: "https://developer.pagerduty.com/",
    requiredHeaders: ["Authorization"],
    defaultAllowedReadTools: ["list_incidents", "get_incident", "list_oncalls", "list_services"],
    defaultAllowedWriteTools: ["acknowledge_incident", "resolve_incident", "add_incident_note"],
    agentHint: "Use list_incidents and get_incident to correlate production alerts with telemetry.",
  },
  linear: {
    id: "linear",
    name: "Linear MCP",
    description: "Read issues, projects, and cycles; creating or mutating issues requires human approval.",
    defaultSlug: "linear",
    docsUrl: "https://linear.app/docs",
    requiredHeaders: ["Authorization"],
    defaultAllowedReadTools: ["list_issues", "get_issue", "search_issues", "list_projects"],
    defaultAllowedWriteTools: ["create_issue", "update_issue", "create_comment"],
    agentHint: "Search existing issues before proposing a new bug ticket.",
  },
};

export function listMcpIntegrationPresets(): McpIntegrationPreset[] {
  return Object.values(MCP_INTEGRATION_PRESETS);
}

export function buildTargetFromMcpPreset(
  presetId: string,
  opts: {
    mcpUrl: string;
    slug?: string;
    name?: string;
    extraReadTools?: string[];
    extraWriteTools?: string[];
  },
): CreateAirlockTargetBody {
  const preset = MCP_INTEGRATION_PRESETS[presetId];
  if (!preset) {
    throw new Error(`Unknown MCP preset "${presetId}". Available: ${Object.keys(MCP_INTEGRATION_PRESETS).join(", ")}`);
  }
  return {
    slug: opts.slug ?? preset.defaultSlug,
    name: opts.name ?? preset.name,
    kind: "mcp",
    provider: "custom_mcp",
    config: {
      mcpUrl: opts.mcpUrl,
      mcpAllowedReadTools: [...new Set([...preset.defaultAllowedReadTools, ...(opts.extraReadTools ?? [])])],
      mcpAllowedWriteTools: [...new Set([...preset.defaultAllowedWriteTools, ...(opts.extraWriteTools ?? [])])],
      redactPii: true,
    },
  };
}

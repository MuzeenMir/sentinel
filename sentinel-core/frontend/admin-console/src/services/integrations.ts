import { api } from "./api";

export const SEVERITIES = ["critical", "high", "medium", "low"] as const;

export interface Integration {
  id: string;
  name: string;
  type: string;
  min_severity: (typeof SEVERITIES)[number];
  destination: string | null;
  last_success: string | null;
  last_error: string | null;
  last_error_at: string | null;
  /** Alerts the receiver would not take in any form, so they were skipped. */
  refused: number;
  last_refused: string | null;
  /** Sent with id, severity and time only, because it did not take the rest. */
  reduced: number;
  last_reduced: string | null;
  /** Null when the database could not be asked. */
  pending: number | null;
}

const PATH = "/api/v1/integrations";

/** Everything but the list needs an admin. */
export const integrationsApi = {
  list: () =>
    api.get<{ integrations: Integration[]; unreadable?: number }>(PATH),
  add: (settings: Record<string, string>) => api.post(PATH, settings),
  remove: (id: string) => api.delete(`${PATH}/${id}`),
  test: (id: string) =>
    api.post<{ success: boolean; message: string }>(`${PATH}/${id}/test`),
};

interface Field {
  key: string;
  label: string;
  placeholder?: string;
  secret?: boolean;
  optional?: boolean;
  /** A choice instead of text. The first one is the default. */
  options?: { value: string; label: string }[];
}

export const INTEGRATION_TYPES: Record<
  string,
  { label: string; fields: Field[] }
> = {
  slack: {
    label: "Slack",
    fields: [
      {
        key: "url",
        label: "Incoming webhook URL",
        placeholder: "https://hooks.slack.com/services/…",
        secret: true,
      },
    ],
  },
  email: {
    label: "Email",
    fields: [
      {
        key: "recipients",
        label: "Send to, separated by commas",
        placeholder: "ops@example.com",
      },
      { key: "sender", label: "From", placeholder: "sentinel@example.com" },
      { key: "host", label: "Mail server", placeholder: "smtp.example.com" },
      {
        key: "security",
        label: "Encryption",
        options: [
          { value: "starttls", label: "STARTTLS (port 587)" },
          { value: "tls", label: "TLS (port 465)" },
        ],
      },
      { key: "port", label: "Other port", optional: true },
      { key: "username", label: "Username", optional: true },
      { key: "password", label: "Password", secret: true, optional: true },
    ],
  },
  webhook: {
    label: "Webhook",
    fields: [
      { key: "url", label: "URL", placeholder: "https://example.com/hook" },
      { key: "secret", label: "Signing secret", secret: true, optional: true },
    ],
  },
  syslog: {
    label: "Syslog (CEF)",
    fields: [
      { key: "host", label: "Server", placeholder: "syslog.example.com" },
      {
        key: "protocol",
        label: "Protocol",
        options: [
          { value: "tcp", label: "TCP" },
          { value: "udp", label: "UDP (cannot tell if anything arrived)" },
        ],
      },
      { key: "port", label: "Port", placeholder: "514", optional: true },
    ],
  },
  siem_splunk: {
    label: "Splunk HEC",
    fields: [
      {
        key: "hec_url",
        label: "HEC URL",
        placeholder: "https://splunk:8088/services/collector/event",
      },
      { key: "hec_token", label: "HEC token", secret: true },
      {
        key: "index",
        label: "Index",
        placeholder: "sentinel",
        optional: true,
      },
    ],
  },
  siem_elastic: {
    label: "Elastic",
    fields: [
      {
        key: "elastic_url",
        label: "Elasticsearch URL",
        placeholder: "https://elastic:9200",
      },
      { key: "api_key", label: "API key", secret: true, optional: true },
      {
        key: "index",
        label: "Index",
        placeholder: "sentinel-events",
        optional: true,
      },
    ],
  },
  soar_xsoar: {
    label: "Palo Alto XSOAR",
    fields: [
      {
        key: "xsoar_url",
        label: "XSOAR URL",
        placeholder: "https://xsoar.example.com",
      },
      { key: "api_key", label: "API key", secret: true },
    ],
  },
  ticketing_servicenow: {
    label: "ServiceNow",
    fields: [
      {
        key: "instance",
        label: "Instance, without .service-now.com",
        placeholder: "mycompany",
      },
      { key: "username", label: "Username" },
      { key: "password", label: "Password", secret: true },
    ],
  },
  ticketing_jira: {
    label: "Jira",
    fields: [
      {
        key: "jira_url",
        label: "Jira URL",
        placeholder: "https://example.atlassian.net",
      },
      { key: "email", label: "Account email" },
      { key: "api_token", label: "API token", secret: true },
      { key: "project_key", label: "Project key", placeholder: "SEC" },
    ],
  },
};

export const typeLabel = (type: string) =>
  INTEGRATION_TYPES[type]?.label ?? type;

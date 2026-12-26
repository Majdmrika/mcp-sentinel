/** Réponses de l'API, telles que `backend/api` les produit. */

export type Role = "viewer" | "analyst" | "admin";
export type Period = "24h" | "7d" | "30d";
export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type Decision = "allow" | "require_approval" | "deny";
export type IncidentStatus = "new" | "in_progress" | "closed";
export type Verdict = "confirmed" | "false_positive" | "exercise" | "inconclusive";

export type Session = { name: string; role: Role; environment: string; splunk_web: string };

export type GatewayState = { reachable: boolean; checks: Record<string, boolean> };

export type Alert = {
  alert_id: string;
  alert_key: string;
  rule_id: string;
  rule_name: string;
  severity: Severity;
  evidence: string;
  first_seen: string;
  last_seen: string;
  received_at: string;
  event_count: number;
  agents: string[];
  users: string[];
  servers: string[];
  sessions: string[];
  event_ids: string[];
  atlas_techniques: string[];
  attack_types: string[];
  tools: string[];
  resources: string[];
};

export type FollowedAlert = Alert & {
  incident_number: number | null;
  incident_status: IncidentStatus | null;
  incident_verdict: Verdict | null;
};

export type AlertPage = {
  alerts: FollowedAlert[];
  total: number;
  page: number;
  page_size: number;
  rules: { rule_id: string; rule_name: string }[];
};

export type AlertDecisions = Record<string, Partial<Record<Decision, number>>>;

export type SecurityEvent = {
  index: string;
  event_id: string;
  event_type: string;
  timestamp: string;
  severity: Severity;
  decision?: Decision;
  reason?: string;
  agent_id?: string;
  tool_name?: string;
  session_id?: string;
  correlation_id?: string;
  console_user?: string;
  rule_id?: string;
  incident?: { number?: number };
  [field: string]: unknown;
};

export type EventPage = {
  events: SecurityEvent[];
  total: number;
  page_size: number;
  last_page: number;
  spl: string;
};

export type TimelinePoint = { time: string } & Record<Decision, number>;

export type Activity = {
  timeline: TimelinePoint[];
  refusals: { reason: string; count: number }[];
};

export type Incident = {
  incident_id: string;
  number: number;
  title: string;
  subject: string;
  severity: Severity;
  status: IncidentStatus;
  assignee: string | null;
  playbook: string | null;
  opened_at: string;
  opened_by: string;
  last_alert_at: string;
  verdict: Verdict | null;
  summary: string | null;
  closed_at: string | null;
  closed_by: string | null;
};

export type ListedIncident = Incident & { alerts: number };

/** Une page d'une liste, avec le vrai total. */
export type Listed<Name extends string, Row> = Record<Name, Row[]> & {
  total: number;
  page: number;
  page_size: number;
};

export type IncidentEntry = {
  revision: number;
  recorded_at: string;
  action: string;
  author: string;
  text: string;
};

export type ResponseAction = {
  response_id: string;
  number: number;
  workflow: string;
  kind: string;
  target: string;
  reason: string;
  proposed_at: string;
  decision: "approved" | "refused" | null;
  decided_at: string | null;
  decided_by: string | null;
  decision_reason: string | null;
  outcome: string | null;
};

export type ListedResponse = ResponseAction & { incident_number: number; title: string };

export type IncidentFile = {
  incident: Incident;
  alerts: Alert[];
  entries: IncidentEntry[];
  responses: ResponseAction[];
  related: {
    number: number;
    title: string;
    status: IncidentStatus;
    verdict: Verdict | null;
    same_subject: boolean;
    same_resource: boolean;
  }[];
};

export type Notification = {
  notification_id: number;
  incident_number: number;
  severity: Severity;
  message: string;
  created_at: string;
};

export type Overview = {
  waiting: Record<
    "responses" | "approvals" | "quarantines" | "notifications" | "incidents",
    number
  >;
  open_incidents: Partial<Record<Severity, number>>;
  alerts: Partial<Record<Severity, number>>;
  first_incidents: ListedIncident[];
  gateway: GatewayState;
};

export type Monitoring = {
  gateway: GatewayState;
  policy_engine: boolean;
  server: string | null;
  agents: {
    agent_id: string;
    role: string;
    users: string[];
    permissions: number;
    tokens: number;
    until: string | null;
  }[];
  tools: {
    name: string;
    description: string | null;
    fingerprint: string;
    operation: string | null;
    sensitivity: string | null;
    quarantined_at: string | null;
  }[];
};

export type Usage = {
  agents: Record<
    string,
    { calls: number; refused: number; sessions: number; peak_risk: number; last_seen: string }
  >;
  tools: Record<
    string,
    {
      calls: number;
      refused: number;
      failed: number;
      latency_ms: number | null;
      last_seen: string;
    }
  >;
};

export type ThreatContext = {
  status: "current" | "expired" | "unknown" | "unavailable";
  technique_id: string;
  technique_name?: string | null;
  tactics?: string[] | null;
  maturity?: string | null;
  url?: string | null;
  summary?: string;
  cases?: string[];
  mitigations?: string[];
};

export type Threats = {
  techniques: {
    technique_id: string;
    alerts: number;
    last_seen: string;
    rules: string[];
    context: ThreatContext;
  }[];
  catalogue: {
    source: string;
    version: string;
    published: string;
    retrieved: string;
    expires: string;
    expired: boolean;
    techniques: number;
  } | null;
};

export type Policies = {
  fingerprint: string;
  policy_id: string;
  approved: boolean;
  last_approval: {
    policy_hash: string;
    approved_at: string;
    approved_by: string;
    reason: string;
  } | null;
  changes: string;
  content: Record<string, string>;
  rights: {
    agents: Record<string, { role: string; users: string[] }>;
    roles: Record<
      string,
      { permissions: { tool: string; operation: string; resources: string[] }[] }
    >;
  };
  tools: Record<string, { operation: string; sensitivity: string }>;
  quarantines: {
    server: string;
    tool: string;
    approved_hash: string;
    observed_hash: string;
    quarantined_at: string;
  }[];
};

export type Approval = {
  approval_id: string;
  agent_id: string;
  user_id: string;
  tool: string;
  resource: string | null;
  reason: string;
  risk_score: number;
  requested_at: string;
  expires_at: string;
  details: { arguments: string; arguments_length: number; detections: unknown[] };
};

export type SplunkState = {
  search: { available: boolean; version: string | null; problem: string | null };
  hec: { healthy: boolean };
  delivery: {
    state: string;
    since: string;
    detail: string | null;
    last_delivery_at: string | null;
  };
  journal: {
    delivered: number;
    pending: number;
    rejected: number;
    oldest_pending: string | null;
  };
};

export type SplunkStatistics = {
  indexes: { index: string; events: number; first: string | null; last: string | null }[];
  per_day: { time: string; events: number }[];
  delay: { median: number | null; p95: number | null };
  rules: {
    rule_id: string;
    name: string;
    schedule: string;
    enabled: boolean;
    scheduled: boolean;
    alerts: number;
    last_alert: string | null;
  }[];
};

export type Report = {
  alerts: Partial<Record<Severity, number>>;
  rules: {
    rule_id: string;
    rule_name: string;
    severity: Severity;
    alerts: number;
    false_positives: number;
  }[];
  handling: {
    opened: number;
    closed: number;
    seconds_to_take: number | null;
    seconds_to_close: number | null;
    seconds_to_alert: number | null;
    verdicts: Partial<Record<Verdict, number>>;
    responses: Partial<Record<"approved" | "refused" | "waiting", number>>;
  };
};

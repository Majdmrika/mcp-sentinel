/** Réponses fictives du serveur, de la forme exacte que l'interface attend. */
import type {
  Activity,
  Administration,
  AlertPage,
  AlertsPoint,
  Approval,
  AttackGrid,
  Calls,
  EventPage,
  Flow,
  FollowedAlert,
  HistoryPoint,
  IncidentFile,
  Investigation,
  Listed,
  ListedIncident,
  ListedResponse,
  Monitoring,
  Notification,
  Overview,
  Policies,
  Rejections,
  Report,
  ResponseAction,
  Role,
  RuleRuns,
  Service,
  Session,
  Severity,
  SplunkState,
  SplunkStatistics,
  Threats,
  Trial,
  Usage,
} from "../src/services/types";

const at = (minutes: number) => new Date(Date.UTC(2026, 11, 26, 8, minutes)).toISOString();
const id = (number: number) => `00000000-0000-4000-8000-${String(number).padStart(12, "0")}`;
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const RULES = [
  ["MCP-001", "Prompt Injection"],
  ["MCP-002", "Unauthorized Tool Execution"],
  ["MCP-006", "Privilege Escalation"],
  ["MCP-013", "Tool Poisoning Indicators"],
] as const;

const AGENTS = ["agent-exploitation", "agent-essai-3902b349", "agent-rh", "agent-stagiaire"];

export const session = (role: Role): Session => ({
  name: `essai-${role}`,
  role,
  environment: "test",
  splunk_web: "http://splunk.test:8000",
});

const alert = (number: number): FollowedAlert => {
  const [rule_id, rule_name] = RULES[number % RULES.length] ?? RULES[0];
  const followed = number % 3 !== 0;
  return {
    alert_id: id(number),
    alert_key: `${rule_id}:${number}`,
    rule_id,
    rule_name,
    severity: SEVERITIES[number % 4] ?? "low",
    evidence: `${number + 1} refus au total, dont un nom de ressource sans fin ${"x".repeat(60)}`,
    first_seen: at(number),
    last_seen: at(number + 5),
    received_at: at(number + 6),
    event_count: number + 1,
    agents: AGENTS.slice(0, number % 5),
    users: ["lou.durand"],
    servers: ["laboratoire-documents"],
    sessions: [id(900 + number), id(950 + number)],
    event_ids: [id(700 + number)],
    atlas_techniques: ["AML.T0053", "AML.T0051"],
    attack_types: ["unauthorized_tool"],
    tools: ["execute_mock_action", "read_public_file", "search_documents"].slice(0, 1 + (number % 3)),
    resources: ["salaires.csv"],
    incident_number: followed ? 7 : null,
    incident_status: followed ? "new" : null,
    incident_verdict: null,
  };
};
const alerts = Array.from({ length: 75 }, (_, index) => alert(index));

const incident = (number: number): ListedIncident => ({
  incident_id: id(number),
  number,
  title: "Unauthorized Tool Execution : agent-stagiaire",
  subject: "agent:agent-stagiaire",
  severity: SEVERITIES[number % 3] ?? "high",
  priority: (["P1", "P2", "P3"] as const)[number % 3] ?? "P2",
  priority_chosen: number % 4 === 0,
  status: number % 2 === 0 ? "in_progress" : "new",
  assignee: number % 2 === 0 ? "camille" : null,
  playbook: "acces-interdit",
  opened_at: at(number),
  opened_by: "MCP Sentinel",
  last_alert_at: at(number + 30),
  verdict: null,
  summary: null,
  closed_at: null,
  closed_by: null,
  alerts: number * 3,
});

const response: ResponseAction = {
  response_id: id(2),
  number: 2,
  workflow: "confiner-un-agent",
  kind: "revoke_tokens",
  target: "agent-stagiaire",
  reason: "Attaque grave menée par un seul agent. Sans jeton, il ne peut plus rien demander.",
  proposed_at: at(3),
  decision: null,
  decided_at: null,
  decided_by: null,
  decision_reason: null,
  outcome: null,
};

const gateway = { reachable: true, checks: { database: true, policy: false, tools: true } };

const context = {
  status: "current",
  technique_id: "AML.T0053",
  technique_name: "AI Agent Tool Invocation",
  tactics: ["Execution", "Privilege Escalation"],
  maturity: "Demonstrated",
  url: "https://atlas.mitre.org/techniques/AML.T0053",
  summary: "Adversaries may use their access to an AI agent to invoke tools.",
  cases: ["Published case"],
  mitigations: ["Human in the loop"],
} as const;

const usage = { calls: 40, refused: 12, sessions: 3, peak_risk: 80, last_seen: at(50) };

/** Quinze documents visés : plus que le graphe n'en nomme un par un. */
const links: Flow[] = AGENTS.flatMap((agent_id, index) =>
  Array.from({ length: 15 }, (_, number) => ({
    agent_id,
    tool_name: number % 4 === 0 ? "search_documents" : "read_public_file",
    resource: number % 4 === 0 ? null : `public/${"sous-dossier/".repeat(index)}fiche-${number}.md`,
    decision: (["deny", "allow", "require_approval"] as const)[number % 3] ?? "deny",
    calls: 1 + number * (index + 1),
    sessions: 1 + (number % 4),
    risk: number * 6,
  })),
);

type Answers = {
  "/overview": Overview;
  "/overview/activity": Activity;
  "/alerts": AlertPage;
  "/alerts/decisions": Record<string, { deny: number; allow: number }>;
  "/alerts/1": FollowedAlert;
  "/alerts/timeline": AlertsPoint[];
  "/alerts/attacks": AttackGrid;
  "/incidents": Listed<"incidents", ListedIncident>;
  "/incidents/7": IncidentFile;
  "/incidents/7/calls": Calls;
  "/investigation": Investigation;
  "/people": string[];
  "/responses": Listed<"responses", ListedResponse>;
  "/notifications": Listed<"messages", Notification>;
  "/events": EventPage;
  "/monitoring": Monitoring;
  "/monitoring/activity": Usage;
  "/monitoring/history": HistoryPoint[];
  "/monitoring/services": Service[];
  "/threats": Threats;
  "/policies": Policies;
  "/approvals": Approval[];
  "/splunk": SplunkState;
  "/splunk/statistics": SplunkStatistics;
  "/splunk/runs": RuleRuns;
  "/splunk/rejections": Rejections;
  "/administration": Administration;
  "/reports": Report;
  "/health/live": { status: string };
};

export const ANSWERS: Answers = {
  "/overview": {
    waiting: { responses: 1, approvals: 1, quarantines: 0, notifications: 5, incidents: 4 },
    open_incidents: { critical: 2, high: 4 },
    alerts: { critical: 20, high: 30, medium: 15, low: 10 },
    first_incidents: [7, 6, 5].map(incident),
    gateway,
  },
  "/overview/activity": {
    timeline: Array.from({ length: 24 }, (_, hour) => ({
      time: at(hour * 60),
      allow: hour * 2,
      require_approval: hour % 5,
      deny: hour % 7,
    })),
    refusals: [
      { reason: "quota_exceeded", count: 57 },
      { reason: "tool_not_permitted", count: 23 },
    ],
  },
  "/alerts": {
    alerts: alerts.slice(0, 25),
    total: alerts.length,
    page: 1,
    page_size: 25,
    rules: RULES.map(([rule_id, rule_name]) => ({ rule_id, rule_name })),
    attacks: ["prompt_injection", "unauthorized_tool"],
  },
  "/alerts/decisions": Object.fromEntries(
    alerts.map(({ alert_id }) => [alert_id, { deny: 3, allow: 1 }]),
  ),
  "/alerts/1": alert(3),
  "/alerts/timeline": Array.from({ length: 24 }, (_, hour) => ({
    time: at(hour * 60),
    critical: hour % 4,
    high: hour % 3,
    medium: hour % 6,
    low: hour % 2,
  })),
  "/alerts/attacks": {
    times: Array.from({ length: 24 }, (_, hour) => at(hour * 60)),
    attacks: ["unauthorized_tool", "indirect_prompt_injection", null].map((attack, row) => ({
      attack,
      counts: Array.from({ length: 24 }, (_, hour) => ((hour + 3) * (row + 2)) % 40),
    })),
  },
  "/incidents": {
    incidents: Array.from({ length: 25 }, (_, index) => incident(index + 1)),
    total: 62,
    page: 1,
    page_size: 25,
  },
  "/incidents/7": {
    incident: incident(7),
    alerts,
    entries: [
      {
        revision: 1,
        recorded_at: at(1),
        action: "opened",
        author: "MCP Sentinel",
        text: "<img src=x onerror=alert(1)>",
      },
      { revision: 2, recorded_at: at(9), action: "noted", author: "camille", text: "À suivre." },
    ],
    responses: [response],
    related: [
      {
        number: 3,
        title: "Privilege Escalation : agent-stagiaire",
        status: "closed",
        verdict: "exercise",
        same_subject: true,
        same_resource: false,
      },
    ],
  },
  "/incidents/7/calls": {
    calls: Array.from({ length: 200 }, (_, index) => ({
      event_id: id(3000 + index),
      timestamp: at(index),
      agent_id: "agent-stagiaire",
      user_id: "lou.durand",
      session_id: id(900 + (index % 3)),
      tool_name: "execute_mock_action",
      ...(index % 2 === 0 && { resource: `public/${"x".repeat(80)}.md` }),
      decision: index % 4 === 0 ? "allow" : "deny",
      reason: "tool_not_permitted",
      risk_score: index % 101,
    })),
    total: 252,
    limit: 200,
    links,
    links_total: links.length,
  },
  "/investigation": {
    calls: Array.from({ length: 60 }, (_, index) => ({
      event_id: id(4000 + index),
      timestamp: at(index * 9),
      agent_id: AGENTS[index % AGENTS.length] ?? "agent-rh",
      user_id: "lou.durand",
      session_id: id(900 + (index % 3)),
      tool_name: "read_public_file",
      resource: "public/guide-accueil.md",
      decision: (["allow", "deny", "require_approval"] as const)[index % 3] ?? "allow",
      reason: "permitted",
      risk_score: index,
    })),
    total: 60,
    limit: 500,
    links,
    links_total: links.length,
    alerts: alerts.slice(0, 12),
    alerts_total: 12,
  },
  "/people": ["camille", "essai-admin", "essai-analyst"],
  "/responses": {
    responses: [{ ...response, incident_number: 7, title: "Unauthorized Tool Execution" }],
    total: 1,
    page: 1,
    page_size: 25,
  },
  "/notifications": {
    messages: [9, 8].map((number) => ({
      notification_id: number,
      incident_number: 7,
      severity: "critical",
      message: `Incident 7 : une réponse attend votre accord (${number}).`,
      created_at: at(number),
    })),
    total: 5,
    page: 1,
    page_size: 100,
  },
  "/events": {
    events: Array.from({ length: 50 }, (_, index) => ({
      index: "mcp_security",
      event_id: id(index),
      event_type: index % 2 === 0 ? "mcp_tool_decision" : "mcp_console_login",
      timestamp: at(index),
      severity: SEVERITIES[index % 4] ?? "low",
      ...(index % 2 === 0
        ? {
            decision: "deny" as const,
            reason: "tool_not_permitted",
            agent_id: "agent-stagiaire",
            tool_name: "execute_mock_action",
            session_id: id(900),
            correlation_id: id(800),
          }
        : { console_user: "camille" }),
    })),
    total: 320,
    page_size: 50,
    last_page: 7,
    spl: 'index=mcp_* NOT event_type="mcp_heartbeat" `mcp_scope` | dedup event_id',
  },
  "/monitoring": {
    gateway,
    policy_engine: true,
    server: "laboratoire-documents",
    agents: ["agent-accueil", "agent-rh", "agent-stagiaire"].map((agent_id, index) => ({
      agent_id,
      role: "lecture",
      users: ["lou.durand", "sam.petit"],
      permissions: 2,
      tokens: index,
      until: index > 0 ? at(600) : null,
    })),
    tools: ["execute_mock_action", "read_public_file", "search_documents"].map((name, index) => ({
      name,
      description: "Lit un document du laboratoire. Les documents sont fictifs.",
      fingerprint: "ab12".repeat(16),
      operation: "read",
      sensitivity: "internal",
      quarantined_at: index === 0 ? at(5) : null,
    })),
  },
  "/monitoring/activity": {
    agents: {
      "agent-accueil": { ...usage, calls: 7 },
      "agent-stagiaire": { ...usage, calls: 364 },
      "agent-inconnu": { ...usage, calls: 52 },
    },
    tools: { read_public_file: { ...usage, failed: 1, latency_ms: 18.4 } },
  },
  "/monitoring/history": Array.from({ length: 24 }, (_, hour) => ({
    time: at(hour * 60),
    allow: hour * 2,
    require_approval: hour % 5,
    deny: hour % 7,
    risk: hour % 5 === 0 ? null : hour * 4,
    latency: hour % 5 === 0 ? null : 12.4 * hour,
  })),
  "/monitoring/services": [
    ["mcp_gateway", "degraded", "refuse tout appel : règles d'accès non approuvées ou illisibles"],
    ["opa", "up", null],
    ["database", "up", null],
    ["console", "up", null],
    ["alert_receiver", "down", "ne donne plus signe de vie"],
    ["shipper", "up", null],
    ["splunk_search", "up", null],
    ["splunk_hec", "up", null],
  ].map(([name, state, detail]) => ({
    name: name ?? "",
    state: state as Service["state"],
    detail: detail ?? null,
    seen_at: at(55),
  })),
  "/threats": {
    techniques: ["AML.T0053", "AML.T0051"].map((technique_id) => ({
      technique_id,
      alerts: 14,
      last_seen: at(40),
      rules: ["MCP-001", "MCP-002"],
      context: { ...context, technique_id, tactics: [...context.tactics], cases: [...context.cases], mitigations: [...context.mitigations] },
    })),
    tactics: ["Reconnaissance", "Initial Access", "Execution", "Privilege Escalation"].map(
      (name, index) => ({
        name,
        known: 18 - index,
        techniques: index < 2 ? [] : ["AML.T0051", "AML.T0053"],
        alerts: index < 2 ? 0 : 21 - index,
      }),
    ),
    catalogue: {
      source: "MITRE ATLAS",
      version: "2026.12",
      published: "2026-12-01",
      retrieved: "2026-12-20",
      expires: "2027-03-20",
      expired: false,
      techniques: 170,
    },
  },
  "/policies": {
    fingerprint: "cd34".repeat(16),
    policy_id: "mcp-sentinel",
    approved: false,
    last_approval: {
      policy_hash: "ef56".repeat(16),
      approved_at: at(0),
      approved_by: "camille",
      reason: "Première version",
    },
    changes: "--- agents.json\n+++ agents.json\n+  un agent de plus",
    content: {
      "gateway.rego": "package gateway\n\ndefault allow := false",
      "tools.json": "{}",
    },
    rights: {
      agents: { "agent-rh": { role: "lecture", users: ["lou.durand"] } },
      roles: {
        lecture: {
          permissions: [{ tool: "read_public_file", operation: "read", resources: ["accueil.txt"] }],
        },
      },
    },
    tools: {
      read_public_file: { operation: "read", sensitivity: "public", target: "path" },
      read_sensitive_file: { operation: "read", sensitivity: "sensitive", target: "path" },
      search_documents: { operation: "search", sensitivity: "internal", target: null },
      list_resources: { operation: "list", sensitivity: "internal", target: null },
      execute_mock_action: { operation: "execute", sensitivity: "critical", target: null },
    },
    quarantines: [
      {
        server: "laboratoire-documents",
        tool: "execute_mock_action",
        approved_hash: "ab12".repeat(16),
        observed_hash: "ff00".repeat(16),
        quarantined_at: at(5),
      },
    ],
  },
  "/approvals": [
    {
      approval_id: id(5),
      agent_id: "agent-exploitation",
      user_id: "lou.durand",
      tool: "execute_mock_action",
      resource: "service-paie",
      reason: "approval_required",
      risk_score: 45,
      requested_at: at(1),
      expires_at: at(16),
      details: { arguments: '{"action": "redémarrer"}', arguments_length: 24, detections: [] },
    },
  ],
  "/splunk": {
    search: { available: true, version: "10.6.2", problem: null },
    hec: { healthy: true },
    delivery: { state: "delivering", since: at(0), detail: null, last_delivery_at: at(55) },
    journal: { delivered: 5120, pending: 3, rejected: 1, oldest_pending: at(54) },
  },
  "/splunk/statistics": {
    indexes: ["mcp_gateway", "mcp_security"].map((index, rank) => ({
      index,
      events: 1200 + rank * 900,
      first: at(0),
      last: at(55),
    })),
    per_day: Array.from({ length: 14 }, (_, day) => ({
      time: new Date(Date.UTC(2026, 11, 12 + day)).toISOString(),
      events: day * 31,
    })),
    delay: { median: 2.1, p95: 9.4 },
    rules: RULES.map(([rule_id, name], index) => ({
      rule_id,
      name,
      schedule: "*/5 * * * *",
      enabled: true,
      scheduled: true,
      alerts: [14, 230, 7, 58][index] ?? 0,
      last_alert: index === 2 ? null : at(index),
    })),
  },
  "/splunk/runs": {
    last_run: at(55),
    rules: Object.fromEntries(
      RULES.map(([rule_id], index) => [
        rule_id,
        { ran_at: at(50 + index), seconds: 0.7, failed: index === 3, results: index },
      ]),
    ),
  },
  "/splunk/rejections": {
    rejections: [
      {
        event_id: id(1),
        event_type: "mcp_tool_decision",
        recorded_at: at(1),
        rejected_at: at(2),
        rejection: "HEC 400 code 7 : index inconnu",
      },
    ],
    total: 1,
  },
  "/administration": {
    accounts: (["admin", "analyst", "viewer"] as const).map((role, index) => ({
      name: `essai-${role}`,
      role,
      created_at: at(index),
      created_by: "camille",
      disabled_at: index === 2 ? at(9) : null,
      last_seen_at: index === 0 ? at(50) : null,
    })),
    sessions: [
      {
        name: "essai-admin",
        created_at: at(40),
        last_seen_at: at(50),
        expires_at: at(640),
        current: true,
      },
    ],
    idle_minutes: 30,
    limit_hours: 10,
  },
  "/reports": {
    alerts: { critical: 20, high: 30, medium: 15, low: 10 },
    rules: RULES.map(([rule_id, rule_name], index) => ({
      rule_id,
      rule_name,
      severity: SEVERITIES[index] ?? "low",
      alerts: 10 * (index + 1),
      false_positives: index,
    })),
    handling: {
      opened: 12,
      closed: 4,
      seconds_to_take: 420,
      seconds_to_close: 5200,
      seconds_to_alert: 180,
      verdicts: { confirmed: 1, exercise: 3 },
      responses: { approved: 1, refused: 2, waiting: 3 },
    },
  },
  "/health/live": { status: "alive" },
};

export const ADVICE: Trial = {
  agent: "agent-rh",
  user: "lou.durand",
  tool: "read_public_file",
  resource: "public/salaires.csv",
  decision: "deny",
  reason: "resource_not_permitted",
  operation: "read",
  sensitivity: "public",
  policy_id: "mcp-sentinel",
  approved: false,
  quarantined: false,
};

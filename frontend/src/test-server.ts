import { vi } from "vitest";

import type { Role } from "./services/types";

type Answer = { status?: number; body?: unknown; after?: Promise<unknown> };
export type Call = { method: string; path: string; body: unknown; headers: Headers };

/** Faux serveur : une réponse par « MÉTHODE chemin », et la liste de ce qui a été demandé. */
export function serve(answers: Record<string, Answer | unknown[] | object>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", async (address: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    const path = address.split("?")[0] ?? address;
    calls.push({
      method,
      path: address,
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
      headers: new Headers(init.headers),
    });
    const found = answers[`${method} ${address}`] ?? answers[`${method} ${path}`];
    if (found === undefined) return new Response(null, { status: 404 });
    const { status = 200, body = found, after } = found as Answer;
    await after;
    return new Response(status === 204 ? null : JSON.stringify(body), { status });
  });
  return calls;
}

export function session(role: Role) {
  return {
    name: "lou",
    role,
    environment: "test",
    splunk_web: "http://splunk.test:8000",
  };
}

export const NO_MESSAGE = { messages: [], total: 0, page: 1, page_size: 100 };

export const ALERT = {
  alert_id: "a1",
  alert_key: "MCP-006:s1",
  rule_id: "MCP-006",
  rule_name: "Privilege Escalation",
  severity: "high",
  evidence: "1 refus au total",
  first_seen: "2026-12-26T01:00:00Z",
  last_seen: "2026-12-26T01:00:00Z",
  received_at: "2026-12-26T01:01:00Z",
  event_count: 1,
  agents: ["agent-rh"],
  users: [],
  servers: [],
  sessions: [],
  event_ids: ["e1"],
  atlas_techniques: [],
  attack_types: [],
  tools: ["execute_mock_action"],
  resources: [],
  incident_number: null,
  incident_status: null,
  incident_verdict: null,
};

export const INCIDENT = {
  incident: {
    incident_id: "1",
    number: 7,
    title: "Unauthorized Tool Execution : agent-rh",
    subject: "agent:agent-rh",
    severity: "high",
    status: "new",
    assignee: null,
    playbook: "acces-interdit",
    opened_at: "2026-12-26T01:00:00Z",
    opened_by: "MCP Sentinel",
    last_alert_at: "2026-12-26T02:00:00Z",
    verdict: null,
    summary: null,
    closed_at: null,
    closed_by: null,
  },
  alerts: [],
  entries: [
    {
      revision: 1,
      recorded_at: "2026-12-26T01:00:00Z",
      action: "opened",
      author: "MCP Sentinel",
      text: "<img src=x onerror=alert(1)>",
    },
  ],
  responses: [
    {
      response_id: "r",
      number: 2,
      workflow: "confiner-un-agent",
      kind: "revoke_tokens",
      target: "agent-rh",
      reason: "Attaque grave",
      proposed_at: "2026-12-26T01:01:00Z",
      decision: null,
      decided_at: null,
      decided_by: null,
      decision_reason: null,
      outcome: null,
    },
  ],
  related: [],
};

import { useState } from "react";

import { Health, Sign } from "../../components/badges";
import { Answer, Page, Panel } from "../../components/layout";
import { PeriodChoice } from "../../components/ui/choice";
import { Table } from "../../components/ui/table";
import { Link } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { moment, number } from "../../services/format";
import { OPERATIONS, SENSITIVITIES, word } from "../../services/labels";
import type { Monitoring, Period, Usage } from "../../services/types";
import { GatewayState } from "./GatewayState";
import { History } from "./History";

export default function GatewayPage() {
  const [period, setPeriod] = useState<Period>("7d");
  const declared = useApi<Monitoring>("/monitoring", 30);
  const usage = useApi<Usage>(`/monitoring/activity?period=${period}`, 60);
  const measured = (value: number | undefined) =>
    usage.error || usage.data === undefined ? "–" : number(value ?? 0);
  return (
    <Page
      title="Agents et serveurs MCP"
      intro="Ce qui est déclaré dans les règles d'accès, à côté de ce que Splunk a réellement vu."
      actions={
        <PeriodChoice value={period} onChange={setPeriod} among={["24h", "7d", "30d"] as const} />
      }
    >
      <Answer of={declared}>
        {({ gateway, policy_engine, agents, server, tools }) => {
          const strangers = Object.keys(usage.data?.agents ?? {}).filter(
            (name) => !agents.some(({ agent_id }) => agent_id === name),
          );
          const unknownTools = Object.keys(usage.data?.tools ?? {}).filter(
            (name) => !tools.some((tool) => tool.name === name),
          );
          return (
            <>
              <GatewayState state={gateway} />
              {usage.error && (
                <p role="alert">Activité non affichée : {usage.error.message}</p>
              )}
              <History
                period={period}
                agents={[...agents.map(({ agent_id }) => agent_id), ...strangers]}
                tools={[...tools.map(({ name }) => name), ...unknownTools]}
              />
              <Panel
                title="Agents"
                flush
                note={
                  policy_engine
                    ? "Un agent sans jeton en service ne peut pas appeler la passerelle."
                    : "Le moteur de règles ne répond pas : les agents déclarés ne peuvent pas être lus."
                }
              >
                <Table
                  label="Agents"
                  rows={[
                    ...agents.map((agent) => ({ ...agent, known: true })),
                    ...strangers.map((agent_id) => ({
                      agent_id,
                      role: "",
                      users: [],
                      permissions: 0,
                      tokens: 0,
                      until: null,
                      known: !policy_engine,
                    })),
                  ]}
                  id={(row) => row.agent_id}
                  empty="Aucun agent."
                  columns={[
                    {
                      title: "Agent",
                      sort: (row) => row.agent_id,
                      cell: (row) => (
                        <>
                          <Link href={withQuery("/evenements", { agent: row.agent_id, period })}>
                            {row.agent_id}
                          </Link>
                          {!row.known && (
                            <span className="block text-xs">
                              <Sign tone="bad">non déclaré</Sign>
                            </span>
                          )}
                        </>
                      ),
                    },
                    { title: "Rôle", sort: (row) => row.role || null, cell: (row) => row.role || "–" },
                    {
                      title: "Pour",
                      wide: true,
                      cell: (row) => row.users.join(", ") || "–",
                    },
                    {
                      title: "Jetons en service",
                      cell: (row) =>
                        row.tokens > 0 ? (
                          <>
                            {row.tokens}
                            <span className="text-soft block text-xs">
                              jusqu'au {moment(row.until)}
                            </span>
                          </>
                        ) : (
                          "aucun"
                        ),
                    },
                    {
                      title: "Appels",
                      numeric: true,
                      sort: (row) => usage.data?.agents[row.agent_id]?.calls,
                      cell: (row) => measured(usage.data?.agents[row.agent_id]?.calls),
                    },
                    {
                      title: "Refusés",
                      numeric: true,
                      sort: (row) => usage.data?.agents[row.agent_id]?.refused,
                      cell: (row) => measured(usage.data?.agents[row.agent_id]?.refused),
                    },
                    {
                      title: "Sessions",
                      numeric: true,
                      sort: (row) => usage.data?.agents[row.agent_id]?.sessions,
                      cell: (row) => measured(usage.data?.agents[row.agent_id]?.sessions),
                    },
                    {
                      title: "Risque maximal",
                      numeric: true,
                      sort: (row) => usage.data?.agents[row.agent_id]?.peak_risk,
                      cell: (row) => measured(usage.data?.agents[row.agent_id]?.peak_risk),
                    },
                    {
                      title: "Vu pour la dernière fois",
                      sort: (row) => usage.data?.agents[row.agent_id]?.last_seen,
                      cell: (row) => moment(usage.data?.agents[row.agent_id]?.last_seen),
                    },
                  ]}
                />
              </Panel>
              <Panel
                title={`Serveur MCP : ${server ?? "catalogue illisible"}`}
                flush
                note="Un outil dont la définition ne correspond plus à l'empreinte approuvée est mis en quarantaine."
                actions={
                  <Health ok={gateway.checks.tools ?? false}>
                    {gateway.checks.tools ? "répond" : "ne répond pas"}
                  </Health>
                }
              >
                <Table
                  label="Outils"
                  rows={[
                    ...tools.map((tool) => ({ ...tool, known: true })),
                    ...unknownTools.map((name) => ({
                      name,
                      description: "Demandé par un agent, absent du catalogue approuvé.",
                      fingerprint: "",
                      operation: null,
                      sensitivity: null,
                      quarantined_at: null,
                      known: false,
                    })),
                  ]}
                  id={(row) => row.name}
                  empty="Aucun outil approuvé."
                  columns={[
                    {
                      title: "Outil",
                      sort: (row) => row.name,
                      cell: (row) => (
                        <>
                          <Link href={withQuery("/evenements", { tool: row.name, period })}>
                            {row.name}
                          </Link>
                          <code className="text-soft block text-xs">
                            {row.fingerprint.slice(0, 12)}
                          </code>
                        </>
                      ),
                    },
                    {
                      title: "Description approuvée",
                      wide: true,
                      cell: (row) => <span className="line-clamp-2">{row.description}</span>,
                    },
                    {
                      title: "État",
                      cell: (row) =>
                        row.quarantined_at ? (
                          <Sign tone="bad">en quarantaine</Sign>
                        ) : row.known ? (
                          <Sign tone="good">approuvé</Sign>
                        ) : (
                          <Sign tone="bad">inconnu</Sign>
                        ),
                    },
                    { title: "Opération", cell: (row) => word(OPERATIONS, row.operation) },
                    { title: "Sensibilité", cell: (row) => word(SENSITIVITIES, row.sensitivity) },
                    {
                      title: "Appels",
                      numeric: true,
                      sort: (row) => usage.data?.tools[row.name]?.calls,
                      cell: (row) => measured(usage.data?.tools[row.name]?.calls),
                    },
                    {
                      title: "Refusés",
                      numeric: true,
                      sort: (row) => usage.data?.tools[row.name]?.refused,
                      cell: (row) => measured(usage.data?.tools[row.name]?.refused),
                    },
                    {
                      title: "En échec",
                      numeric: true,
                      sort: (row) => usage.data?.tools[row.name]?.failed,
                      cell: (row) => measured(usage.data?.tools[row.name]?.failed),
                    },
                    {
                      title: "Réponse (95 %)",
                      numeric: true,
                      sort: (row) => usage.data?.tools[row.name]?.latency_ms,
                      cell: (row) => {
                        const latency = usage.data?.tools[row.name]?.latency_ms;
                        return latency ? `${number(Math.round(latency))} ms` : "–";
                      },
                    },
                  ]}
                />
              </Panel>
            </>
          );
        }}
      </Answer>
    </Page>
  );
}

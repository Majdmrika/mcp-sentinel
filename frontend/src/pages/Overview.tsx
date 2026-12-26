import { useState } from "react";

import { Health, SeverityBadge, StatusBadge } from "../components/badges";
import { Bars, Columns, type Series } from "../components/charts";
import { Answer, Empty, Page, Panel, PeriodChoice } from "../components/layout";
import { Table } from "../components/Table";
import { Link } from "../hooks/route";
import { useApi } from "../hooks/useApi";
import { moment, number } from "../services/format";
import {
  GATEWAY_CHECKS,
  REASONS,
  SEVERITIES,
  SEVERITY_ORDER,
  word,
} from "../services/labels";
import type { Activity, GatewayState, Overview, Period, TimelinePoint } from "../services/types";

export const DECISION_SERIES: Series<TimelinePoint>[] = [
  { name: "autorisés", color: "bg-allow", value: (point) => point.allow },
  {
    name: "approbation demandée",
    color: "bg-approval",
    value: (point) => point.require_approval,
  },
  { name: "refusés", color: "bg-deny", value: (point) => point.deny },
];

const SEVERITY_COLORS = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
};

const HOUR = new Intl.DateTimeFormat("fr-FR", { hour: "2-digit", minute: "2-digit" });
const DATE = new Intl.DateTimeFormat("fr-FR", { day: "numeric", month: "short" });

export function OverviewPage() {
  const [period, setPeriod] = useState<Period>("24h");
  const overview = useApi<Overview>(`/overview?period=${period}`, 30);
  const activity = useApi<Activity>(`/overview/activity?period=${period}`, 60);
  return (
    <Page
      title="Vue d'ensemble"
      actions={
        <PeriodChoice value={period} onChange={setPeriod} among={["24h", "7d", "30d"] as const} />
      }
    >
      <Answer of={overview}>
        {({ waiting, gateway }) => (
          <>
            <section aria-label="À traiter" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <Tile href="/incidents" name="Incidents sans analyste" value={waiting.incidents} />
              <Tile
                href="/incidents?vue=reponses"
                name="Réponses à approuver"
                value={waiting.responses}
              />
              <Tile
                href="/regles"
                name="Actions d'agents en attente"
                value={waiting.approvals}
              />
              <Tile href="/regles" name="Outils en quarantaine" value={waiting.quarantines} />
            </section>
            <Gateway state={gateway} />
          </>
        )}
      </Answer>

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <Panel title="Décisions de la passerelle" note="Source : Splunk">
            <Answer of={activity}>
              {({ timeline }) =>
                timeline.some((point) => point.allow + point.deny + point.require_approval > 0) ? (
                  <Columns
                    label="Appels d'outils au fil du temps, par décision"
                    points={timeline}
                    series={DECISION_SERIES}
                    tick={(time) =>
                      (period === "24h" ? HOUR : DATE).format(new Date(time))
                    }
                    detail={moment}
                  />
                ) : (
                  <Empty>Aucun appel d'outil sur cette période.</Empty>
                )
              }
            </Answer>
          </Panel>
        </div>
        <Panel title="Pourquoi la passerelle a refusé" note="Source : Splunk">
          <Answer of={activity}>
            {({ refusals }) =>
              refusals.length > 0 ? (
                <Bars
                  label="Refus par motif"
                  items={refusals.slice(0, 7).map(({ reason, count }) => ({
                    key: reason,
                    name: word(REASONS, reason),
                    value: count,
                    color: "bg-deny",
                  }))}
                />
              ) : (
                <Empty>Aucun refus sur cette période.</Empty>
              )
            }
          </Answer>
        </Panel>
      </div>

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="min-w-0 lg:col-span-2">
          <Panel
            title="Incidents ouverts"
            flush
            actions={<Link href="/incidents">Tous les incidents</Link>}
          >
            <Answer of={overview}>
              {({ first_incidents }) => (
                <Table
                  label="Incidents ouverts"
                  rows={first_incidents}
                  id={(row) => row.number}
                  empty="Aucun incident ouvert."
                  columns={[
                    {
                      title: "Incident",
                      wide: true,
                      cell: (row) => (
                        <Link href={`/incidents/${row.number}`}>
                          {row.number}. {row.title}
                        </Link>
                      ),
                    },
                    { title: "Gravité", cell: (row) => <SeverityBadge value={row.severity} /> },
                    { title: "Statut", cell: (row) => <StatusBadge value={row.status} /> },
                    { title: "Alertes", numeric: true, cell: (row) => number(row.alerts) },
                    { title: "Dernière alerte", cell: (row) => moment(row.last_alert_at) },
                  ]}
                />
              )}
            </Answer>
          </Panel>
        </div>
        <Panel title="Alertes par gravité" note="Alertes vues pendant la période">
          <Answer of={overview}>
            {({ alerts }) => (
              <Bars
                label="Alertes par gravité"
                items={SEVERITY_ORDER.map((severity) => ({
                  key: severity,
                  name: word(SEVERITIES, severity),
                  value: alerts[severity] ?? 0,
                  color: SEVERITY_COLORS[severity],
                }))}
              />
            )}
          </Answer>
        </Panel>
      </div>
    </Page>
  );
}

function Tile({ href, name, value }: { href: string; name: string; value: number }) {
  return (
    <Link
      href={href}
      className={`bg-surface text-ink hover:bg-raised rounded-lg border border-l-4 px-4 py-3 no-underline! ${
        value > 0 ? "border-line border-l-critical" : "border-line border-l-good"
      }`}
    >
      <span className="block text-3xl font-semibold tabular-nums">{number(value)}</span>
      <span className="text-soft">{name}</span>
    </Link>
  );
}

/** Ce que la passerelle dit d'elle-même. Il lui manque une seule chose, et elle refuse tout. */
export function Gateway({ state }: { state: GatewayState }) {
  const checks = Object.entries(state.checks);
  const missing = checks.filter(([, ok]) => !ok);
  return (
    <section className="border-line bg-surface flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg border px-4 py-3">
      <h2 className="font-semibold">Passerelle MCP</h2>
      {!state.reachable && <Health ok={false}>ne répond pas</Health>}
      {checks.map(([name, ok]) => (
        <Health key={name} ok={ok}>
          {word(GATEWAY_CHECKS, name)}
          {!ok && " : non"}
        </Health>
      ))}
      {missing.some(([name]) => name === "policy") && (
        <p className="w-full">
          Tant qu'une personne n'a pas relu et approuvé les règles d'accès, tout appel d'outil est
          refusé. <Link href="/regles">Relire les règles</Link>
        </p>
      )}
    </section>
  );
}

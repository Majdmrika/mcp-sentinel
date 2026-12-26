import { CircleAlert, CircleCheck } from "lucide-react";
import { useState } from "react";

import { SeverityBadge, StatusBadge } from "../../components/badges";
import { Bars, Columns, type Series } from "../../components/charts/charts";
import { Answer, CARD, Empty, Page, Panel } from "../../components/layout";
import { PeriodChoice } from "../../components/ui/choice";
import { Table } from "../../components/ui/table";
import { cn } from "../../design/cn";
import { Link } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { moment, number } from "../../services/format";
import {
  REASONS,
  SEVERITIES,
  SEVERITY_ORDER,
  word,
} from "../../services/labels";
import type { Activity, Overview, Period, TimelinePoint } from "../../services/types";
import { GatewayState } from "../gateway/GatewayState";

const DECISION_SERIES: Series<TimelinePoint>[] = [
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

export default function OverviewPage() {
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
            <GatewayState state={gateway} />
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
  const Icon = value > 0 ? CircleAlert : CircleCheck;
  return (
    <Link
      href={href}
      className={cn(
        CARD,
        "text-ink hover:border-strong flex flex-col justify-between px-4 py-3.5 no-underline! transition-colors",
      )}
    >
      <span className="text-soft flex items-start justify-between gap-2">
        {name}
        <Icon aria-hidden className={cn("mt-0.5 size-4 shrink-0", value > 0 ? "text-critical" : "text-good")} />
      </span>
      <span className="mt-1 block text-3xl font-semibold tabular-nums">{number(value)}</span>
    </Link>
  );
}

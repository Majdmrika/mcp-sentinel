import { CircleAlert, CircleCheck } from "lucide-react";
import { useState } from "react";

import { PriorityBadge, SeverityBadge, StatusBadge } from "../../components/badges";
import { Bars } from "../../components/charts/charts";
import { AlertsOverTime, DecisionsOverTime } from "../../components/charts/overTime";
import { Answer, CARD, Empty, Page, Panel } from "../../components/layout";
import { PeriodChoice } from "../../components/ui/choice";
import { Table } from "../../components/ui/table";
import { cn } from "../../design/cn";
import { Link } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { moment, number } from "../../services/format";
import {
  REASONS,
  SEVERITIES,
  SEVERITY_COLORS,
  SEVERITY_ORDER,
  word,
} from "../../services/labels";
import type {
  Activity,
  AlertsPoint,
  EventPage,
  Overview,
  Period,
  Usage,
} from "../../services/types";
import { EventRow } from "../events/EventRow";
import { Services } from "./Services";

const SHOWN_EVENTS = 8;
const SHOWN_AGENTS = 6;

export default function OverviewPage() {
  const [period, setPeriod] = useState<Period>("24h");
  const overview = useApi<Overview>(`/overview?period=${period}`, 30);
  return (
    <Page
      title="Vue d'ensemble"
      actions={
        <PeriodChoice value={period} onChange={setPeriod} among={["24h", "7d", "30d"] as const} />
      }
    >
      <Answer of={overview}>
        {({ waiting }) => (
          <section aria-label="À traiter" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Tile
              href="/incidents?assignee=-"
              name="Incidents sans analyste"
              value={waiting.incidents}
            />
            <Tile
              href="/incidents?vue=reponses"
              name="Réponses à approuver"
              value={waiting.responses}
            />
            <Tile href="/regles" name="Actions d'agents en attente" value={waiting.approvals} />
            <Tile href="/regles" name="Outils en quarantaine" value={waiting.quarantines} />
          </section>
        )}
      </Answer>
      <Services unapproved={overview.data?.gateway.checks.policy === false} />

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="min-w-0 lg:col-span-2">
          <Panel
            title="Incidents ouverts, les plus urgents d'abord"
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
                      title: "Priorité",
                      cell: (row) => (
                        <PriorityBadge value={row.priority} chosen={row.priority_chosen} />
                      ),
                    },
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
                    { title: "Suivi par", cell: (row) => row.assignee ?? "personne" },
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

      <Trends period={period} />
      <LastEvents />
    </Page>
  );
}

/** Ce que Splunk a vu pendant la période, à côté des alertes reçues. */
function Trends({ period }: { period: Period }) {
  const activity = useApi<Activity>(`/overview/activity?period=${period}`, 60);
  const alerts = useApi<AlertsPoint[]>(`/alerts/timeline?period=${period}`, 30);
  const usage = useApi<Usage>(`/monitoring/activity?period=${period}`, 60);
  return (
    <>
      <div className="grid gap-5 lg:grid-cols-3">
        <div className="min-w-0 lg:col-span-2">
          <Panel title="Décisions de la passerelle" note="Source : Splunk">
            <Answer of={activity}>
              {({ timeline }) => <DecisionsOverTime period={period} points={timeline} />}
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
          <Panel title="Alertes au fil du temps" note="Rangées à l'heure de leur dernier événement">
            <Answer of={alerts}>
              {(points) => <AlertsOverTime period={period} points={points} />}
            </Answer>
          </Panel>
        </div>
        <Panel
          title="Agents les plus actifs"
          note="Source : Splunk"
          actions={<Link href="/surveillance">Tous les agents</Link>}
          flush
        >
          <Answer of={usage}>
            {({ agents }) => (
              <Table
                label="Agents les plus actifs"
                rows={Object.entries(agents)
                  .toSorted(([, one], [, other]) => other.calls - one.calls)
                  .slice(0, SHOWN_AGENTS)}
                id={([agent]) => agent}
                empty="Aucun agent n'a appelé la passerelle."
                columns={[
                  {
                    title: "Agent",
                    wide: true,
                    cell: ([agent]) => (
                      <Link href={withQuery("/evenements", { agent, period })}>{agent}</Link>
                    ),
                  },
                  { title: "Appels", numeric: true, cell: ([, { calls }]) => number(calls) },
                  { title: "Refusés", numeric: true, cell: ([, { refused }]) => number(refused) },
                  {
                    title: "Risque",
                    numeric: true,
                    cell: ([, { peak_risk }]) => number(peak_risk),
                  },
                ]}
              />
            )}
          </Answer>
        </Panel>
      </div>
    </>
  );
}

function LastEvents() {
  const events = useApi<EventPage>("/events?period=24h", 60);
  return (
    <Panel
      title="Derniers événements"
      note="Source : Splunk, 24 dernières heures"
      actions={<Link href="/evenements">Tous les événements</Link>}
      flush
    >
      <Answer of={events}>
        {({ events: found }) =>
          found.length > 0 ? (
            <ul>
              {found.slice(0, SHOWN_EVENTS).map((event) => (
                <EventRow key={event.event_id} event={event} />
              ))}
            </ul>
          ) : (
            <Empty>Aucun événement depuis 24 heures.</Empty>
          )
        }
      </Answer>
    </Panel>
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

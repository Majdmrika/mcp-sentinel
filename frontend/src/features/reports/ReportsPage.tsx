import { FileDown } from "lucide-react";
import { useState } from "react";

import { SeverityBadge } from "../../components/badges";
import { Bars } from "../../components/charts/charts";
import { Answer, CARD, Empty, Page, Pages, Panel } from "../../components/layout";
import { PeriodChoice } from "../../components/ui/choice";
import { buttonClass } from "../../components/ui/button";
import { Table } from "../../components/ui/table";
import { cn } from "../../design/cn";
import { Link, useFilters } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { duration, moment, number } from "../../services/format";
import { SEVERITIES, SEVERITY_ORDER, VERDICTS, word } from "../../services/labels";
import type { Listed, ListedIncident, Period, Report } from "../../services/types";

const RESPONSES = {
  approved: "approuvées et exécutées",
  refused: "refusées",
  waiting: "sans réponse",
} as const;

export default function ReportsPage() {
  const { values, change } = useFilters(["period"] as const);
  const period = (values.period ?? "7d") as Period;
  const report = useApi<Report>(`/reports?period=${period}`);
  const [wanted, setWanted] = useState(1);
  const list = useApi<Listed<"incidents", ListedIncident>>(`/incidents?state=all&page=${wanted}`);
  return (
    <Page
      title="Rapports"
      intro="Chiffres calculés à l'instant sur les alertes et les incidents enregistrés."
      actions={
        <>
          <PeriodChoice
            value={period}
            onChange={(chosen) => change({ period: chosen })}
            among={["24h", "7d", "30d"] as const}
          />
          <Download href={`/api/reports/alerts.csv?period=${period}`}>Alertes (CSV)</Download>
          <Download href={`/api/reports/incidents.csv?period=${period}`}>Incidents (CSV)</Download>
        </>
      }
    >
      <Answer of={report}>
        {({ alerts, rules, handling }) => (
          <>
            <section aria-label="Délais" className="grid grid-cols-2 gap-3 lg:grid-cols-5">
              <Figure name="incidents ouverts" value={number(handling.opened)} />
              <Figure name="dont clos" value={number(handling.closed)} />
              <Figure
                name="entre l'attaque et l'alerte"
                value={duration(handling.seconds_to_alert)}
              />
              <Figure name="avant la prise en charge" value={duration(handling.seconds_to_take)} />
              <Figure name="avant la clôture" value={duration(handling.seconds_to_close)} />
            </section>
            <p className="text-soft -mt-2 text-xs">
              Les délais sont des médianes : la moitié des cas fait mieux.
            </p>
            <div className="grid gap-5 lg:grid-cols-3">
              <Panel title="Alertes par gravité">
                <Bars
                  label="Alertes par gravité"
                  items={SEVERITY_ORDER.map((severity) => ({
                    key: severity,
                    name: word(SEVERITIES, severity),
                    value: alerts[severity] ?? 0,
                  }))}
                />
              </Panel>
              <Panel title="Verdicts">
                {Object.keys(handling.verdicts).length > 0 ? (
                  <Bars
                    label="Verdicts"
                    items={Object.entries(handling.verdicts).map(([verdict, count]) => ({
                      key: verdict,
                      name: word(VERDICTS, verdict),
                      value: count,
                    }))}
                  />
                ) : (
                  <Empty>Aucun incident clos.</Empty>
                )}
              </Panel>
              <Panel title="Réponses proposées">
                <Bars
                  label="Réponses"
                  items={Object.entries(RESPONSES).map(([decision, name]) => ({
                    key: decision,
                    name,
                    value: handling.responses[decision as keyof typeof RESPONSES] ?? 0,
                  }))}
                />
              </Panel>
            </div>
            <Panel
              title="Alertes par règle"
              flush
              note="« Fausses » : alertes d'un incident clos comme fausse alerte."
            >
              <Table
                label="Alertes par règle"
                rows={rules}
                id={(row) => row.rule_id}
                empty="Aucune alerte sur cette période."
                columns={[
                  {
                    title: "Règle",
                    wide: true,
                    cell: (row) => (
                      <Link href={withQuery("/alertes", { rule: row.rule_id, period })}>
                        {row.rule_id} {row.rule_name}
                      </Link>
                    ),
                  },
                  { title: "Gravité", cell: (row) => <SeverityBadge value={row.severity} /> },
                  {
                    title: "Alertes",
                    numeric: true,
                    sort: (row) => row.alerts,
                    cell: (row) => number(row.alerts),
                  },
                  {
                    title: "Fausses",
                    numeric: true,
                    sort: (row) => row.false_positives,
                    cell: (row) => number(row.false_positives),
                  },
                ]}
              />
            </Panel>
          </>
        )}
      </Answer>
      <Panel
        title="Rapport technique d'un incident"
        flush
        note="Une page à imprimer ou à enregistrer en PDF."
      >
        <Answer of={list}>
          {({ incidents, total, page, page_size }) => (
            <>
            <Table
              label="Incidents"
              rows={incidents}
              id={(row) => row.number}
              empty="Aucun incident."
              columns={[
                {
                  title: "Incident",
                  wide: true,
                  cell: (row) => (
                    <Link href={`/rapports/incident/${row.number}`}>
                      {row.number}. {row.title}
                    </Link>
                  ),
                },
                { title: "Gravité", cell: (row) => <SeverityBadge value={row.severity} /> },
                { title: "Ouvert", cell: (row) => moment(row.opened_at) },
                { title: "Verdict", cell: (row) => word(VERDICTS, row.verdict) },
              ]}
            />
            <Pages page={page} last={Math.ceil(total / page_size)} onChange={setWanted} />
            </>
          )}
        </Answer>
      </Panel>
    </Page>
  );
}

function Download({ href, children }: { href: string; children: string }) {
  return (
    <a
      href={href}
      download
      className={buttonClass()}
    >
      <FileDown aria-hidden />
      {children}
    </a>
  );
}

function Figure({ name, value }: { name: string; value: string }) {
  return (
    <div className={cn(CARD, "px-4 py-3.5")}>
      <p className="text-2xl font-semibold tabular-nums">{value}</p>
      <p className="text-soft">{name}</p>
    </div>
  );
}

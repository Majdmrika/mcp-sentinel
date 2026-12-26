import { SeverityBadge } from "../../components/badges";
import { Answer, Page, Pages, Panel } from "../../components/layout";
import { PeriodChoice } from "../../components/ui/choice";
import { TextFilter } from "../../components/ui/field";
import { Select } from "../../components/ui/select";
import { Table } from "../../components/ui/table";
import { Link, useFilters } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { moment, plural } from "../../services/format";
import { SEVERITIES, SEVERITY_ORDER, word } from "../../services/labels";
import type { AlertDecisions, AlertPage, Period } from "../../services/types";
import { Decided, Follow } from "./parts";

const FILTERS = ["period", "severity", "rule", "agent", "status"] as const;
const PERIODS = ["24h", "7d", "30d", "all"] as const;
const STATUS_CHOICES = [
  ["new", "Incident nouveau"],
  ["in_progress", "Incident en cours"],
  ["closed", "Incident clos"],
  ["none", "Sans incident"],
] as const;

export default function AlertsPage() {
  const { values, page, change } = useFilters(FILTERS);
  const period = (values.period ?? "7d") as Period | "all";
  const list = useApi<AlertPage>(withQuery("/alerts", { ...values, period, page }), 30);
  const shown = list.data?.alerts ?? [];
  const decisions = useApi<AlertDecisions>(
    shown.length > 0
      ? `/alerts/decisions?${new URLSearchParams(shown.map(({ alert_id }) => ["alert", alert_id]))}`
      : null,
  );
  return (
    <Page
      title="Alertes de sécurité"
      intro="Ce que les règles de détection de Splunk ont levé. Une alerte est un signal à vérifier, pas la preuve d'une attaque."
      actions={
        <PeriodChoice value={period} onChange={(chosen) => change({ period: chosen })} among={PERIODS} />
      }
    >
      <section aria-label="Filtres" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Select
          label="Gravité"
          all="Toutes"
          value={values.severity}
          onChange={(severity) => change({ severity })}
          options={SEVERITY_ORDER.map((name) => [name, word(SEVERITIES, name)] as const)}
        />
        <Select
          label="Type de menace"
          all="Tous"
          value={values.rule}
          onChange={(rule) => change({ rule })}
          options={(list.data?.rules ?? []).map(
            ({ rule_id, rule_name }) => [rule_id, `${rule_id} ${rule_name}`] as const,
          )}
        />
        <Select
          label="Statut"
          all="Tous"
          value={values.status}
          onChange={(status) => change({ status })}
          options={STATUS_CHOICES}
        />
        <TextFilter
          label="Agent"
          value={values.agent ?? ""}
          onChange={(agent) => change({ agent })}
        />
      </section>
      <Answer of={list}>
        {({ alerts, total, page: current, page_size }) => (
          <Panel title={plural(total, "alerte")} flush>
            <Table
              label="Alertes"
              rows={alerts}
              id={(row) => row.alert_id}
              empty="Aucune alerte ne correspond à ces filtres."
              columns={[
                {
                  title: "ID",
                  cell: (row) => (
                    <Link href={`/alertes/${row.alert_id}`} className="font-mono text-xs">
                      {row.alert_id.slice(0, 8)}
                    </Link>
                  ),
                },
                { title: "Date", cell: (row) => moment(row.last_seen) },
                { title: "Gravité", cell: (row) => <SeverityBadge value={row.severity} /> },
                {
                  title: "Type de menace",
                  wide: true,
                  cell: (row) => (
                    <>
                      {row.rule_name}
                      <span className="text-soft block text-xs">{row.rule_id}</span>
                    </>
                  ),
                },
                { title: "Agent", cell: (row) => <Stacked values={row.agents} /> },
                { title: "Outil", cell: (row) => <Stacked values={row.tools} /> },
                {
                  title: "Décision",
                  cell: (row) =>
                    decisions.error ? (
                      <span className="text-soft">Splunk indisponible</span>
                    ) : (
                      <Decided counts={decisions.data?.[row.alert_id]} loading={decisions.loading} />
                    ),
                },
                { title: "Statut", cell: (row) => <Follow alert={row} /> },
              ]}
            />
            <Pages
              page={current}
              last={Math.ceil(total / page_size)}
              onChange={(next) => change({ page: String(next) })}
            />
          </Panel>
        )}
      </Answer>
    </Page>
  );
}

/** Deux noms au plus, l'un sous l'autre : la page de l'alerte les donne tous. */
function Stacked({ values }: { values: string[] }) {
  const more = values.length - 2;
  return (
    <>
      {values.slice(0, 2).map((value) => (
        <span key={value} className="block">
          {value}
        </span>
      ))}
      {more > 0 && <span className="text-soft text-xs">et {more} de plus</span>}
      {values.length === 0 && "–"}
    </>
  );
}

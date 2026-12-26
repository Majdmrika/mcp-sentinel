import { useState } from "react";

import { DecisionBadge, SeverityBadge, StatusBadge } from "../components/badges";
import { Gesture } from "../components/Gesture";
import {
  Answer,
  Facts,
  FIELD,
  Field,
  Page,
  Pages,
  Panel,
  PeriodChoice,
  Select,
} from "../components/layout";
import { Table } from "../components/Table";
import { Link, navigate, useFilters } from "../hooks/route";
import { useSession } from "../hooks/session";
import { useApi } from "../hooks/useApi";
import { post, withQuery } from "../services/api";
import { moment, names, number, plural } from "../services/format";
import { ATTACKS, SEVERITIES, SEVERITY_ORDER, word } from "../services/labels";
import type {
  AlertDecisions,
  AlertPage,
  Decision,
  FollowedAlert,
  Period,
} from "../services/types";

const FILTERS = ["period", "severity", "rule", "agent", "status"] as const;
const PERIODS = ["24h", "7d", "30d", "all"] as const;
const STATUS_CHOICES = [
  ["new", "Incident nouveau"],
  ["in_progress", "Incident en cours"],
  ["closed", "Incident clos"],
  ["none", "Sans incident"],
] as const;

export function AlertsPage() {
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
                { title: "Agent", cell: (row) => names(row.agents) },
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

/** Texte cherché à la validation, pas à chaque lettre. */
export function TextFilter({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}) {
  return (
    <Field label={label}>
      <input
        key={value}
        type="search"
        defaultValue={value}
        maxLength={120}
        placeholder={placeholder}
        className={FIELD}
        onBlur={({ target }) => target.value.trim() !== value && onChange(target.value.trim())}
        onKeyDown={({ key, currentTarget }) =>
          key === "Enter" && onChange(currentTarget.value.trim())
        }
      />
    </Field>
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

/** Lues dans Splunk après la page : « pas encore lu » ne doit pas se lire « aucune décision ». */
function Decided({
  counts,
  loading,
}: {
  counts: AlertDecisions[string] | undefined;
  loading: boolean;
}) {
  const known = Object.entries(counts ?? {});
  if (known.length === 0) return <span className="text-soft">{loading ? "lecture…" : "–"}</span>;
  return (
    <span className="flex flex-col">
      {known.map(([decision, count]) => (
        <DecisionBadge key={decision} value={decision as Decision} count={count} />
      ))}
    </span>
  );
}

function Follow({ alert }: { alert: FollowedAlert }) {
  if (alert.incident_number === null || alert.incident_status === null) {
    return <span className="text-soft block w-min whitespace-normal">sans incident</span>;
  }
  return (
    <span className="flex flex-col items-start gap-0.5">
      <StatusBadge value={alert.incident_status} />
      <Link href={`/incidents/${alert.incident_number}`} className="text-xs">
        incident {alert.incident_number}
      </Link>
    </span>
  );
}

export function AlertPageDetail({ id: wanted }: { id: string }) {
  const session = useSession();
  const alert = useApi<FollowedAlert>(`/alerts/${encodeURIComponent(wanted)}`);
  const decisions = useApi<AlertDecisions>(
    alert.data ? `/alerts/decisions?alert=${alert.data.alert_id}` : null,
  );
  const [opened, setOpened] = useState(false);
  return (
    <Page title="Alerte" actions={<Link href="/alertes">Toutes les alertes</Link>}>
      <Answer of={alert}>
        {(row) => (
          <>
            <Panel title={`${row.rule_id} ${row.rule_name}`}>
              <p className="mb-4 text-base">{row.evidence}</p>
              <Facts
                items={{
                  "Gravité": <SeverityBadge value={row.severity} />,
                  "Statut": <Follow alert={row} />,
                  "Décisions": decisions.error ? (
                      decisions.error.message
                    ) : (
                      <Decided counts={decisions.data?.[row.alert_id]} loading={decisions.loading} />
                    ),
                  "Première fois": moment(row.first_seen),
                  "Dernière fois": moment(row.last_seen),
                  "Reçue": moment(row.received_at),
                  "Événements": number(row.event_count),
                  "Agents": row.agents.join(", ") || "–",
                  "Utilisateurs": row.users.join(", ") || "–",
                  "Serveurs MCP": row.servers.join(", ") || "–",
                  "Outils": row.tools.join(", ") || "–",
                  "Ressources": row.resources.join(", ") || "–",
                  "Attaques reconnues": row.attack_types.map((type) => word(ATTACKS, type)).join(", ") || "–",
                  "Techniques MITRE ATLAS": <Techniques ids={row.atlas_techniques} />,
                  "Identifiant": <code className="text-xs">{row.alert_id}</code>,
                }}
              />
              {row.incident_number === null && session.may("analyst") && !opened && (
                <div className="mt-4">
                  <Gesture
                    label="Ouvrir un incident"
                    explain="Les critères n'ont pas retenu cette alerte. Vous pouvez la faire suivre quand même."
                    primary
                    inputs={[{ name: "reason", label: "Pourquoi" }]}
                    submit={({ reason }) =>
                      post<{ number: number }>("/incidents", { alert_key: row.alert_key, reason })
                    }
                    done={(result) => {
                      setOpened(true);
                      navigate(`/incidents/${(result as { number: number }).number}`);
                    }}
                  />
                </div>
              )}
            </Panel>
            <Panel
              title="Sessions concernées"
              note="Ouvre, dans l'explorateur, tout ce que l'agent a fait pendant la session."
            >
              {row.sessions.length === 0 && <p>Aucune session connue.</p>}
              <ul className="grid gap-1 font-mono text-xs sm:grid-cols-2">
                {row.sessions.map((id) => (
                  <li key={id}>
                    <Link href={withQuery("/evenements", { session: id, period: "30d" })}>
                      {id}
                    </Link>
                  </li>
                ))}
              </ul>
            </Panel>
          </>
        )}
      </Answer>
    </Page>
  );
}

export function Techniques({ ids }: { ids: string[] }) {
  if (ids.length === 0) return "–";
  return (
    <span className="flex flex-wrap gap-x-3">
      {ids.map((id) => (
        <Link key={id} href={`/menaces#${id}`}>
          {id}
        </Link>
      ))}
    </span>
  );
}

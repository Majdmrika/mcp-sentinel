import { useState } from "react";

import { PriorityBadge, SeverityBadge, StatusBadge } from "../../components/badges";
import { Answer, Empty, Page, Pages, Panel } from "../../components/layout";
import { Choice } from "../../components/ui/choice";
import { TextFilter } from "../../components/ui/field";
import { Select } from "../../components/ui/select";
import { ordering, Table } from "../../components/ui/table";
import { Link, useFilters } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { moment, number, plural } from "../../services/format";
import { PRIORITIES, SEVERITIES, SEVERITY_ORDER, VERDICTS, word } from "../../services/labels";
import type { Listed, ListedIncident, ListedResponse } from "../../services/types";
import { Response } from "./Response";

const VIEWS = [
  ["ouverts", "Ouverts"],
  ["clos", "Clos"],
  ["reponses", "Réponses à approuver"],
  ["traitees", "Réponses traitées"],
] as const;
type View = (typeof VIEWS)[number][0];

const FILTERS = ["severity", "priority", "assignee", "text", "sort", "order"] as const;
/** Nom que le serveur donne aux incidents que personne ne suit. */
const NOBODY = "-";

export default function IncidentsPage() {
  const { values, change } = useFilters(["vue"] as const);
  const view = VIEWS.find(([name]) => name === values.vue)?.[0] ?? "ouverts";
  return (
    <Page
      title="Incidents"
      intro="Une alerte grave ouvre un incident. Une personne le prend en charge, l'étudie et le clôt."
      actions={
        <Choice<View>
          label="Vue"
          options={VIEWS}
          value={view}
          onChange={(vue) => change({ vue })}
        />
      }
    >
      {view === "ouverts" || view === "clos" ? (
        <IncidentList key={view} closed={view === "clos"} />
      ) : (
        <ResponseList key={view} done={view === "traitees"} />
      )}
    </Page>
  );
}

function IncidentList({ closed }: { closed: boolean }) {
  const { values, page: wanted, change } = useFilters(FILTERS);
  const people = useApi<string[]>("/people");
  const list = useApi<Listed<"incidents", ListedIncident>>(
    withQuery("/incidents", { ...values, state: closed ? "closed" : "open", page: wanted }),
    30,
  );
  return (
    <>
      <section aria-label="Filtres" className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Select
          label="Priorité"
          all="Toutes"
          value={values.priority}
          onChange={(priority) => change({ priority })}
          options={Object.entries(PRIORITIES)}
        />
        <Select
          label="Gravité"
          all="Toutes"
          value={values.severity}
          onChange={(severity) => change({ severity })}
          options={SEVERITY_ORDER.map((name) => [name, word(SEVERITIES, name)] as const)}
        />
        <Select
          label="Suivi par"
          all="Tous"
          value={values.assignee}
          onChange={(assignee) => change({ assignee })}
          options={[
            [NOBODY, "personne"],
            ...(people.data ?? []).map((name) => [name, name] as const),
          ]}
        />
        <TextFilter
          label="Texte"
          value={values.text ?? ""}
          onChange={(text) => change({ text })}
          placeholder="titre, agent ou numéro"
        />
      </section>
      <Answer of={list}>
        {({ incidents, total, page, page_size }) => (
          <Panel title={plural(total, closed ? "incident clos" : "incident ouvert", closed ? "incidents clos" : "incidents ouverts")} flush>
            <Table
              label="Incidents"
              rows={incidents}
              id={(row) => row.number}
              empty={nothing(closed, values)}
              {...ordering(values, change, closed ? undefined : "priority")}
              columns={[
                {
                  title: "Priorité",
                  by: "priority",
                  cell: (row) => <PriorityBadge value={row.priority} chosen={row.priority_chosen} />,
                },
                {
                  title: "Incident",
                  by: "number",
                  wide: true,
                  cell: (row) => (
                    <Link href={`/incidents/${row.number}`}>
                      {row.number}. {row.title}
                    </Link>
                  ),
                },
                {
                  title: "Gravité",
                  by: "severity",
                  cell: (row) => <SeverityBadge value={row.severity} />,
                },
                {
                  title: "Statut",
                  ...(!closed && { by: "status" }),
                  cell: (row) => <StatusBadge value={row.status} />,
                },
                { title: "Suivi par", by: "assignee", cell: (row) => row.assignee ?? "personne" },
                { title: "Alertes", numeric: true, by: "alerts", cell: (row) => number(row.alerts) },
                { title: "Ouvert", cell: (row) => moment(row.opened_at) },
                closed
                  ? { title: "Verdict", cell: (row) => word(VERDICTS, row.verdict) }
                  : {
                      title: "Dernière alerte",
                      by: "last_alert_at",
                      cell: (row) => moment(row.last_alert_at),
                    },
              ]}
            />
            <Pages
              page={page}
              last={Math.ceil(total / page_size)}
              onChange={(next) => change({ page: String(next) })}
            />
          </Panel>
        )}
      </Answer>
    </>
  );
}

function nothing(closed: boolean, values: Partial<Record<(typeof FILTERS)[number], string>>) {
  if (values.severity || values.priority || values.assignee || values.text) {
    return "Aucun incident ne correspond à ces filtres.";
  }
  return closed ? "Aucun incident clos." : "Aucun incident ouvert.";
}

function ResponseList({ done }: { done: boolean }) {
  const [wanted, setWanted] = useState(1);
  const list = useApi<Listed<"responses", ListedResponse>>(
    withQuery("/responses", { done: String(done), page: String(wanted) }),
    30,
  );
  return (
    <Answer of={list}>
      {({ responses, total, page, page_size }) => (
        <>
          {total === 0 && (
            <Empty>{done ? "Aucune réponse traitée." : "Aucune réponse n'attend un accord."}</Empty>
          )}
          {responses.map((response) => (
            <Response
              key={response.number}
              response={response}
              incident={{ number: response.incident_number, title: response.title }}
              done={list.reload}
            />
          ))}
          <Pages page={page} last={Math.ceil(total / page_size)} onChange={setWanted} />
        </>
      )}
    </Answer>
  );
}

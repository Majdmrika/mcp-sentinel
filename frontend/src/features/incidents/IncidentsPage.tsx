import { useState } from "react";

import { SeverityBadge, StatusBadge } from "../../components/badges";
import { Answer, Empty, Page, Pages, Panel } from "../../components/layout";
import { Choice } from "../../components/ui/choice";
import { Table } from "../../components/ui/table";
import { Link, useFilters } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { moment, number, plural } from "../../services/format";
import { VERDICTS, word } from "../../services/labels";
import type { Listed, ListedIncident, ListedResponse } from "../../services/types";
import { Response } from "./Response";

const VIEWS = [
  ["ouverts", "Ouverts"],
  ["clos", "Clos"],
  ["reponses", "Réponses à approuver"],
  ["traitees", "Réponses traitées"],
] as const;
type View = (typeof VIEWS)[number][0];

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
  const [wanted, setWanted] = useState(1);
  const list = useApi<Listed<"incidents", ListedIncident>>(
    withQuery("/incidents", { state: closed ? "closed" : "open", page: String(wanted) }),
    30,
  );
  return (
    <Answer of={list}>
      {({ incidents, total, page, page_size }) => (
        <Panel title={plural(total, closed ? "incident clos" : "incident ouvert", closed ? "incidents clos" : "incidents ouverts")} flush>
          <Table
            label="Incidents"
            rows={incidents}
            id={(row) => row.number}
            empty={closed ? "Aucun incident clos." : "Aucun incident ouvert."}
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
              { title: "Suivi par", cell: (row) => row.assignee ?? "personne" },
              { title: "Alertes", numeric: true, cell: (row) => number(row.alerts) },
              { title: "Ouvert", cell: (row) => moment(row.opened_at) },
              closed
                ? { title: "Verdict", cell: (row) => word(VERDICTS, row.verdict) }
                : { title: "Dernière alerte", cell: (row) => moment(row.last_alert_at) },
            ]}
          />
          <Pages page={page} last={Math.ceil(total / page_size)} onChange={setWanted} />
        </Panel>
      )}
    </Answer>
  );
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

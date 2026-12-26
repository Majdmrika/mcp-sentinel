import { useState } from "react";

import { SeverityBadge, StatusBadge } from "../components/badges";
import { Gesture } from "../components/Gesture";
import { Answer, Choice, Empty, Facts, Page, Pages, Panel } from "../components/layout";
import { Table } from "../components/Table";
import { Link, useFilters } from "../hooks/route";
import { useSession } from "../hooks/session";
import { useApi } from "../hooks/useApi";
import { post, withQuery } from "../services/api";
import { moment, names, number, plural } from "../services/format";
import { ENTRY_ACTIONS, RESPONSES, subject, VERDICTS, word } from "../services/labels";
import type {
  IncidentFile,
  Listed,
  ListedIncident,
  ListedResponse,
  ResponseAction,
} from "../services/types";
import { Techniques } from "./Alerts";

const VIEWS = [
  ["ouverts", "Ouverts"],
  ["clos", "Clos"],
  ["reponses", "Réponses à approuver"],
  ["traitees", "Réponses traitées"],
] as const;
type View = (typeof VIEWS)[number][0];

export function IncidentsPage() {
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
  const [outcome, setOutcome] = useState<string>();
  return (
    <Answer of={list}>
      {({ responses, total, page, page_size }) => (
        <>
          {outcome && <output>{outcome}</output>}
          {total === 0 && (
            <Empty>{done ? "Aucune réponse traitée." : "Aucune réponse n'attend un accord."}</Empty>
          )}
          {responses.map((response) => (
            <Response
              key={response.number}
              response={response}
              incident={{ number: response.incident_number, title: response.title }}
              done={(text) => {
                setOutcome(text);
                list.reload();
              }}
            />
          ))}
          <Pages page={page} last={Math.ceil(total / page_size)} onChange={setWanted} />
        </>
      )}
    </Answer>
  );
}

/** Une réponse préparée par l'automatisation. Elle n'est exécutée que si une personne l'approuve. */
function Response({
  response,
  incident,
  waiting = response.decision === null,
  done,
}: {
  response: ResponseAction;
  incident?: { number: number; title: string };
  waiting?: boolean;
  done: (outcome: string) => void;
}) {
  const session = useSession();
  return (
    <section
      aria-label={`Réponse ${response.number}`}
      className="border-line bg-surface flex flex-col gap-3 rounded-lg border p-4"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="font-semibold">
          {response.number}. {word(RESPONSES, response.kind)} : {response.target}
        </h3>
        {incident && (
          <Link href={`/incidents/${incident.number}`}>
            Incident {incident.number}, {incident.title}
          </Link>
        )}
      </div>
      <p>{response.reason}</p>
      {response.decision ? (
        <Facts
          items={{
            [response.decision === "approved" ? "Approuvée par" : "Refusée par"]: `${response.decided_by ?? "–"}, ${moment(response.decided_at)}`,
            "Motif": response.decision_reason ?? "–",
            "Résultat": response.outcome ?? "rien n'a été exécuté",
          }}
        />
      ) : (
        <>
          <p className="text-soft">
            Proposée le {moment(response.proposed_at)}. Rien n'est exécuté sans accord.
          </p>
          {waiting && session.may("analyst") && (
            <div className="flex flex-wrap gap-2">
              <Gesture
                label="Approuver"
                explain={`Tous les jetons de ${response.target} seront révoqués aussitôt. Un jeton révoqué ne peut pas être remis en service : il faudra en créer un autre.`}
                confirm="Révoquer les jetons"
                danger
                primary
                submit={({ reason }) =>
                  post<{ outcome: string }>(`/responses/${response.number}/approve`, { reason })
                }
                done={(result) =>
                  done(
                    `Réponse ${response.number} exécutée : ${(result as { outcome: string }).outcome}.`,
                  )
                }
              />
              <Gesture
                label="Refuser"
                explain="La proposition est abandonnée. Rien n'est exécuté."
                submit={({ reason }) => post(`/responses/${response.number}/refuse`, { reason })}
                done={() => done(`Réponse ${response.number} refusée.`)}
              />
            </div>
          )}
        </>
      )}
    </section>
  );
}

export function IncidentPage({ number: wanted }: { number: string }) {
  const session = useSession();
  const file = useApi<IncidentFile>(`/incidents/${encodeURIComponent(wanted)}`, 30);
  const [outcome, setOutcome] = useState<string>();
  function done(text: string) {
    setOutcome(text);
    file.reload();
  }
  return (
    <Page title={`Incident ${wanted}`} actions={<Link href="/incidents">Tous les incidents</Link>}>
      {outcome && <output>{outcome}</output>}
      <Answer of={file}>
        {({ incident, alerts, entries, responses, related }) => {
          const path = `/incidents/${incident.number}`;
          const open = incident.status !== "closed";
          return (
            <>
              <Panel
                title={incident.title}
                actions={<Link href={`/rapports/incident/${incident.number}`}>Rapport à imprimer</Link>}
              >
                <Facts
                  items={{
                    "Gravité": <SeverityBadge value={incident.severity} />,
                    "Statut": <StatusBadge value={incident.status} />,
                    "Suivi par": incident.assignee ?? "personne",
                    "Sujet": subject(incident.subject),
                    "Ouvert": `${moment(incident.opened_at)}, par ${incident.opened_by}`,
                    "Dernière alerte": moment(incident.last_alert_at),
                    "Procédure à suivre": incident.playbook ? (
                        <code className="text-xs">
                          incident_response/playbooks/{incident.playbook}.md
                        </code>
                      ) : (
                        "aucune"
                      ),
                    ...(!open && {
                      Clos: `${moment(incident.closed_at)}, par ${incident.closed_by}`,
                      Verdict: word(VERDICTS, incident.verdict),
                      Conclusion: incident.summary,
                    }),
                  }}
                />
                {session.may("analyst") && (
                  <div className="mt-4 flex flex-wrap gap-2">
                    {open && incident.assignee !== session.name && (
                      <Gesture
                        label="Prendre en charge"
                        explain="Votre nom sera inscrit comme celui de l'analyste qui suit cet incident."
                        primary
                        inputs={[]}
                        submit={() => post(`${path}/take`)}
                        done={() => done("Vous suivez cet incident.")}
                      />
                    )}
                    {open && (
                      <Gesture
                        label="Ajouter une note"
                        explain="Une note ne peut plus être modifiée. Un secret recopié par mégarde est masqué."
                        inputs={[{ name: "text", label: "Observation" }]}
                        submit={({ text }) => post(`${path}/notes`, { text })}
                        done={() => done("Note ajoutée.")}
                      />
                    )}
                    {open ? (
                      <Gesture
                        label="Clore"
                        explain="La conclusion et le verdict entrent dans les statistiques."
                        confirm="Clore l'incident"
                        inputs={[
                          {
                            name: "verdict",
                            label: "Verdict",
                            kind: "select",
                            options: Object.entries(VERDICTS),
                          },
                          { name: "summary", label: "Conclusion" },
                        ]}
                        submit={({ verdict, summary }) =>
                          post(`${path}/close`, { verdict, summary })
                        }
                        done={() => done("Incident clos.")}
                      />
                    ) : (
                      <Gesture
                        label="Rouvrir"
                        explain="L'incident revient dans la liste des incidents ouverts."
                        inputs={[{ name: "reason", label: "Motif" }]}
                        submit={({ reason }) => post(`${path}/reopen`, { reason })}
                        done={() => done("Incident rouvert.")}
                      />
                    )}
                  </div>
                )}
              </Panel>
              {responses.map((response) => (
                <Response key={response.number} response={response} waiting={open} done={done} />
              ))}
              <Panel title={plural(alerts.length, "alerte")} flush>
                <Table
                  label="Alertes de l'incident"
                  rows={alerts}
                  id={(row) => row.alert_id}
                  empty="Aucune alerte."
                  columns={[
                    {
                      title: "Alerte",
                      wide: true,
                      cell: (row) => (
                        <>
                          <Link href={`/alertes/${row.alert_id}`}>
                            {row.rule_id} {row.rule_name}
                          </Link>
                          <span className="text-soft block">{row.evidence}</span>
                        </>
                      ),
                    },
                    { title: "Gravité", cell: (row) => <SeverityBadge value={row.severity} /> },
                    { title: "Dernière fois", cell: (row) => moment(row.last_seen) },
                    { title: "Ressources", cell: (row) => names(row.resources) },
                    { title: "Techniques", cell: (row) => <Techniques ids={row.atlas_techniques} /> },
                  ]}
                />
              </Panel>
              <Panel
                title="Journal"
                note="Rien n'y est modifié ni effacé, pas même par la console."
                actions={
                  incident.subject.startsWith("agent:") && (
                    <Link
                      href={withQuery("/evenements", {
                        agent: incident.subject.slice(6),
                        period: "7d",
                      })}
                    >
                      Événements de cet agent
                    </Link>
                  )
                }
              >
                <Entries entries={entries} />
              </Panel>
              {related.length > 0 && (
                <Panel
                  title="Incidents plus anciens à rapprocher"
                  note="Même sujet ou même ressource. Un rapprochement n'est pas une preuve."
                >
                  <ul className="flex flex-col gap-1.5">
                    {related.map((other) => (
                      <li key={other.number}>
                        <Link href={`/incidents/${other.number}`}>
                          {other.number}. {other.title}
                        </Link>{" "}
                        <span className="text-soft">
                          {[
                            other.same_subject && "même sujet",
                            other.same_resource && "même ressource",
                            other.verdict && word(VERDICTS, other.verdict),
                          ]
                            .filter(Boolean)
                            .join(", ")}
                        </span>
                      </li>
                    ))}
                  </ul>
                </Panel>
              )}
            </>
          );
        }}
      </Answer>
    </Page>
  );
}

export function Entries({ entries }: { entries: IncidentFile["entries"] }) {
  return (
    <ol className="border-line ml-1 flex flex-col gap-4 border-l pl-5">
      {entries.map((entry) => (
        <li key={entry.revision} className="relative print:break-inside-avoid">
          <span
            aria-hidden
            className="bg-strong border-surface absolute top-1 -left-[1.6rem] size-2.5 rounded-full border-2"
          />
          <p className="text-soft text-xs">
            {moment(entry.recorded_at)}, {entry.author}
          </p>
          <p className="font-medium">{word(ENTRY_ACTIONS, entry.action)}</p>
          <p className="break-words whitespace-pre-line">{entry.text}</p>
        </li>
      ))}
    </ol>
  );
}

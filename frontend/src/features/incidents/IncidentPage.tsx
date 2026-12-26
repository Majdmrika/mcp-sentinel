import { PriorityBadge, SeverityBadge, StatusBadge } from "../../components/badges";
import { Gesture } from "../../components/Gesture";
import { Answer, Facts, Page, Panel } from "../../components/layout";
import { Table } from "../../components/ui/table";
import { notify } from "../../components/ui/toast";
import { Link } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { useApi } from "../../hooks/useApi";
import { post, withQuery } from "../../services/api";
import { moment, names, plural } from "../../services/format";
import { PRIORITIES, SEVERITY_ORDER, subject, VERDICTS, word } from "../../services/labels";
import type { IncidentFile } from "../../services/types";
import { Techniques } from "../alerts/parts";
import { LastEntries } from "./Entries";
import { Origin } from "./Origin";
import { Response } from "./Response";

const RANKS: readonly string[] = SEVERITY_ORDER;

export default function IncidentPage({ wanted }: { wanted: string }) {
  const session = useSession();
  const people = useApi<string[]>(session.may("analyst") ? "/people" : null);
  const file = useApi<IncidentFile>(`/incidents/${encodeURIComponent(wanted)}`, 30);
  function done(text: string) {
    notify(text);
    file.reload();
  }
  return (
    <Page title={`Incident ${wanted}`} actions={<Link href="/incidents">Tous les incidents</Link>}>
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
                    "Priorité": (
                      <PriorityBadge value={incident.priority} chosen={incident.priority_chosen} />
                    ),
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
                        label="Confier à quelqu'un"
                        explain="L'incident passe en cours, au nom de cette personne. Le journal garde qui l'a confié."
                        confirm="Confier l'incident"
                        inputs={[
                          {
                            name: "assignee",
                            label: "Analyste",
                            kind: "select",
                            options: (people.data ?? [])
                              .filter((name) => name !== incident.assignee)
                              .map((name) => [name, name] as const),
                          },
                        ]}
                        submit={({ assignee }) => post(`${path}/assign`, { assignee })}
                        done={() => done("Incident confié.")}
                      />
                    )}
                    {open && (
                      <Gesture
                        label="Changer la priorité"
                        explain="Votre choix remplace la priorité tirée de la gravité, même si une alerte plus grave arrive ensuite."
                        confirm="Choisir cette priorité"
                        inputs={[
                          {
                            name: "priority",
                            label: "Priorité",
                            kind: "select",
                            options: Object.entries(PRIORITIES),
                          },
                        ]}
                        submit={({ priority }) => post(`${path}/priority`, { priority })}
                        done={() => done("Priorité choisie.")}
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
                <Response key={response.number} response={response} waiting={open} done={file.reload} />
              ))}
              <Panel title={plural(alerts.length, "alerte")} flush>
                <Table
                  label="Alertes de l'incident"
                  rows={alerts.toReversed()}
                  first={10}
                  id={(row) => row.alert_id}
                  empty="Aucune alerte."
                  columns={[
                    {
                      title: "Alerte",
                      wide: true,
                      sort: (row) => row.rule_id,
                      cell: (row) => (
                        <>
                          <Link href={`/alertes/${row.alert_id}`}>
                            {row.rule_id} {row.rule_name}
                          </Link>
                          <span className="text-soft block">{row.evidence}</span>
                        </>
                      ),
                    },
                    {
                      title: "Gravité",
                      sort: (row) => RANKS.indexOf(row.severity),
                      cell: (row) => <SeverityBadge value={row.severity} />,
                    },
                    {
                      title: "Dernière fois",
                      sort: (row) => Date.parse(row.last_seen),
                      cell: (row) => moment(row.last_seen),
                    },
                    { title: "Ressources", cell: (row) => names(row.resources) },
                    { title: "Techniques", cell: (row) => <Techniques ids={row.atlas_techniques} /> },
                  ]}
                />
              </Panel>
              <Origin incident={incident.number} />
              <Panel
                title="Journal"
                note="Le dernier geste d'abord. Rien n'y est modifié ni effacé, pas même par la console."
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
                <LastEntries entries={entries} />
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

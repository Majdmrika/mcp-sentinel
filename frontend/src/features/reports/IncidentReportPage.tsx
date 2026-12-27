import { Printer } from "lucide-react";

import { SeverityBadge } from "../../components/badges";
import { Answer, CARD, Facts, Page, Panel } from "../../components/layout";
import { Button, buttonClass } from "../../components/ui/button";
import { cn } from "../../design/cn";
import { Link } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { useApi } from "../../hooks/useApi";
import { moment, number } from "../../services/format";
import { ATTACKS, RESPONSES, STATUSES, subject, VERDICTS, word } from "../../services/labels";
import type { IncidentFile, Threats } from "../../services/types";
import { Entries } from "../incidents/Entries";

/** Rapport technique d'un incident, sur une page à imprimer. */
export default function IncidentReportPage({ wanted }: { wanted: string }) {
  const session = useSession();
  const file = useApi<IncidentFile>(`/incidents/${encodeURIComponent(wanted)}`);
  const threats = useApi<Threats>("/threats?period=all");
  return (
    <Page
      title={`Rapport technique, incident ${wanted}`}
      actions={
        <>
          <Link href={`/incidents/${wanted}`} className={buttonClass()}>Retour à l'incident</Link>
          <Button kind="primary" onClick={() => window.print()}>
            <Printer aria-hidden />
            Imprimer ou enregistrer en PDF
          </Button>
        </>
      }
    >
      <Answer of={file}>
        {({ incident, alerts, entries, responses }) => {
          const all = (values: (alert: IncidentFile["alerts"][number]) => string[]) =>
            [...new Set(alerts.flatMap(values))].toSorted().join(", ") || "–";
          const techniques = [...new Set(alerts.flatMap((alert) => alert.atlas_techniques))];
          const starts = alerts.map((alert) => alert.first_seen).toSorted();
          const ends = alerts.map((alert) => alert.last_seen).toSorted();
          return (
            <>
              <p className={cn(CARD, "px-4 py-3")}>
                Établi le {moment(new Date().toISOString())} par {session.name}. Laboratoire MCP
                Sentinel : les agents, les personnes et les documents cités sont fictifs.
              </p>
              <Panel title={incident.title}>
                <Facts
                  items={{
                    "Gravité": <SeverityBadge value={incident.severity} />,
                    "Statut": word(STATUSES, incident.status),
                    "Verdict": word(VERDICTS, incident.verdict),
                    "Conclusion": incident.summary ?? "l'incident n'est pas clos",
                    "Suivi par": incident.assignee ?? "personne",
                    "Activité observée": `du ${moment(starts[0])} au ${moment(ends.at(-1))}`,
                    "Incident ouvert": moment(incident.opened_at),
                    "Incident clos": moment(incident.closed_at),
                  }}
                />
              </Panel>
              <Panel title="Périmètre">
                <Facts
                  items={{
                    "Sujet": subject(incident.subject),
                    "Agents": all((alert) => alert.agents),
                    "Utilisateurs": all((alert) => alert.users),
                    "Serveurs MCP": all((alert) => alert.servers),
                    "Outils": all((alert) => alert.tools),
                    "Ressources": all((alert) => alert.resources),
                    "Attaques reconnues": all((alert) => alert.attack_types.map((type) => word(ATTACKS, type))),
                  }}
                />
              </Panel>
              <Panel long title={`Alertes (${number(alerts.length)})`}>
                <ul className="flex flex-col gap-3">
                  {alerts.map((alert) => (
                    <li key={alert.alert_id} className="print:break-inside-avoid">
                      <p className="font-medium">
                        {alert.rule_id} {alert.rule_name}
                      </p>
                      <p>{alert.evidence}</p>
                      <p className="text-soft text-xs">
                        Du {moment(alert.first_seen)} au {moment(alert.last_seen)},{" "}
                        {number(alert.event_count)} événements. Identifiant {alert.alert_id}
                      </p>
                    </li>
                  ))}
                </ul>
              </Panel>
              <Panel
                title="Techniques MITRE ATLAS"
                note="Contexte publié. Il ne prouve pas une compromission."
              >
                <ul className="flex flex-col gap-1.5">
                  {techniques.map((id) => {
                    const known = threats.data?.techniques.find(
                      ({ technique_id }) => technique_id === id,
                    );
                    return (
                      <li key={id}>
                        {id}{" "}
                        <span lang="en">{known?.context.technique_name ?? "(nom inconnu)"}</span>
                      </li>
                    );
                  })}
                  {techniques.length === 0 && <li>Aucune.</li>}
                </ul>
              </Panel>
              <Panel title="Réponses">
                {responses.length === 0 && <p>Aucune réponse n'a été proposée.</p>}
                {responses.map((response) => (
                  <p key={response.number} className="mt-1">
                    {response.number}. {word(RESPONSES, response.kind)}, {response.target} :{" "}
                    {response.decision === null
                      ? "attend un accord"
                      : `${response.decision === "approved" ? "approuvée" : "refusée"} par ${response.decided_by}, ${response.outcome ?? "rien n'a été exécuté"}`}
                    .
                  </p>
                ))}
              </Panel>
              <Panel long title="Chronologie">
                <Entries entries={entries} />
              </Panel>
            </>
          );
        }}
      </Answer>
    </Page>
  );
}

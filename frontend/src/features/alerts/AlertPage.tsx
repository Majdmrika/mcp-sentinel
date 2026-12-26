import { SeverityBadge } from "../../components/badges";
import { Gesture } from "../../components/Gesture";
import { Answer, Facts, Page, Panel } from "../../components/layout";
import { Link, navigate } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { useApi } from "../../hooks/useApi";
import { post, withQuery } from "../../services/api";
import { moment, number } from "../../services/format";
import { ATTACKS, word } from "../../services/labels";
import type { AlertDecisions, FollowedAlert } from "../../services/types";
import { Decided, Follow, Techniques } from "./parts";

export default function AlertPage({ wanted }: { wanted: string }) {
  const session = useSession();
  const alert = useApi<FollowedAlert>(`/alerts/${encodeURIComponent(wanted)}`);
  const decisions = useApi<AlertDecisions>(
    alert.data ? `/alerts/decisions?alert=${alert.data.alert_id}` : null,
  );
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
              {row.incident_number === null && session.may("analyst") && (
                <div className="mt-4">
                  <Gesture
                    label="Ouvrir un incident"
                    explain="Les critères n'ont pas retenu cette alerte. Vous pouvez la faire suivre quand même."
                    primary
                    inputs={[{ name: "reason", label: "Pourquoi" }]}
                    submit={({ reason }) =>
                      post<{ number: number }>("/incidents", { alert_key: row.alert_key, reason })
                    }
                    done={(result) =>
                      navigate(`/incidents/${(result as { number: number }).number}`)
                    }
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

import { Answer, Panel } from "../../components/layout";
import { Link } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { plural } from "../../services/format";
import type { Calls, IncidentFile } from "../../services/types";
import { AlertsTable } from "../investigation/AlertsTable";
import { CallsPanel } from "../investigation/CallsPanel";
import { ChronologyPanel, LinksPanel } from "../investigation/panels";

/** Ce qui s'est passé : les alertes, et les appels des sessions qu'elles désignent. */
export function Trail({
  incident,
  alerts,
  entries,
}: Pick<IncidentFile, "incident" | "alerts" | "entries">) {
  const calls = useApi<Calls>(`/incidents/${incident.number}/calls`, 60);
  const agent = incident.subject.startsWith("agent:") ? incident.subject.slice(6) : undefined;
  return (
    <>
      <ChronologyPanel
        alerts={alerts}
        entries={entries}
        found={calls.data}
        actions={
          agent && (
            <Link href={withQuery("/enquete", { agent, period: "7d" })}>Enquêter sur cet agent</Link>
          )
        }
      />
      <Panel title={plural(alerts.length, "alerte")} flush>
        <AlertsTable
          label="Alertes de l'incident"
          alerts={alerts.toReversed()}
          empty="Aucune alerte."
        />
      </Panel>
      <Answer of={calls}>
        {(found) => (
          <>
            <LinksPanel found={found} />
            <CallsPanel
              found={found}
              label="Appels à l'origine de l'incident"
              empty="Aucun appel d'outil derrière ces alertes : elles portent sur autre chose, comme un jeton refusé ou une règle modifiée."
            />
          </>
        )}
      </Answer>
    </>
  );
}

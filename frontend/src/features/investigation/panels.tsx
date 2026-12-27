import { lazy, Suspense, type ReactNode } from "react";

import type { Column } from "../../components/charts/arrange";
import { Flows } from "../../components/charts/Flows";
import { Failure } from "../../components/Failure";
import { Empty, Loading, Panel } from "../../components/layout";
import { withQuery } from "../../services/api";
import { number } from "../../services/format";
import type { Alert, Calls, IncidentEntry } from "../../services/types";

// La bibliothèque de dessin n'est demandée que par une page qui a quelque chose à dessiner.
const Chronology = lazy(() => import("../../components/charts/Chronology"));

/** Les alertes viennent de la base : elles se dessinent même si Splunk ne répond pas. */
export function ChronologyPanel({
  alerts,
  entries,
  found,
  actions,
}: {
  alerts: readonly Alert[];
  entries?: readonly IncidentEntry[];
  found: Calls | undefined;
  actions?: ReactNode;
}) {
  const calls = found?.calls ?? NONE;
  if (alerts.length + calls.length + (entries?.length ?? 0) === 0) return null;
  return (
    <div className="print:hidden">
      <Panel
        title="Chronologie"
        actions={actions}
        note={
          <>
            Choisir une alerte ou un appel ouvre son détail.
            {found &&
              found.total > found.limit &&
              ` Seuls les ${number(found.limit)} appels les plus récents sont placés, sur ${number(found.total)}.`}
          </>
        }
      >
        <Failure
          instead={
            <Empty>
              Le dessin n'a pas pu s'afficher. Les tableaux qui suivent donnent les mêmes faits.
            </Empty>
          }
        >
          <Suspense fallback={<Loading />}>
            <Chronology alerts={alerts} calls={calls} {...(entries && { entries })} />
          </Suspense>
        </Failure>
      </Panel>
    </div>
  );
}
const NONE: Calls["calls"] = [];

const FILTERS: Record<Column, string> = { agent_id: "agent", tool_name: "tool", resource: "text" };

export function LinksPanel({
  found: { links, links_total },
  period = "7d",
}: {
  found: Calls;
  period?: string;
}) {
  if (links.length === 0) return null;
  return (
    <Panel
      title="Qui a demandé quoi"
      note={
        <>
          Tous les appels, comptés par Splunk. L'épaisseur d'un ruban est leur nombre.
          {links_total > links.length &&
            ` Seuls les ${number(links.length)} liens les plus fréquents sont montrés, sur ${number(links_total)}.`}
        </>
      }
    >
      <Flows
        links={links}
        explore={(column, name) =>
          // Une ressource se cherche dans le texte des événements : l'enquête ne la filtre pas.
          withQuery(column === "resource" ? "/evenements" : "/enquete", {
            [FILTERS[column]]: name,
            period,
          })
        }
      />
    </Panel>
  );
}

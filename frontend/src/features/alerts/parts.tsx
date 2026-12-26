import { DecisionBadge, StatusBadge } from "../../components/badges";
import { Link } from "../../hooks/route";
import type { AlertDecisions, Decision, FollowedAlert } from "../../services/types";

/** Lues dans Splunk après la page : « pas encore lu » ne doit pas se lire « aucune décision ». */
export function Decided({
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

export function Follow({ alert }: { alert: FollowedAlert }) {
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

export function Techniques({ ids }: { ids: string[] }) {
  if (ids.length === 0) return "–";
  return (
    <span className="flex flex-wrap gap-x-3">
      {ids.map((id) => (
        <Link key={id} href={`/menaces#${id}`} className="min-h-6">
          {id}
        </Link>
      ))}
    </span>
  );
}

import { DecisionBadge } from "../../components/badges";
import { Panel } from "../../components/layout";
import { Table } from "../../components/ui/table";
import { Link } from "../../hooks/route";
import { withQuery } from "../../services/api";
import { moment, number, plural } from "../../services/format";
import { REASONS, word } from "../../services/labels";
import type { Calls } from "../../services/types";

/** Ce que les agents ont demandé, et ce que la passerelle a répondu. */
export function CallsPanel({
  found: { calls, total, limit },
  label,
  empty,
}: {
  found: Calls;
  label: string;
  empty: string;
}) {
  return (
    <Panel
      title={plural(total, "appel d'outil", "appels d'outils")}
      note={
        <>
          Relus dans Splunk, le dernier d'abord.
          {total > limit && ` Seuls les ${number(limit)} plus récents sont montrés.`}
        </>
      }
      flush
      long
    >
      <Table
        label={label}
        rows={calls.toReversed()}
        first={10}
        id={(row) => row.event_id}
        empty={empty}
        columns={[
          {
            title: "Date",
            sort: (row) => Date.parse(row.timestamp),
            cell: (row) => moment(row.timestamp),
          },
          {
            title: "Agent",
            sort: (row) => row.agent_id,
            cell: (row) => (
              <>
                {row.agent_id ?? "–"}
                {row.user_id && (
                  <span className="text-soft block text-xs">pour {row.user_id}</span>
                )}
              </>
            ),
          },
          {
            title: "Outil",
            wide: true,
            sort: (row) => row.tool_name,
            cell: (row) => (
              <>
                {row.tool_name ?? "–"}
                {row.resource && (
                  <span className="text-soft block text-xs break-all">{row.resource}</span>
                )}
              </>
            ),
          },
          {
            title: "Décision",
            sort: (row) => row.decision,
            cell: (row) => (
              <>
                {row.decision ? <DecisionBadge value={row.decision} /> : "–"}
                <span className="text-soft block text-xs">{word(REASONS, row.reason)}</span>
              </>
            ),
          },
          {
            title: "Risque",
            numeric: true,
            sort: (row) => row.risk_score,
            cell: (row) => (row.risk_score === undefined ? "–" : number(row.risk_score)),
          },
          {
            title: "Session",
            cell: (row) =>
              row.session_id ? (
                <Link
                  href={withQuery("/enquete", { session: row.session_id, period: "30d" })}
                  className="font-mono text-xs"
                >
                  {row.session_id.slice(0, 8)}
                </Link>
              ) : (
                "–"
              ),
          },
        ]}
      />
    </Panel>
  );
}

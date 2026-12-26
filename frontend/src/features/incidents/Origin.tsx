import { DecisionBadge } from "../../components/badges";
import { Answer, Panel } from "../../components/layout";
import { Table } from "../../components/ui/table";
import { Link } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { moment, number, plural } from "../../services/format";
import { REASONS, word } from "../../services/labels";
import type { Calls } from "../../services/types";

/** Ce que les agents ont demandé dans les sessions en cause, avant, pendant et après l'alerte. */
export function Origin({ incident }: { incident: number }) {
  const calls = useApi<Calls>(`/incidents/${incident}/calls`, 60);
  const { total = 0, limit = 0 } = calls.data ?? {};
  return (
    <Panel
      title={calls.data ? plural(total, "appel d'outil", "appels d'outils") : "Appels d'outils"}
      note={
        <>
          Sessions à l'origine des alertes, relues dans Splunk.
          {total > limit && ` Seuls les ${number(limit)} plus récents sont montrés.`}
        </>
      }
      flush
      long
    >
      <Answer of={calls}>
        {({ calls: found }) => (
          <Table
            label="Appels à l'origine de l'incident"
            rows={found.toReversed()}
            first={10}
            id={(row) => row.event_id}
            empty="Aucun appel d'outil derrière ces alertes : elles portent sur autre chose, comme un jeton refusé ou une règle modifiée."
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
                      href={withQuery("/evenements", { session: row.session_id, period: "30d" })}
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
        )}
      </Answer>
    </Panel>
  );
}

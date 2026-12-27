import { SeverityBadge } from "../../components/badges";
import { Table } from "../../components/ui/table";
import { Link } from "../../hooks/route";
import { moment, names } from "../../services/format";
import { SEVERITY_ORDER } from "../../services/labels";
import type { Alert } from "../../services/types";
import { Techniques } from "../alerts/parts";

const RANKS: readonly string[] = SEVERITY_ORDER;

/** Alertes d'une enquête, la dernière d'abord. */
export function AlertsTable<Row extends Alert>({
  label,
  alerts,
  empty,
}: {
  label: string;
  alerts: readonly Row[];
  empty: string;
}) {
  return (
    <Table
      label={label}
      rows={alerts}
      first={10}
      id={(row) => row.alert_id}
      empty={empty}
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
          { title: "Ressources", wide: true, cell: (row) => names(row.resources) },
          { title: "Techniques", cell: (row) => <Techniques ids={row.atlas_techniques} /> },
        ]}
    />
  );
}

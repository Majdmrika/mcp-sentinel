import { Check } from "lucide-react";

import { Panel } from "../../components/layout";
import { Table } from "../../components/ui/table";
import { names } from "../../services/format";
import { OPERATIONS, word } from "../../services/labels";
import type { Policies } from "../../services/types";

type Rights = Policies["rights"];

/** Agents en lignes, outils en colonnes : une case vide est un refus. */
export function Matrix({ rights, tools }: { rights: Rights; tools: readonly string[] }) {
  return (
    <Panel
      title="Qui peut utiliser quoi"
      note="Une case vide est un refus."
      flush
    >
      <Table
        label="Agents et outils"
        rows={Object.entries(rights.agents)}
        id={([agent]) => agent}
        empty="Aucun agent déclaré."
        columns={[
          { title: "Agent", sort: ([agent]) => agent, cell: ([agent]) => agent },
          { title: "Rôle", sort: ([, { role }]) => role, cell: ([, { role }]) => role },
          ...tools.map((tool) => ({
            title: tool,
            cell: ([, { role }]: [string, Rights["agents"][string]]) => (
              <Cell permissions={rights.roles[role]?.permissions.filter((one) => one.tool === tool)} />
            ),
          })),
        ]}
      />
    </Panel>
  );
}

function Cell({
  permissions = [],
}: {
  permissions: Rights["roles"][string]["permissions"] | undefined;
}) {
  if (permissions.length === 0) return <span className="sr-only">refusé</span>;
  const resources = permissions.flatMap((permission) => permission.resources);
  return (
    <span className="inline-flex items-start gap-1.5" title={resources.join("\n") || undefined}>
      <Check aria-hidden className="text-allow mt-0.5 size-3.5 shrink-0" strokeWidth={2.5} />
      <span>
        {permissions.map(({ operation }) => word(OPERATIONS, operation)).join(", ")}
        {resources.length > 0 && (
          <span className="text-soft block text-xs">{names(resources)}</span>
        )}
      </span>
    </span>
  );
}

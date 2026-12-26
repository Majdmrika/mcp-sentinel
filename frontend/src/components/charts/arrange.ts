import type { Decision, Flow } from "../../services/types";

/** Colonnes du graphe, dans l'ordre d'une demande. */
export const COLUMNS = ["agent_id", "tool_name", "resource"] as const;
export type Column = (typeof COLUMNS)[number];

/** Au-delà, les noms les moins fréquents partagent une seule case. */
export const MAX_NODES = 12;
const NODE = 24;
const GAP = 10;
const DRAWN = 260;

export type Node = {
  column: Column;
  /** ``null`` : la demande ne dit rien, par exemple une recherche sans document visé. */
  name: string | null;
  /** Noms réunis dans cette case, s'il y en a plusieurs. */
  others: number;
  calls: number;
  refused: number;
  top: number;
  height: number;
};

export type Ribbon = {
  key: string;
  decision: Decision | null;
  /** Une case par colonne : sert à suivre un même flux d'un bout à l'autre. */
  path: readonly [Node, Node, Node];
  /** Hauteur du ruban à la sortie et à l'entrée de chaque case traversée. */
  starts: readonly [number, number, number];
  thickness: number;
};

const ORDER: readonly (Decision | null)[] = ["deny", "require_approval", "allow", null];

/**
 * Place chaque agent, outil et ressource, et les rubans qui les relient. L'épaisseur d'un ruban est
 * le nombre d'appels ; sous un point et demi, il ne se verrait plus.
 */
export function arrange(flows: readonly Flow[]): {
  columns: readonly Node[][];
  ribbons: Ribbon[];
  height: number;
} {
  const total = flows.reduce((sum, { calls }) => sum + calls, 0);
  const thick = ({ calls }: Flow) => Math.max(1.5, (calls / total) * DRAWN);
  const placed = COLUMNS.map((column) => {
    const sums = new Map<string | null, number>();
    for (const flow of flows) sums.set(flow[column], (sums.get(flow[column]) ?? 0) + flow.calls);
    const names = [...sums.keys()].toSorted((one, other) => (sums.get(other) ?? 0) - (sums.get(one) ?? 0));
    const kept = names.length > MAX_NODES ? names.slice(0, MAX_NODES - 1) : names;
    const nodes = new Map<string | null, Node>();
    const all: Node[] = [];
    const add = (name: string | null, others: number) => {
      const node = { column, name, others, calls: 0, refused: 0, top: 0, height: 0 };
      all.push(node);
      return node;
    };
    for (const name of kept) nodes.set(name, add(name, 0));
    if (kept.length < names.length) {
      const rest = add(null, names.length - kept.length);
      for (const name of names.slice(kept.length)) nodes.set(name, rest);
    }
    for (const flow of flows) {
      const node = nodes.get(flow[column]);
      if (!node) continue;
      node.calls += flow.calls;
      node.refused += flow.decision === "deny" ? flow.calls : 0;
      node.height += thick(flow);
    }
    let top = 0;
    for (const node of all) {
      node.top = top;
      node.height = Math.max(NODE, node.height);
      top += node.height + GAP;
    }
    return { all, nodes, height: Math.max(0, top - GAP) };
  });
  const height = Math.max(...placed.map((column) => column.height));
  for (const column of placed) {
    for (const node of column.all) node.top += (height - column.height) / 2;
  }

  const pathOf = (flow: Flow) =>
    COLUMNS.map((column, index) => placed[index]?.nodes.get(flow[column])) as [Node, Node, Node];
  const used = new Map<Node, number>();
  const ribbons = flows
    .map((flow) => ({ flow, path: pathOf(flow) }))
    // Même ordre partout : les refus en haut de chaque case, puis selon la place des voisins.
    .toSorted(
      (one, other) =>
        ORDER.indexOf(one.flow.decision) - ORDER.indexOf(other.flow.decision) ||
        one.path[0].top - other.path[0].top ||
        one.path[1].top - other.path[1].top ||
        one.path[2].top - other.path[2].top,
    )
    .map(({ flow, path }) => {
      const thickness = thick(flow);
      const starts = path.map((node) => {
        const start = used.get(node) ?? 0;
        used.set(node, start + thickness);
        return node.top + start;
      }) as [number, number, number];
      const { agent_id, tool_name, resource, decision } = flow;
      return {
        key: JSON.stringify([agent_id, tool_name, resource, decision]),
        decision,
        path,
        starts,
        thickness,
      };
    });
  return { columns: placed.map(({ all }) => all), ribbons, height };
}

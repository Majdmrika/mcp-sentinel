import { useMemo, useState } from "react";

import { cn } from "../../design/cn";
import { Link } from "../../hooks/route";
import { number, plural } from "../../services/format";
import { DECISIONS, word } from "../../services/labels";
import type { Decision, Flow } from "../../services/types";
import { Numbers } from "./charts";
import { arrange, COLUMNS, type Column, type Node, type Ribbon } from "./arrange";

const TITLES: Record<Column, string> = {
  agent_id: "Agent",
  tool_name: "Outil",
  resource: "Ressource",
};
const NONE: Record<Column, string> = {
  agent_id: "agent non indiqué",
  tool_name: "outil non indiqué",
  resource: "sans ressource visée",
};
const FILLS: Record<Decision, string> = {
  allow: "fill-allow",
  require_approval: "fill-approval",
  deny: "fill-deny",
};
const SHOWN: readonly (readonly [Decision, string])[] = [
  ["deny", "bg-deny"],
  ["require_approval", "bg-approval"],
  ["allow", "bg-allow"],
];

function naming({ column, name, others }: Node) {
  return others > 0 ? `${number(others)} autres` : (name ?? NONE[column]);
}

/**
 * Qui a demandé quoi, avec quel outil. Choisir une case suit ses rubans d'un bout à l'autre. Les
 * mêmes chiffres existent en tableau, juste en dessous.
 */
export function Flows({
  links,
  explore,
}: {
  links: readonly Flow[];
  /** Où aller pour en savoir plus sur un nom. */
  explore: (column: Column, name: string) => string;
}) {
  const { columns, ribbons, height } = useMemo(() => arrange(links), [links]);
  const [chosen, setChosen] = useState<string>();
  const [hovered, setHovered] = useState<string>();
  const identity = ({ column, name, others }: Node) => JSON.stringify([column, name, others > 0]);
  const nodes = columns.flat();
  const followed = nodes.find((node) => identity(node) === (hovered ?? chosen));
  const picked = nodes.find((node) => identity(node) === chosen);
  return (
    <figure aria-label="Qui a demandé quoi" className="m-0">
      <figcaption className="text-soft mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {SHOWN.map(([decision, color]) => (
          <span key={decision} className="inline-flex items-center gap-1.5">
            <span aria-hidden className={cn("size-2.5 rounded-sm", color)} />
            {word(DECISIONS, decision)}
          </span>
        ))}
      </figcaption>
      <div className="overflow-x-auto pb-1">
        <div className="grid min-w-2xl grid-cols-[minmax(8rem,1fr)_minmax(4rem,1.2fr)_minmax(8rem,1fr)_minmax(4rem,1.2fr)_minmax(10rem,1.3fr)]">
          {columns.map((column, index) => [
            index > 0 && (
              <Ribbons key={`rubans-${index}`} {...{ ribbons, height, followed }} from={index - 1} />
            ),
            <div key={index}>
              <p className="text-soft mb-1.5 text-xs">
                {TITLES[COLUMNS[index] ?? "agent_id"]}
              </p>
              {/* Position calculée : posée par le script, jamais écrite dans la page. */}
              <div className="relative" style={{ height }}>
                {column.map((node) => {
                  const key = identity(node);
                  return (
                    <button
                      key={key}
                      type="button"
                      aria-pressed={key === chosen}
                      title={naming(node)}
                      onClick={() => setChosen(key === chosen ? undefined : key)}
                      onMouseEnter={() => setHovered(key)}
                      onMouseLeave={() => setHovered(undefined)}
                      className="border-line bg-raised hover:border-strong aria-pressed:border-accent absolute inset-x-0 flex items-center justify-between gap-2 rounded-md border px-2 text-left text-xs transition-colors"
                      style={{ top: node.top, height: node.height }}
                    >
                      <span
                        className={cn(
                          "min-w-0 truncate",
                          (node.name === null || node.others > 0) && "text-soft",
                        )}
                      >
                        {naming(node)}
                      </span>
                      <span className="text-soft tabular-nums">
                        {number(node.calls)}
                        <span className="sr-only"> appels</span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>,
          ])}
        </div>
      </div>
      <p aria-live="polite" className="text-soft mt-3 min-h-5">
        {picked ? (
          <>
            <span className="text-ink">{naming(picked)}</span> : {plural(picked.calls, "appel")},{" "}
            {plural(picked.refused, "refusé")}.{" "}
            {picked.name !== null && (
              <Link href={explore(picked.column, picked.name)} className="underline">
                En savoir plus
              </Link>
            )}
          </>
        ) : (
          "Choisir un nom suit ses appels d'un bout à l'autre."
        )}
      </p>
      <Numbers>
        <table className="w-full text-xs">
          <thead className="text-soft">
            <tr>
              {["Agent", "Outil", "Ressource", "Décision"].map((title) => (
                <th key={title} className="py-1 pr-3">
                  {title}
                </th>
              ))}
              <th className="py-1 pl-3 text-right">Appels</th>
              <th className="py-1 pl-3 text-right">Sessions</th>
            </tr>
          </thead>
          <tbody>
            {links.map(({ agent_id, tool_name, resource, decision, calls, sessions }) => (
              <tr
                key={JSON.stringify([agent_id, tool_name, resource, decision])}
                className="border-line border-t"
              >
                <td className="py-1 pr-3">{agent_id ?? "–"}</td>
                <td className="py-1 pr-3">{tool_name ?? "–"}</td>
                <td className="py-1 pr-3 break-all">{resource ?? "–"}</td>
                <td className="py-1 pr-3">{word(DECISIONS, decision)}</td>
                <td className="py-1 pl-3 text-right tabular-nums">{number(calls)}</td>
                <td className="py-1 pl-3 text-right tabular-nums">{number(sessions)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Numbers>
    </figure>
  );
}

/** Rubans entre une colonne et la suivante. L'image s'étire en largeur, jamais en hauteur. */
function Ribbons({
  ribbons,
  height,
  followed,
  from,
}: {
  ribbons: readonly Ribbon[];
  height: number;
  followed: Node | undefined;
  from: number;
}) {
  return (
    <svg
      aria-hidden
      viewBox={`0 0 100 ${height}`}
      preserveAspectRatio="none"
      height={height}
      className="mt-5.5 block w-full"
    >
      {ribbons.map(({ key, decision, path, starts, thickness }) => {
        const [left, right] = [starts[from] ?? 0, starts[from + 1] ?? 0];
        const [low, end] = [left + thickness, right + thickness];
        return (
          <path
            key={key}
            d={`M0 ${left}C50 ${left} 50 ${right} 100 ${right}V${end}C50 ${end} 50 ${low} 0 ${low}Z`}
            className={cn(
              "transition-opacity",
              decision ? FILLS[decision] : "fill-low",
              followed === undefined
                ? "opacity-45"
                : path.includes(followed)
                  ? "opacity-80"
                  : "opacity-8",
            )}
          />
        );
      })}
    </svg>
  );
}

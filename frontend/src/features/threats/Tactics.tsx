import { Panel } from "../../components/layout";
import { cn } from "../../design/cn";
import { number, plural } from "../../services/format";
import type { Threats } from "../../services/types";

/** Les tactiques d'ATLAS dans l'ordre d'une attaque, celles qui n'ont pas été vues comprises. */
export function Tactics({ tactics }: Pick<Threats, "tactics">) {
  const top = Math.max(1, ...tactics.map(({ alerts }) => alerts));
  const seen = tactics.filter(({ alerts }) => alerts > 0).length;
  return (
    <Panel
      title="Répartition par tactique"
      note={`${plural(seen, "tactique vue", "tactiques vues")} sur ${tactics.length}, dans l'ordre de la matrice MITRE ATLAS. Une technique peut servir plusieurs tactiques : leur somme dépasse le nombre d'alertes.`}
    >
      <ol className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4 2xl:grid-cols-8">
        {tactics.map(({ name, known, techniques, alerts }) => (
          <li
            key={name}
            className={cn(
              "border-line flex min-w-0 flex-col rounded-lg border p-3",
              alerts === 0 && "border-dashed",
            )}
          >
            <h3 lang="en" className={cn("font-medium", alerts === 0 && "text-soft")}>
              {name}
            </h3>
            <p className={cn("mt-1 mb-2", alerts === 0 && "text-soft")}>
              <span className="text-lg font-semibold tabular-nums">{number(alerts)}</span>{" "}
              <span className="text-soft text-xs">{alerts > 1 ? "alertes" : "alerte"}</span>
            </p>
            <div aria-hidden className="bg-raised mt-auto h-1.5 rounded-full">
              <div
                className="bg-accent h-full rounded-full"
                style={{ width: `${(alerts / top) * 100}%` }}
              />
            </div>
            <p className="text-soft mt-2 text-xs">
              {plural(techniques.length, "technique vue", "techniques vues")} sur {known}
            </p>
            {techniques.length > 0 && (
              <p className="mt-1 flex flex-wrap gap-x-2 text-xs">
                {techniques.map((id) => (
                  <a key={id} href={`#${id}`} className="min-h-6">
                    {id}
                  </a>
                ))}
              </p>
            )}
          </li>
        ))}
      </ol>
    </Panel>
  );
}

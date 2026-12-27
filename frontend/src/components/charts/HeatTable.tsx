import type { ReactNode } from "react";

import { number } from "../../services/format";

/** Un vrai tableau, dont chaque case est plus colorée quand le nombre est plus grand. */
export function HeatTable({
  label,
  corner,
  times,
  rows,
  tick,
  detail,
}: {
  label: string;
  /** Ce que nomme la première colonne. */
  corner: string;
  times: readonly string[];
  rows: readonly { key: string; name: ReactNode; counts: readonly number[] }[];
  tick: (time: string) => string;
  detail: (time: string) => string;
}) {
  const top = Math.max(1, ...rows.flatMap(({ counts }) => counts));
  const every = Math.max(1, Math.ceil(times.length / 8));
  return (
    <table aria-label={label} className="w-full border-separate border-spacing-0.5 px-3 pb-3 text-xs">
      <thead className="text-soft">
        <tr>
          <th scope="col" className="pr-3 pb-1">
            {corner}
          </th>
          {times.map((time, index) => (
            <th key={time} scope="col" className="relative h-5 min-w-6 p-0 align-top font-normal">
              <span className="sr-only">{detail(time)}</span>
              {index % every === 0 && (
                <span aria-hidden className="absolute left-0 whitespace-nowrap">
                  {tick(time)}
                </span>
              )}
            </th>
          ))}
          <th scope="col" className="pb-1 pl-3 text-right">
            Total
          </th>
        </tr>
      </thead>
      <tbody>
        {rows.map(({ key, name, counts }) => (
          <tr key={key}>
            <th scope="row" className="pr-3 font-normal whitespace-nowrap">
              {name}
            </th>
            {counts.map((count, index) => (
              <td
                key={times[index]}
                className="bg-raised/50 h-7 rounded-sm p-0 text-center tabular-nums"
                title={`${detail(times[index] ?? "")} : ${number(count)}`}
                style={
                  count > 0
                    ? {
                        // Le texte reste lisible jusqu'à la case la plus foncée.
                        backgroundColor: `color-mix(in srgb, var(--accent) ${Math.round(
                          12 + (count / top) * 43,
                        )}%, var(--surface))`,
                      }
                    : undefined
                }
              >
                {count > 0 ? number(count) : <span className="sr-only">0</span>}
              </td>
            ))}
            <td className="pl-3 text-right font-medium tabular-nums">
              {number(counts.reduce((sum, count) => sum + count, 0))}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

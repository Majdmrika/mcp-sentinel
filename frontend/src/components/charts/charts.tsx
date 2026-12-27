import { useState, type ReactNode } from "react";

import { number } from "../../services/format";

export type Series<Point> = { name: string; color: string; value: (point: Point) => number };

/** Graduation ronde juste au-dessus du maximum : 1, 2 ou 5 fois une puissance de dix. */
export function ceiling(maximum: number): number {
  if (maximum <= 4) return 4;
  const power = 10 ** Math.floor(Math.log10(maximum));
  return ([1, 2, 5, 10].find((step) => step * power >= maximum) ?? 10) * power;
}

/**
 * Colonnes empilées au fil du temps. Les mêmes chiffres existent en tableau, juste en dessous,
 * pour qui ne voit pas les couleurs ou ne se sert pas d'une souris.
 */
export function Columns<Point extends { time: string }>({
  label,
  points,
  series,
  tick,
  detail,
}: {
  label: string;
  points: readonly Point[];
  series: readonly Series<Point>[];
  /** Date courte, sous l'axe. */
  tick: (time: string) => string;
  /** Date complète, dans l'infobulle et le tableau. */
  detail: (time: string) => string;
}) {
  const [hovered, setHovered] = useState<number>();
  const totals = points.map((point) => series.reduce((sum, { value }) => sum + value(point), 0));
  const top = ceiling(Math.max(0, ...totals));
  const every = Math.max(1, Math.ceil(points.length / 7));
  const shown = hovered === undefined ? undefined : points[hovered];
  return (
    <figure aria-label={label} className="m-0">
      {series.length > 1 && (
        <figcaption className="text-soft mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs">
          {series.map(({ name, color }) => (
            <span key={name} className="inline-flex items-center gap-1.5">
              <span aria-hidden className={`size-2.5 rounded-sm ${color}`} />
              {name}
            </span>
          ))}
        </figcaption>
      )}
      <div className="flex gap-2">
        <div
          aria-hidden
          className="text-soft flex h-44 flex-col justify-between text-right text-xs tabular-nums"
        >
          {[top, top / 2, 0].map((value) => (
            <span key={value} className="-translate-y-2 last:translate-y-2">
              {number(value)}
            </span>
          ))}
        </div>
        <div aria-hidden className="relative min-w-0 flex-1">
          <div className="relative h-44">
            <div className="absolute inset-0 flex flex-col justify-between">
              <span className="border-line border-t" />
              <span className="border-line border-t" />
              <span className="border-strong border-t" />
            </div>
            <div className="absolute inset-0 flex" onMouseLeave={() => setHovered(undefined)}>
              {points.map((point, index) => (
                <div
                  key={point.time}
                  data-testid="colonne"
                  onMouseEnter={() => setHovered(index)}
                  className={`flex h-full flex-1 flex-col-reverse items-center gap-0.5 ${
                    hovered === index ? "bg-raised/60" : ""
                  }`}
                >
                  {series.map(({ name, color, value }) => {
                    const height = (value(point) / top) * 100;
                    return height > 0 ? (
                      <span
                        key={name}
                        className={`min-h-0.5 w-3/5 max-w-6 shrink-0 last:rounded-t ${color}`}
                        style={{ height: `${height}%` }}
                      />
                    ) : null;
                  })}
                </div>
              ))}
            </div>
            {shown && hovered !== undefined && (
              <div
                className="border-line bg-surface pointer-events-none absolute top-0 z-10 rounded-md border px-3 py-2 text-xs whitespace-nowrap shadow-lg"
                style={
                  hovered < points.length / 2
                    ? { left: `${((hovered + 1) / points.length) * 100}%` }
                    : { right: `${(1 - hovered / points.length) * 100}%` }
                }
              >
                <p className="mb-1 font-medium">{detail(shown.time)}</p>
                {series.map(({ name, color, value }) => (
                  <p key={name} className="flex items-center gap-1.5">
                    <span aria-hidden className={`size-2 rounded-sm ${color}`} />
                    {name}
                    <span className="ml-auto pl-3 tabular-nums">{number(value(shown))}</span>
                  </p>
                ))}
              </div>
            )}
          </div>
          <div className="text-soft mt-1.5 flex text-xs">
            {points.map((point, index) => (
              <span key={point.time} className="flex-1 overflow-visible whitespace-nowrap">
                {index % every === 0 && tick(point.time)}
              </span>
            ))}
          </div>
        </div>
      </div>
      <Numbers>
        <table className="w-full text-xs">
          <thead className="text-soft">
            <tr>
              <th className="py-1 pr-3">Date</th>
              {series.map(({ name }) => (
                <th key={name} className="py-1 pl-3 text-right">
                  {name}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {points
              .filter((_, index) => (totals[index] ?? 0) > 0)
              .map((point) => (
                <tr key={point.time} className="border-line border-t">
                  <td className="py-1 pr-3">{detail(point.time)}</td>
                  {series.map(({ name, value }) => (
                    <td key={name} className="py-1 pl-3 text-right tabular-nums">
                      {number(value(point))}
                    </td>
                  ))}
                </tr>
              ))}
          </tbody>
        </table>
      </Numbers>
    </figure>
  );
}

/** Les chiffres d'un dessin, pour qui ne le voit pas ou veut les copier. */
export function Numbers({ children }: { children: ReactNode }) {
  return (
    <details className="mt-3 print:hidden">
      <summary className="text-soft cursor-pointer py-1 text-xs">Voir les chiffres</summary>
      <div className="mt-2 max-h-56 overflow-auto">{children}</div>
    </details>
  );
}

/** Barres horizontales : une grandeur par nom, valeur écrite au bout. */
export function Bars({
  label,
  items,
}: {
  label: string;
  items: readonly { name: ReactNode; key: string; value: number; color?: string }[];
}) {
  const top = Math.max(1, ...items.map(({ value }) => value));
  return (
    <ul aria-label={label} className="flex flex-col gap-2">
      {items.map(({ name, key, value, color = "bg-accent" }) => (
        <li key={key}>
          <div className="mb-1 flex justify-between gap-3">
            <span className="min-w-0 truncate">{name}</span>
            <span className="tabular-nums">{number(value)}</span>
          </div>
          <div aria-hidden className="bg-raised h-1.5 rounded-full">
            <div
              className={`h-full rounded-full ${color}`}
              style={{ width: `${(value / top) * 100}%` }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}

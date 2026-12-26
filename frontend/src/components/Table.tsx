import type { ReactNode } from "react";

import { Empty } from "./layout";

export type Column<Row> = {
  title: string;
  cell: (row: Row) => ReactNode;
  /** Aligné à droite, chiffres de même largeur. */
  numeric?: boolean;
  /** Seule cette colonne passe à la ligne. */
  wide?: boolean;
};

export function Table<Row>({
  label,
  columns,
  rows,
  id,
  empty,
}: {
  label: string;
  columns: readonly Column<Row>[];
  rows: readonly Row[];
  id: (row: Row) => string | number;
  empty: ReactNode;
}) {
  if (rows.length === 0) return <Empty>{empty}</Empty>;
  return (
    <table aria-label={label} className="w-full border-collapse">
      <thead>
        <tr className="border-line text-soft border-b text-xs">
          {columns.map(({ title, numeric }) => (
            <th
              key={title}
              scope="col"
              className={`px-2.5 py-2 whitespace-nowrap first:pl-4 last:pr-4 ${numeric ? "text-right" : ""}`}
            >
              {title}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={id(row)} className="border-line hover:bg-raised border-b last:border-0">
            {columns.map(({ title, cell, numeric, wide }) => (
              <td
                key={title}
                className={`px-2.5 py-2 align-top first:pl-4 last:pr-4 ${
                  numeric ? "text-right tabular-nums" : ""
                } ${wide ? "min-w-44" : "whitespace-nowrap"}`}
              >
                {cell(row)}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

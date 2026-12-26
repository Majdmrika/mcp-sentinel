import {
  createSortedRowModel,
  rowSortingFeature,
  tableFeatures,
  useTable,
  type ColumnDef,
  type RowData,
  type SortFn,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import type { ReactNode } from "react";

import { cn } from "../../design/cn";
import { Empty } from "../layout";

type Sortable = string | number | null | undefined;

export type Column<Row extends RowData> = {
  title: string;
  cell: (row: Row) => ReactNode;
  /** Aligné à droite, chiffres de même largeur. */
  numeric?: boolean;
  /** Seule cette colonne passe à la ligne. */
  wide?: boolean;
  /**
   * Valeur à trier. À donner seulement si le tableau contient toutes ses lignes : trier une page
   * parmi d'autres ferait croire à un classement qui n'existe pas.
   */
  sort?: (row: Row) => Sortable;
};

const features = tableFeatures({ rowSortingFeature, sortedRowModel: createSortedRowModel() });

const inFrench = new Intl.Collator("fr", { numeric: true, sensitivity: "base" });

function compare<Row extends RowData>(
  ...[one, other, column]: Parameters<SortFn<typeof features, Row>>
) {
  const [a, b] = [one.getValue<Sortable>(column), other.getValue<Sortable>(column)];
  if (typeof a === "number" && typeof b === "number") return a - b;
  return inFrench.compare(String(a), String(b));
}

export function Table<Row extends RowData>({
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
  const table = useTable({
    features,
    data: rows,
    getRowId: (row) => String(id(row)),
    enableMultiSort: false,
    columns: columns.map(
      ({ title, sort, numeric }): ColumnDef<typeof features, Row> => ({
        id: title,
        // Sans valeur, une ligne reste en bas dans les deux sens.
        accessorFn: (row) => sort?.(row) ?? undefined,
        enableSorting: sort !== undefined,
        sortFn: compare,
        sortUndefined: "last",
        sortDescFirst: numeric === true,
      }),
    ),
  });
  if (rows.length === 0) return <Empty>{empty}</Empty>;
  return (
    <table aria-label={label} className="w-full border-collapse">
      <thead>
        <tr className="border-line text-soft border-b text-xs">
          {columns.map(({ title, numeric }) => {
            const column = table.getColumn(title);
            const order = column?.getIsSorted() ?? false;
            const Arrow = order === "asc" ? ArrowUp : order === "desc" ? ArrowDown : ChevronsUpDown;
            return (
              <th
                key={title}
                scope="col"
                aria-sort={
                  order === "asc" ? "ascending" : order === "desc" ? "descending" : undefined
                }
                className={cn("px-2.5 py-2 whitespace-nowrap first:pl-4 last:pr-4", numeric && "text-right")}
              >
                {column?.getCanSort() ? (
                  <button
                    type="button"
                    onClick={column.getToggleSortingHandler()}
                    className={cn(
                      "hover:text-ink inline-flex items-center gap-1 font-medium transition-colors",
                      order && "text-ink",
                    )}
                  >
                    {title}
                    <Arrow aria-hidden className={cn("size-3", !order && "opacity-50")} />
                  </button>
                ) : (
                  title
                )}
              </th>
            );
          })}
        </tr>
      </thead>
      <tbody>
        {table.getRowModel().rows.map(({ id: key, original }) => (
          <tr key={key} className="border-line hover:bg-raised/60 border-b transition-colors last:border-0">
            {columns.map(({ title, cell, numeric, wide }) => (
              <td
                key={title}
                className={cn(
                  "px-2.5 py-2.5 align-top first:pl-4 last:pr-4",
                  numeric && "text-right tabular-nums",
                  wide ? "min-w-44" : "whitespace-nowrap",
                )}
              >
                {cell(original)}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

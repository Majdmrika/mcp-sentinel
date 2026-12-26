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
import { useState, type ReactNode } from "react";

import { cn } from "../../design/cn";
import { number } from "../../services/format";
import { Empty } from "../layout";
import { Button } from "./button";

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
  /** Nom du tri que fait le serveur, pour une liste découpée en pages. */
  by?: string;
};

/** Tri demandé au serveur. */
export type Order = { by: string; descending: boolean };

/** Tri gardé dans l'adresse. ``usual`` : celui que le serveur applique sans qu'on le demande. */
export function ordering(
  values: { sort?: string; order?: string },
  change: (changes: { sort: string; order: string }) => void,
  usual?: string,
) {
  const by = values.sort ?? usual;
  return {
    ...(by && { order: { by, descending: values.order !== "asc" } }),
    onOrder: (wanted: Order) =>
      change({ sort: wanted.by, order: wanted.descending ? "desc" : "asc" }),
  };
}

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
  order,
  onOrder,
  first,
}: {
  label: string;
  columns: readonly Column<Row>[];
  rows: readonly Row[];
  id: (row: Row) => string | number;
  empty: ReactNode;
  order?: Order;
  onOrder?: (order: Order) => void;
  /** Lignes montrées d'abord. Un bouton montre les autres : elles sont déjà là. */
  first?: number;
}) {
  const [whole, setWhole] = useState(false);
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
  const all = table.getRowModel().rows;
  const shown = whole || first === undefined ? all : all.slice(0, first);
  return (
    <>
      <table aria-label={label} className="w-full border-collapse">
        <thead>
          <tr className="border-line text-soft border-b text-xs">
            {columns.map(({ title, numeric, by }) => {
              const column = table.getColumn(title);
              const remote = by !== undefined && onOrder !== undefined;
              const sorted = remote
                ? order?.by === by && (order.descending ? "desc" : "asc")
                : (column?.getIsSorted() ?? false);
              const toggle = remote
                ? () => onOrder({ by, descending: sorted !== "desc" })
                : column?.getToggleSortingHandler();
              const Arrow =
                sorted === "asc" ? ArrowUp : sorted === "desc" ? ArrowDown : ChevronsUpDown;
              return (
                <th
                  key={title}
                  scope="col"
                  aria-sort={
                    sorted === "asc" ? "ascending" : sorted === "desc" ? "descending" : undefined
                  }
                  className={cn("px-2.5 py-2 whitespace-nowrap first:pl-4 last:pr-4", numeric && "text-right")}
                >
                  {remote || column?.getCanSort() ? (
                    <button
                      type="button"
                      onClick={toggle}
                      className={cn(
                        "hover:text-ink inline-flex items-center gap-1 font-medium transition-colors",
                        sorted && "text-ink",
                      )}
                    >
                      {title}
                      <Arrow aria-hidden className={cn("size-3", !sorted && "opacity-50")} />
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
          {shown.map(({ id: key, original }) => (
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
      {shown.length < all.length && (
        <p className="border-line border-t p-3 text-center print:hidden">
          <Button kind="quiet" onClick={() => setWhole(true)}>
            Montrer les {number(all.length)} lignes
          </Button>
        </p>
      )}
    </>
  );
}

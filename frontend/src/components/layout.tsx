import { ChevronLeft, ChevronRight, CircleAlert, RefreshCw } from "lucide-react";
import { useEffect, type ReactNode } from "react";

import { cn } from "../design/cn";
import type { ApiError } from "../services/api";
import { Button } from "./ui/button";

export function Page({
  title,
  intro,
  actions,
  children,
}: {
  title: string;
  intro?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  // Aussi le nom que le navigateur propose pour un rapport enregistré en PDF.
  useEffect(() => {
    document.title = `${title} - MCP Sentinel`;
  }, [title]);
  return (
    <main className="animate-appear mx-auto flex w-full max-w-[110rem] flex-col gap-5 p-4 sm:p-6 print:max-w-none print:p-0">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          {intro && <p className="text-soft mt-1 max-w-3xl">{intro}</p>}
        </div>
        {actions && (
          <div className="flex max-w-full flex-wrap items-center gap-2 print:hidden">{actions}</div>
        )}
      </header>
      {children}
    </main>
  );
}

export const CARD = "border-line bg-surface min-w-0 rounded-xl border";

export function Panel({
  title,
  note,
  actions,
  children,
  flush = false,
  long = false,
}: {
  title: string;
  note?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  /** Le contenu touche les bords : pour un tableau. */
  flush?: boolean;
  /** À l'impression, le contenu peut continuer sur la page suivante. */
  long?: boolean;
}) {
  return (
    <section className={cn(CARD, !long && "print:break-inside-avoid")}>
      <header className="print:break-after-avoid flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 px-4 pt-3.5 pb-2.5">
        <h2 className="font-semibold">{title}</h2>
        {actions}
        {note && <div className="text-soft w-full text-xs [&_a]:underline">{note}</div>}
      </header>
      {/* « relative » : un texte réservé aux lecteurs d'écran défile avec le tableau. */}
      <div className={flush ? "relative overflow-x-auto" : "px-4 pb-4"}>{children}</div>
    </section>
  );
}

/** Attente : la place que prendra la réponse, sans chiffre ni texte inventé. */
export function Loading() {
  return (
    <output aria-label="Chargement…" className="block px-4 py-5">
      <span aria-hidden className="animate-wait flex flex-col gap-3">
        {["w-1/3", "w-full", "w-5/6", "w-2/3"].map((width) => (
          <span key={width} className={cn("bg-raised h-3.5 rounded", width)} />
        ))}
      </span>
    </output>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="text-soft px-4 py-8 text-center">{children}</p>;
}

export function Problem({
  error,
  retry,
  stale = false,
}: {
  error: Pick<ApiError, "message">;
  retry?: () => void;
  stale?: boolean;
}) {
  return (
    <div
      role="alert"
      className="border-critical bg-surface flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3"
    >
      <p className="flex min-w-0 items-start gap-2">
        <CircleAlert aria-hidden className="text-critical mt-0.5 size-4 shrink-0" />
        <span>
          {error.message}
          {stale && " Ce qui suit date de la dernière réponse reçue."}
        </span>
      </p>
      {retry && (
        <Button onClick={retry}>
          <RefreshCw aria-hidden />
          Réessayer
        </Button>
      )}
    </div>
  );
}

/**
 * Affiche une réponse, son attente ou son échec. Une erreur n'est jamais montrée comme un vide, et
 * une saisie en cours n'est pas perdue si une relecture échoue.
 */
export function Answer<T>({
  of,
  children,
}: {
  of: { data: T | undefined; error: ApiError | undefined; reload: () => void };
  children: (data: T) => ReactNode;
}) {
  return (
    <>
      {of.error && <Problem error={of.error} retry={of.reload} stale={of.data !== undefined} />}
      {of.data === undefined ? !of.error && <Loading /> : children(of.data)}
    </>
  );
}

export function Facts({ items }: { items: Record<string, ReactNode> }) {
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-[max-content_minmax(0,1fr)]">
      {Object.entries(items).map(([name, value]) => (
        <div key={name} className="sm:contents">
          <dt className="text-soft max-sm:text-xs">{name}</dt>
          <dd className="min-w-0">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Pages({
  page,
  last,
  onChange,
}: {
  page: number;
  last: number;
  onChange: (page: number) => void;
}) {
  if (last <= 1) return null;
  return (
    <nav aria-label="Pages" className="border-line flex items-center justify-end gap-3 border-t p-3">
      <Button disabled={page <= 1} onClick={() => onChange(page - 1)}>
        <ChevronLeft aria-hidden />
        Précédente
      </Button>
      <span className="text-soft tabular-nums">
        {page} / {last}
      </span>
      <Button disabled={page >= last} onClick={() => onChange(page + 1)}>
        Suivante
        <ChevronRight aria-hidden />
      </Button>
    </nav>
  );
}

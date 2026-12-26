import { useEffect, type ReactNode } from "react";

import type { ApiError } from "../services/api";
import { PERIODS } from "../services/labels";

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
    <main className="mx-auto flex w-full max-w-7xl flex-col gap-5 p-4 sm:p-6 print:max-w-none print:p-0">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          {intro && <p className="text-soft mt-1 max-w-3xl">{intro}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2 print:hidden">{actions}</div>}
      </header>
      {children}
    </main>
  );
}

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
    <section
      className={`border-line bg-surface min-w-0 rounded-lg border ${long ? "" : "print:break-inside-avoid"}`}
    >
      <header className="print:break-after-avoid flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 px-4 pt-3 pb-2">
        <h2 className="font-semibold">{title}</h2>
        {actions}
        {note && <p className="text-soft w-full text-xs">{note}</p>}
      </header>
      <div className={flush ? "overflow-x-auto" : "px-4 pb-4"}>{children}</div>
    </section>
  );
}

export function Loading() {
  return <output className="text-soft block px-4 py-6 text-center">Chargement…</output>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="text-soft px-4 py-6 text-center">{children}</p>;
}

export function Problem({
  error,
  retry,
  stale = false,
}: {
  error: ApiError;
  retry?: () => void;
  stale?: boolean;
}) {
  return (
    <div
      role="alert"
      className="border-critical bg-surface flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3"
    >
      <p>
        {error.message}
        {stale && " Ce qui suit date de la dernière réponse reçue."}
      </p>
      {retry && <Button onClick={retry}>Réessayer</Button>}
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

type ButtonProps = {
  children: ReactNode;
  onClick?: () => void;
  kind?: "plain" | "primary" | "danger";
  type?: "button" | "submit";
  disabled?: boolean;
  label?: string;
};

const BUTTONS = {
  plain: "border-line bg-surface hover:bg-raised",
  primary: "border-transparent bg-[#1f6fc9] text-white hover:bg-[#1a5fae]",
  danger: "border-transparent bg-[#c42f30] text-white hover:bg-[#a92728]",
};

export function Button({
  children,
  onClick,
  kind = "plain",
  type = "button",
  disabled = false,
  label,
}: ButtonProps) {
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      aria-label={label}
      className={`rounded-md border px-3 py-1.5 font-medium whitespace-nowrap disabled:opacity-50 ${BUTTONS[kind]}`}
    >
      {children}
    </button>
  );
}

/** Choix exclusif, montré en entier. */
export function Choice<Value extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: readonly (readonly [Value, string])[];
  value: Value;
  onChange: (value: Value) => void;
}) {
  return (
    <fieldset aria-label={label} className="border-line bg-surface flex rounded-md border">
      {options.map(([option, text]) => (
        <button
          key={option}
          type="button"
          aria-pressed={option === value}
          onClick={() => onChange(option)}
          className="aria-pressed:bg-raised aria-pressed:text-ink text-soft px-3 py-1.5 whitespace-nowrap first:rounded-l-md last:rounded-r-md aria-pressed:font-medium"
        >
          {text}
        </button>
      ))}
    </fieldset>
  );
}

export function PeriodChoice<Value extends string>({
  value,
  onChange,
  among,
}: {
  value: Value;
  onChange: (value: Value) => void;
  among: readonly Value[];
}) {
  return (
    <Choice
      label="Période"
      options={among.map((period) => [period, PERIODS[period] ?? period] as const)}
      value={value}
      onChange={onChange}
    />
  );
}

export const FIELD =
  "border-line bg-surface text-ink w-full rounded-md border px-2.5 py-1.5 placeholder:text-soft";

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex min-w-0 flex-col gap-1">
      <span className="text-soft text-xs">{label}</span>
      {children}
    </label>
  );
}

export function Select({
  label,
  value,
  onChange,
  options,
  all,
}: {
  label: string;
  value: string | undefined;
  onChange: (value: string) => void;
  options: readonly (readonly [string, string])[];
  /** Texte du choix vide. */
  all?: string;
}) {
  return (
    <Field label={label}>
      <select value={value ?? ""} onChange={(event) => onChange(event.target.value)} className={FIELD}>
        {all !== undefined && <option value="">{all}</option>}
        {options.map(([option, text]) => (
          <option key={option} value={option}>
            {text}
          </option>
        ))}
      </select>
    </Field>
  );
}

export function Facts({ items }: { items: Record<string, ReactNode> }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1.5">
      {Object.entries(items).map(([name, value]) => (
        <div key={name} className="contents">
          <dt className="text-soft">{name}</dt>
          <dd className="min-w-0 break-words">{value}</dd>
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
        Précédente
      </Button>
      <span className="text-soft tabular-nums">
        {page} / {last}
      </span>
      <Button disabled={page >= last} onClick={() => onChange(page + 1)}>
        Suivante
      </Button>
    </nav>
  );
}

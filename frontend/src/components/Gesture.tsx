import { useEffect, useId, useRef, useState, type FormEvent } from "react";

import { ApiError } from "../services/api";
import { Button, Field, FIELD } from "./layout";

type Input = {
  name: string;
  label: string;
  kind?: "text" | "password" | "select";
  options?: readonly (readonly [string, string])[];
  maxLength?: number;
};

/**
 * Un geste d'analyste : un bouton, puis ce qu'il va faire et le motif à écrire. Rien ne part au
 * premier clic, et un refus du serveur s'affiche ici sans perdre ce qui a été saisi.
 */
export function Gesture({
  label,
  explain,
  confirm = label,
  danger = false,
  primary = false,
  inputs = [{ name: "reason", label: "Motif", maxLength: 200 }],
  submit,
  done,
}: {
  label: string;
  explain: string;
  confirm?: string;
  danger?: boolean;
  primary?: boolean;
  inputs?: readonly Input[];
  submit: (values: Record<string, string>) => Promise<unknown>;
  done: (result: unknown) => void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const [values, setValues] = useState<Record<string, string>>({});
  const title = useId();
  const form = useRef<HTMLFormElement>(null);

  // Le clavier passe dans le formulaire qui vient de s'ouvrir.
  useEffect(() => {
    if (open) form.current?.querySelector<HTMLElement>("select, textarea, input, button")?.focus();
  }, [open]);

  function close() {
    setOpen(false);
    setProblem(undefined);
    setValues({});
  }

  async function send(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setProblem(undefined);
    try {
      const result = await submit(values);
      close();
      done(result);
    } catch (error) {
      setProblem(error instanceof ApiError ? error.message : "Le geste n'a pas abouti.");
      // Un mot de passe refusé se retape en entier.
      const secrets = inputs.filter(({ kind }) => kind === "password").map(({ name }) => name);
      setValues((kept) =>
        Object.fromEntries(Object.entries(kept).filter(([name]) => !secrets.includes(name))),
      );
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <Button kind={primary ? "primary" : "plain"} onClick={() => setOpen(true)}>
        {label}
      </Button>
    );
  }
  const missing = inputs.some(({ name }) => !values[name]?.trim());
  return (
    <form
      ref={form}
      onSubmit={send}
      aria-labelledby={title}
      className="border-line bg-page flex w-full max-w-xl flex-col gap-3 rounded-lg border p-4 whitespace-normal"
    >
      <p id={title} className="font-semibold">
        {label}
      </p>
      <p className="text-soft">{explain}</p>
      {inputs.map(({ name, label: text, kind = "text", options = [], maxLength = 2000 }) => {
        const common = {
          value: values[name] ?? "",
          required: true,
          className: FIELD,
          onChange: ({ target }: { target: { value: string } }) =>
            setValues((kept) => ({ ...kept, [name]: target.value })),
        };
        return (
          <Field key={name} label={text}>
            {kind === "select" ? (
              <select {...common}>
                <option value="">Choisir…</option>
                {options.map(([value, shown]) => (
                  <option key={value} value={value}>
                    {shown}
                  </option>
                ))}
              </select>
            ) : kind === "password" ? (
              <input {...common} type="password" autoComplete="current-password" />
            ) : (
              <textarea {...common} rows={2} maxLength={maxLength} />
            )}
          </Field>
        );
      })}
      {problem && (
        <p role="alert" className="border-critical border-l-2 pl-3">
          {problem}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button onClick={close} disabled={busy}>
          Annuler
        </Button>
        <Button type="submit" kind={danger ? "danger" : "primary"} disabled={busy || missing}>
          {busy ? "En cours…" : confirm}
        </Button>
      </div>
    </form>
  );
}

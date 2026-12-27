import { useId, useState, type FormEvent } from "react";

import { ApiError } from "../services/api";
import { Button } from "./ui/button";
import { Dialog } from "./ui/dialog";
import { Field, FIELD } from "./ui/field";
import { Select } from "./ui/select";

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
  const about = useId();

  function close() {
    // Le geste est parti : sa réponse doit être vue.
    if (busy) return;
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
      setOpen(false);
      setValues({});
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

  const missing = inputs.some(({ name }) => !values[name]?.trim());
  return (
    <>
      <Button kind={primary ? "primary" : "plain"} onClick={() => setOpen(true)}>
        {label}
      </Button>
      <Dialog open={open} close={close} title={label}>
        <form
          onSubmit={(event) => void send(event)}
          aria-label={label}
          aria-describedby={about}
          className="flex flex-col gap-4"
        >
          <p id={about} className="text-soft">
            {explain}
          </p>
          {inputs.map(({ name, label: text, kind = "text", options = [], maxLength = 2000 }) => {
            const change = (value: string) => setValues((kept) => ({ ...kept, [name]: value }));
            const value = values[name] ?? "";
            if (kind === "select") {
              return (
                <Select key={name} label={text} value={value} onChange={change} options={options} />
              );
            }
            return (
              <Field key={name} label={text}>
                {kind === "password" ? (
                  <input
                    type="password"
                    autoComplete="current-password"
                    required
                    value={value}
                    onChange={({ target }) => change(target.value)}
                    className={FIELD}
                  />
                ) : (
                  <textarea
                    required
                    rows={3}
                    maxLength={maxLength}
                    value={value}
                    onChange={({ target }) => change(target.value)}
                    className={FIELD}
                  />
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
      </Dialog>
    </>
  );
}

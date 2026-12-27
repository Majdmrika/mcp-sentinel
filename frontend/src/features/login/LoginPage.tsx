import { useEffect, useState, type FormEvent } from "react";

import { CARD } from "../../components/layout";
import { Mark } from "../../components/shell/Mark";
import { Button } from "../../components/ui/button";
import { Field, FIELD } from "../../components/ui/field";
import { cn } from "../../design/cn";
import { ApiError, post } from "../../services/api";
import type { Session } from "../../services/types";

export default function LoginPage({
  expired,
  signedIn,
}: {
  /** La session vient de finir : la page demandée sera retrouvée après la connexion. */
  expired: boolean;
  signedIn: (session: Session) => void;
}) {
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();

  useEffect(() => {
    document.title = "Connexion - MCP Sentinel";
  }, []);

  async function send(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setProblem(undefined);
    try {
      signedIn(await post<Session>("/session", { name, password }));
    } catch (error) {
      setProblem(error instanceof ApiError ? error.message : "La connexion n'a pas abouti.");
      setPassword("");
      setBusy(false);
    }
  }

  return (
    <main className="animate-appear mx-auto flex min-h-screen max-w-sm flex-col justify-center gap-5 p-6">
      <header className="flex items-center gap-3">
        <Mark />
        <div>
          <h1 className="text-xl font-semibold tracking-tight">MCP Sentinel</h1>
          <p className="text-soft">Console de sécurité du laboratoire</p>
        </div>
      </header>
      {expired && <output>Votre session est finie. Connectez-vous à nouveau.</output>}
      <form
        onSubmit={send}
        className={cn(CARD, "flex flex-col gap-4 p-5")}
      >
        <Field label="Nom du compte">
          <input
            name="username"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            maxLength={64}
            value={name}
            onChange={({ target }) => setName(target.value)}
            className={FIELD}
          />
        </Field>
        <Field label="Mot de passe">
          <input
            name="password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={({ target }) => setPassword(target.value)}
            className={FIELD}
          />
        </Field>
        {problem && (
          <p role="alert" className="border-critical border-l-2 pl-3">
            {problem}
          </p>
        )}
        <Button type="submit" kind="primary" disabled={busy || !name || !password}>
          {busy ? "Connexion…" : "Se connecter"}
        </Button>
      </form>
      <p className="text-soft text-xs">
        Un compte se crée en ligne de commande, avec <code>admin users create</code>.
      </p>
    </main>
  );
}

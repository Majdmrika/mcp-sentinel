import { useEffect, useState } from "react";

import { StatusRow } from "../components/StatusRow";
import { fetchReadiness, type Readiness } from "../services/health";

const DATABASE_LABELS = { ok: "joignable", unreachable: "injoignable" } as const;
const MIGRATION_LABELS = { ok: "à jour", outdated: "en retard", unknown: "inconnu" } as const;

type State =
  | { kind: "loading" }
  | { kind: "failed" }
  | { kind: "loaded"; readiness: Readiness };

export function StatusPage() {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    fetchReadiness(controller.signal)
      .then((readiness) => setState({ kind: "loaded", readiness }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          console.error(error);
          setState({ kind: "failed" });
        }
      });
    return () => controller.abort();
  }, []);

  return (
    <main className="min-h-screen bg-slate-950 px-6 py-16 text-slate-100">
      <div className="mx-auto max-w-lg">
        <h1 className="text-2xl font-semibold">MCP Sentinel</h1>
        <p className="mt-2 text-slate-400">
          Socle technique (Phase 1). Les pages de supervision arrivent en Phase 10.
        </p>
        <div className="mt-8" aria-live="polite">
          {state.kind === "loading" && <p>Lecture de l'état du backend…</p>}
          {state.kind === "failed" && (
            <p role="alert" className="text-amber-400">
              Le backend ne répond pas. Vérifier que la pile Docker est démarrée.
            </p>
          )}
          {state.kind === "loaded" && (
            <dl className="divide-y divide-slate-800 rounded-lg border border-slate-800 px-5">
              <StatusRow label="Backend" value="en marche" ok />
              <StatusRow
                label="Base de données"
                value={DATABASE_LABELS[state.readiness.database]}
                ok={state.readiness.database === "ok"}
              />
              <StatusRow
                label="Schéma de la base"
                value={MIGRATION_LABELS[state.readiness.migrations]}
                ok={state.readiness.migrations === "ok"}
              />
            </dl>
          )}
        </div>
      </div>
    </main>
  );
}

import { CSPProvider } from "@base-ui/react/csp-provider";
import { Tooltip } from "@base-ui/react/tooltip";
import { QueryClientProvider } from "@tanstack/react-query";
import { lazy, Suspense, useCallback, useEffect, useMemo, useState, type ComponentType } from "react";

import { Failure } from "./components/Failure";
import { Loading, Page, Problem } from "./components/layout";
import { Shell } from "./components/shell/Shell";
import { Toasts } from "./components/ui/toast";
import LoginPage from "./features/login/LoginPage";
import { Link, useRoute } from "./hooks/route";
import { Current } from "./hooks/session";
import { ApiError, api, whenSignedOut } from "./services/api";
import { createClient } from "./services/query";
import type { Session } from "./services/types";

/** Une page et ce que l'adresse désigne : un numéro d'incident, un identifiant d'alerte. */
type PageOf = ComponentType<{ wanted: string }>;

// Chaque page est un fichier à part, demandé à sa première ouverture.
const PAGES: [RegExp, PageOf][] = [
  [/^\/$/, lazy(() => import("./features/overview/OverviewPage"))],
  [/^\/alertes$/, lazy(() => import("./features/alerts/AlertsPage"))],
  [/^\/alertes\/([\w-]+)$/, lazy(() => import("./features/alerts/AlertPage"))],
  [/^\/incidents$/, lazy(() => import("./features/incidents/IncidentsPage"))],
  [/^\/incidents\/(\d+)$/, lazy(() => import("./features/incidents/IncidentPage"))],
  [/^\/enquete$/, lazy(() => import("./features/investigation/InvestigationPage"))],
  [/^\/evenements$/, lazy(() => import("./features/events/EventsPage"))],
  [/^\/surveillance$/, lazy(() => import("./features/gateway/GatewayPage"))],
  [/^\/menaces$/, lazy(() => import("./features/threats/ThreatsPage"))],
  [/^\/regles$/, lazy(() => import("./features/policies/PoliciesPage"))],
  [/^\/splunk$/, lazy(() => import("./features/splunk/SplunkPage"))],
  [/^\/administration$/, lazy(() => import("./features/administration/AdministrationPage"))],
  [/^\/rapports$/, lazy(() => import("./features/reports/ReportsPage"))],
  [/^\/rapports\/incident\/(\d+)$/, lazy(() => import("./features/reports/IncidentReportPage"))],
];

function Routed() {
  const { path } = useRoute();
  for (const [pattern, Wanted] of PAGES) {
    const found = pattern.exec(path);
    if (found) {
      return (
        // La clé remet la page à zéro : un incident n'hérite jamais de l'écran d'un autre.
        <Failure key={path}>
          <Suspense fallback={<Loading />}>
            <Wanted wanted={found[1] ?? ""} />
          </Suspense>
        </Failure>
      );
    }
  }
  return (
    <Page title="Page introuvable">
      <p>
        Cette adresse n'existe pas. <Link href="/">Revenir à la vue d'ensemble</Link>
      </p>
    </Page>
  );
}

type State =
  | { kind: "loading" }
  | { kind: "failed"; error: ApiError }
  | { kind: "out"; expired: boolean }
  | { kind: "in"; session: Session };

export function App() {
  const [client] = useState(createClient);
  const forget = useCallback(() => client.clear(), [client]);
  return (
    // La politique du navigateur interdit les balises « style » : la bibliothèque n'en écrit pas.
    <CSPProvider disableStyleElements>
      <QueryClientProvider client={client}>
        <Tooltip.Provider delay={300}>
          <Toasts>
            <Console forget={forget} />
          </Toasts>
        </Tooltip.Provider>
      </QueryClientProvider>
    </CSPProvider>
  );
}

function Console({ forget }: { forget: () => void }) {
  const [state, setState] = useState<State>({ kind: "loading" });

  const recall = useCallback(() => {
    api<Session>("/session").then(
      (found) => setState({ kind: "in", session: found }),
      (error: ApiError) =>
        setState(error.status === 401 ? { kind: "out", expired: false } : { kind: "failed", error }),
    );
  }, []);

  useEffect(() => {
    whenSignedOut(() => setState({ kind: "out", expired: true }));
    recall();
  }, [recall]);

  // Rien de ce qu'une personne a lu ne reste en mémoire pour la suivante.
  const left = state.kind === "out";
  useEffect(() => {
    if (left) forget();
  }, [left, forget]);

  const session = state.kind === "in" ? state.session : undefined;
  const current = useMemo(
    () =>
      session && {
        ...session,
        signOut: () => {
          api("/session", { method: "DELETE" }).then(
            () => setState({ kind: "out", expired: false }),
            (error: ApiError) => setState({ kind: "failed", error }),
          );
        },
      },
    [session],
  );

  if (state.kind === "loading") return <Loading />;
  if (state.kind === "failed") {
    return (
      <main className="mx-auto max-w-lg p-6">
        <Problem
          error={state.error}
          retry={() => {
            setState({ kind: "loading" });
            recall();
          }}
        />
      </main>
    );
  }
  if (!current || state.kind === "out") {
    return (
      <LoginPage
        expired={state.kind === "out" && state.expired}
        signedIn={(opened) => setState({ kind: "in", session: opened })}
      />
    );
  }
  return (
    <Current value={current}>
      <Shell>
        <Routed />
      </Shell>
    </Current>
  );
}

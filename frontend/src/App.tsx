import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";

import { Loading, Page, Problem } from "./components/layout";
import { Shell } from "./components/Shell";
import { Link, useRoute } from "./hooks/route";
import { Current } from "./hooks/session";
import { AlertPageDetail, AlertsPage } from "./pages/Alerts";
import { EventsPage } from "./pages/Events";
import { IncidentReportPage } from "./pages/IncidentReport";
import { IncidentPage, IncidentsPage } from "./pages/Incidents";
import { LoginPage } from "./pages/Login";
import { MonitoringPage } from "./pages/Monitoring";
import { OverviewPage } from "./pages/Overview";
import { PoliciesPage } from "./pages/Policies";
import { ReportsPage } from "./pages/Reports";
import { SplunkPage } from "./pages/Splunk";
import { ThreatsPage } from "./pages/Threats";
import { ApiError, api, whenSignedOut } from "./services/api";
import type { Session } from "./services/types";

const PAGES: [RegExp, (found: string) => ReactNode][] = [
  [/^\/$/, () => <OverviewPage />],
  [/^\/alertes$/, () => <AlertsPage />],
  [/^\/alertes\/([\w-]+)$/, (id) => <AlertPageDetail id={id} />],
  [/^\/incidents$/, () => <IncidentsPage />],
  [/^\/incidents\/(\d+)$/, (number) => <IncidentPage number={number} />],
  [/^\/evenements$/, () => <EventsPage />],
  [/^\/surveillance$/, () => <MonitoringPage />],
  [/^\/menaces$/, () => <ThreatsPage />],
  [/^\/regles$/, () => <PoliciesPage />],
  [/^\/splunk$/, () => <SplunkPage />],
  [/^\/rapports$/, () => <ReportsPage />],
  [/^\/rapports\/incident\/(\d+)$/, (number) => <IncidentReportPage number={number} />],
];

function Routed() {
  const { path } = useRoute();
  for (const [pattern, page] of PAGES) {
    const found = pattern.exec(path);
    // La clé remet la page à zéro : un incident n'hérite jamais de l'écran d'un autre.
    if (found) return <div key={path}>{page(found[1] ?? "")}</div>;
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

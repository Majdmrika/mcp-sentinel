import { Answer, Empty, Page, Panel } from "../../components/layout";
import { Button } from "../../components/ui/button";
import { PeriodChoice } from "../../components/ui/choice";
import { TextFilter } from "../../components/ui/field";
import { Link, useFilters } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { number, plural } from "../../services/format";
import type { Investigation, Period } from "../../services/types";
import { AlertsTable } from "./AlertsTable";
import { CallsPanel } from "./CallsPanel";
import { ChronologyPanel, LinksPanel } from "./panels";

const FILTERS = ["period", "agent", "user", "tool", "session"] as const;

export default function InvestigationPage() {
  const { values, change } = useFilters(FILTERS);
  const period = (values.period ?? "24h") as Period;
  const wanted = withQuery("/investigation", { ...values, period });
  const found = useApi<Investigation>(wanted, 60);
  const filtered = Object.keys(values).some((name) => name !== "period");
  return (
    <Page
      title="Enquête"
      intro="Ce que les agents ont demandé, ce que la passerelle a répondu et ce que les règles en ont dit, sur une même ligne de temps."
      actions={
        <PeriodChoice
          value={period}
          onChange={(chosen) => change({ period: chosen })}
          among={["24h", "7d", "30d"] as const}
        />
      }
    >
      <section aria-label="Filtres" className="grid gap-3 sm:grid-cols-3 lg:max-w-4xl">
        <TextFilter
          label="Agent"
          value={values.agent ?? ""}
          onChange={(agent) => change({ agent })}
          placeholder="agent-stagiaire"
        />
        <TextFilter label="Personne" value={values.user ?? ""} onChange={(user) => change({ user })} />
        <TextFilter label="Outil" value={values.tool ?? ""} onChange={(tool) => change({ tool })} />
      </section>
      {filtered && (
        <div className="flex flex-wrap items-center gap-3">
          {values.session && (
            <span>
              Session <code className="text-xs break-all">{values.session}</code>{" "}
              <Link href={withQuery("/evenements", { session: values.session, period })}>
                Tous ses événements
              </Link>
            </span>
          )}
          <Button onClick={() => change({ agent: "", user: "", tool: "", session: "" })}>
            Effacer les filtres
          </Button>
        </div>
      )}
      <Answer of={found}>
        {(shown) =>
          shown.total + shown.alerts_total === 0 ? (
            <Empty>Aucun appel ni alerte ne correspond à cette recherche.</Empty>
          ) : (
            <div className={found.loading ? "contents *:opacity-60" : "contents"}>
              {/* Une autre recherche repart d'une vue entière, sans le zoom de la précédente. */}
              <ChronologyPanel key={wanted} alerts={shown.alerts} found={shown} />
              <LinksPanel found={shown} period={period} />
              <Panel
                title={plural(shown.alerts_total, "alerte")}
                note={
                  shown.alerts_total > shown.alerts.length &&
                  `Seules les ${number(shown.alerts.length)} plus récentes sont montrées.`
                }
                flush
              >
                <AlertsTable
                  label="Alertes de l'enquête"
                  alerts={shown.alerts}
                  empty="Aucune règle n'a réagi à ces appels sur cette période."
                />
              </Panel>
              <CallsPanel
                found={shown}
                label="Appels de l'enquête"
                empty="Aucun appel d'outil sur cette période : les alertes portent sur autre chose, comme un jeton refusé."
              />
            </div>
          )
        }
      </Answer>
    </Page>
  );
}

import { ExternalLink } from "lucide-react";

import { Health, Sign } from "../../components/badges";
import { Columns } from "../../components/charts/charts";
import { Answer, Facts, Page, Panel } from "../../components/layout";
import { buttonClass } from "../../components/ui/button";
import { Table } from "../../components/ui/table";
import { Link } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { day, duration, moment, number, plural } from "../../services/format";
import { dashboardLink, searchLink } from "../../services/splunk";
import { EVENT_TYPES, word } from "../../services/labels";
import type { Rejections, RuleRuns, SplunkState, SplunkStatistics } from "../../services/types";

const DELIVERY: Record<string, string> = {
  delivering: "les événements partent",
  retrying: "Splunk ne répond pas, nouvel essai en cours",
  suspended: "suspendu : Splunk refuse les événements",
  stopped: "arrêté",
};

const DASHBOARDS = [
  ["mcp_security_overview", "MCP Security Overview"],
  ["mcp_threat_detection", "Threat Detection"],
  ["mcp_activity_monitoring", "MCP Activity Monitoring"],
  ["mcp_soc_investigation", "SOC Investigation"],
  ["mcp_threat_intelligence", "Threat Intelligence"],
  ["mcp_incident_response", "Incident Response"],
] as const;

const INDEX_USES: Record<string, string> = {
  mcp_gateway: "activité ordinaire de la passerelle",
  mcp_security: "refus et événements de sécurité",
  mcp_detection: "signaux du moteur de sécurité",
  mcp_audit: "administration et connexions",
  mcp_incidents: "alertes reçues et vie des incidents",
  mcp_threat_intel: "contexte MITRE ATLAS des alertes",
};

const SHORT = new Intl.DateTimeFormat("fr-FR", { day: "numeric", month: "short" });

export default function SplunkPage() {
  const { splunk_web } = useSession();
  const state = useApi<SplunkState>("/splunk", 30);
  const statistics = useApi<SplunkStatistics>("/splunk/statistics", 60);
  const runs = useApi<RuleRuns>("/splunk/runs", 30);
  const refused = useApi<Rejections>("/splunk/rejections", 60);
  return (
    <Page
      title="Intégration Splunk"
      intro="Les événements partent vers Splunk par HEC. La console les relit avec un compte limité aux index du projet."
      actions={
        <a href={splunk_web} target="_blank" rel="noreferrer" className={buttonClass()}>
          <ExternalLink aria-hidden />
          Ouvrir Splunk Web
        </a>
      }
    >
      <Answer of={state}>
        {({ search, hec, delivery, journal }) => (
          <Panel title="Liaison">
            <Facts
              items={{
                "Recherche": <Health ok={search.available}>
                    {search.available
                      ? `Splunk ${search.version} répond`
                      : (search.problem ?? "Splunk ne répond pas")}
                  </Health>,
                "Réception HEC": <Health ok={hec.healthy}>
                    {hec.healthy ? "prête" : "ne répond pas"}
                  </Health>,
                "Envoi": <Health ok={delivery.state === "delivering"}>
                    {DELIVERY[delivery.state] ?? delivery.state}
                    {delivery.detail && ` (${delivery.detail})`}
                  </Health>,
                "Dernier envoi réussi": moment(delivery.last_delivery_at),
                "Événements envoyés": number(journal.delivered),
                "En attente": journal.pending > 0
                    ? `${number(journal.pending)}, le plus ancien du ${moment(journal.oldest_pending)}`
                    : "aucun",
                "Refusés par Splunk": journal.rejected > 0 ? (
                    <Sign tone="bad">{number(journal.rejected)}</Sign>
                  ) : (
                    "aucun"
                  ),
              }}
            />
            <p className="text-soft mt-3 text-xs">
              Un événement est d'abord écrit dans la base. Si Splunk est éteint, il attend et part
              plus tard.
            </p>
          </Panel>
        )}
      </Answer>
      <Answer of={refused}>
        {({ rejections, total }) =>
          total === 0 ? null : (
            <Panel
              title={plural(total, "événement refusé par Splunk", "événements refusés par Splunk")}
              note={
                total > rejections.length
                  ? `Les ${rejections.length} derniers. Ils restent dans la base.`
                  : "Ils restent dans la base."
              }
              flush
            >
              <Table
                label="Événements refusés par Splunk"
                rows={rejections}
                id={(row) => row.event_id}
                empty="Aucun."
                columns={[
                  { title: "Refusé", cell: (row) => moment(row.rejected_at) },
                  { title: "Événement", cell: (row) => word(EVENT_TYPES, row.event_type) },
                  { title: "Écrit", cell: (row) => moment(row.recorded_at) },
                  { title: "Raison de Splunk", wide: true, cell: (row) => row.rejection ?? "–" },
                ]}
              />
            </Panel>
          )
        }
      </Answer>
      <Answer of={statistics}>
        {({ indexes, per_day, delay, rules }) => (
          <>
            <div className="grid gap-5 lg:grid-cols-2">
              <Panel title="Événements reçus par jour" note="Quatorze derniers jours, essais compris">
                <Columns
                  label="Événements reçus chaque jour"
                  points={per_day}
                  series={[
                    { name: "événements", color: "bg-accent", value: (point) => point.events },
                  ]}
                  tick={(time) => SHORT.format(new Date(time))}
                  detail={day}
                />
                <p className="text-soft mt-3 text-xs">
                  Arrivée dans Splunk après un événement, sur sept jours : {duration(delay.median)}{" "}
                  en médiane, {duration(delay.p95)} pour 95 % d'entre eux. Les événements gardés
                  pendant que Splunk était éteint comptent aussi.
                </p>
              </Panel>
              <Panel title="Index" flush>
                <Table
                  label="Index"
                  rows={indexes}
                  id={(row) => row.index}
                  empty="Aucun index."
                  columns={[
                    {
                      title: "Index",
                      wide: true,
                      cell: (row) => (
                        <>
                          <a
                            href={searchLink(splunk_web, `index=${row.index}`)}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {row.index}
                          </a>
                          <span className="text-soft block text-xs">{INDEX_USES[row.index]}</span>
                        </>
                      ),
                    },
                    {
                      title: "Événements",
                      numeric: true,
                      sort: (row) => row.events,
                      cell: (row) => number(row.events),
                    },
                    { title: "Dernier", cell: (row) => moment(row.last) },
                  ]}
                />
              </Panel>
            </div>
            <Panel
              title={`${rules.length} règles de détection`}
              note={runs.error && `Dernières exécutions non affichées : ${runs.error.message}`}
              flush
            >
              <Table
                label="Règles de détection"
                rows={rules}
                id={(row) => row.rule_id}
                empty="Splunk n'a chargé aucune règle."
                columns={[
                  {
                    title: "Règle",
                    sort: (row) => row.rule_id,
                    wide: true,
                    cell: (row) => (
                      <Link
                        href={withQuery("/alertes", { rule: row.rule_id, period: "all" })}
                      >
                        {row.rule_id} {row.name}
                      </Link>
                    ),
                  },
                  {
                    title: "État",
                    cell: (row) => (
                      <Health ok={row.enabled && row.scheduled}>
                        {row.enabled && row.scheduled ? "planifiée" : "arrêtée"}
                      </Health>
                    ),
                  },
                  {
                    title: "Planification",
                    cell: (row) => <code className="text-xs">{row.schedule}</code>,
                  },
                  {
                    title: "Dernière exécution",
                    sort: (row) => runs.data?.rules[row.rule_id]?.ran_at,
                    cell: (row) => <Run run={runs.data?.rules[row.rule_id]} />,
                  },
                  {
                    title: "Alertes",
                    numeric: true,
                    sort: (row) => row.alerts,
                    cell: (row) => number(row.alerts),
                  },
                  {
                    title: "Dernière alerte",
                    sort: (row) => row.last_alert,
                    cell: (row) => moment(row.last_alert),
                  },
                ]}
              />
            </Panel>
          </>
        )}
      </Answer>
      <Panel title="Tableaux de bord Splunk" note="Splunk demande une connexion avec son propre compte.">
        <ul className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
          {DASHBOARDS.map(([id, name]) => (
            <li key={id}>
              <a href={dashboardLink(splunk_web, id)} target="_blank" rel="noreferrer">
                {name}
              </a>
            </li>
          ))}
        </ul>
      </Panel>
    </Page>
  );
}

function Run({ run }: { run: RuleRuns["rules"][string] | undefined }) {
  if (!run) return "–";
  return (
    <>
      {moment(run.ran_at)}
      <span className="block text-xs">
        {run.failed ? (
          <Sign tone="bad">en échec</Sign>
        ) : (
          <span className="text-soft">
            {plural(run.results, "résultat")}, {duration(run.seconds)}
          </span>
        )}
      </span>
    </>
  );
}

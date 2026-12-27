import { Answer, Empty, Page, Pages, Panel } from "../../components/layout";
import { Button } from "../../components/ui/button";
import { PeriodChoice } from "../../components/ui/choice";
import { TextFilter } from "../../components/ui/field";
import { Select } from "../../components/ui/select";
import { useFilters } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { plural } from "../../services/format";
import { DECISIONS, EVENT_TYPES, SEVERITIES } from "../../services/labels";
import { searchLink } from "../../services/splunk";
import type { EventPage, Period } from "../../services/types";
import { EventRow } from "./EventRow";

const FILTERS = [
  "period",
  "event_type",
  "decision",
  "severity",
  "agent",
  "tool",
  "session",
  "correlation",
  "text",
] as const;

export default function EventsPage() {
  const { splunk_web } = useSession();
  const { values, page, change } = useFilters(FILTERS);
  const period = (values.period ?? "24h") as Period;
  const events = useApi<EventPage>(withQuery("/events", { ...values, period, page }));
  const filtered = Object.keys(values).some((name) => name !== "period");
  return (
    <Page
      title="Événements"
      intro="Tout ce que la passerelle et MCP Sentinel ont écrit dans Splunk, cherché en direct."
      actions={
        <PeriodChoice
          value={period}
          onChange={(chosen) => change({ period: chosen })}
          among={["24h", "7d", "30d"] as const}
        />
      }
    >
      <section aria-label="Filtres" className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
        <TextFilter
          label="Texte"
          value={values.text ?? ""}
          onChange={(text) => change({ text })}
          placeholder="salaires.csv"
        />
        <Select
          label="Type"
          all="Tous"
          value={values.event_type}
          onChange={(event_type) => change({ event_type })}
          options={Object.entries(EVENT_TYPES)}
        />
        <Select
          label="Décision"
          all="Toutes"
          value={values.decision}
          onChange={(decision) => change({ decision })}
          options={Object.entries(DECISIONS)}
        />
        <Select
          label="Gravité"
          all="Toutes"
          value={values.severity}
          onChange={(severity) => change({ severity })}
          options={Object.entries(SEVERITIES)}
        />
        <TextFilter
          label="Agent"
          value={values.agent ?? ""}
          onChange={(agent) => change({ agent })}
        />
        <TextFilter label="Outil" value={values.tool ?? ""} onChange={(tool) => change({ tool })} />
      </section>
      {(values.session || values.correlation || filtered) && (
        <div className="flex flex-wrap items-center gap-3">
          {values.session && (
            <span>
              Session <code className="text-xs">{values.session}</code>
            </span>
          )}
          {values.correlation && (
            <span>
              Demande <code className="text-xs">{values.correlation}</code>
            </span>
          )}
          <Button
            onClick={() =>
              change({
                event_type: "",
                decision: "",
                severity: "",
                agent: "",
                tool: "",
                session: "",
                correlation: "",
                text: "",
              })
            }
          >
            Effacer les filtres
          </Button>
        </div>
      )}
      <Answer of={events}>
        {(found) => (
          <>
            <Panel
              title={plural(found.total, "événement")}
              flush
              actions={
                <a
                  href={searchLink(splunk_web, found.spl, period)}
                  target="_blank"
                  rel="noreferrer"
                >
                  Ouvrir dans Splunk
                </a>
              }
              note={<code className="break-all">{found.spl}</code>}
            >
              {found.events.length === 0 ? (
                <Empty>Aucun événement ne correspond à ces filtres.</Empty>
              ) : (
                <ul className={events.loading ? "opacity-60" : ""}>
                  {found.events.map((event) => (
                    <EventRow key={event.event_id} event={event} />
                  ))}
                </ul>
              )}
              <Pages
                page={page}
                last={found.last_page}
                onChange={(next) => change({ page: String(next) })}
              />
            </Panel>
          </>
        )}
      </Answer>
    </Page>
  );
}

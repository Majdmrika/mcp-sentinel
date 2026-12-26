import { useState } from "react";

import { DecisionBadge, SeverityBadge } from "../../components/badges";
import { Answer, Empty, Facts, Page, Pages, Panel } from "../../components/layout";
import { Button } from "../../components/ui/button";
import { PeriodChoice } from "../../components/ui/choice";
import { TextFilter } from "../../components/ui/field";
import { Select } from "../../components/ui/select";
import { Link, useFilters } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { moment, plural } from "../../services/format";
import { DECISIONS, EVENT_TYPES, REASONS, SEVERITIES, word } from "../../services/labels";
import { searchLink } from "../../services/splunk";
import type { EventPage, Period, SecurityEvent } from "../../services/types";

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

function EventRow({ event }: { event: SecurityEvent }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="border-line border-t">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="hover:bg-raised grid w-full grid-cols-1 gap-x-4 gap-y-0.5 px-4 py-2 text-left sm:grid-cols-[10rem_7rem_1fr_1fr_11rem]"
      >
        <span className="text-soft tabular-nums">{moment(event.timestamp)}</span>
        <SeverityBadge value={event.severity} />
        <span>{word(EVENT_TYPES, event.event_type)}</span>
        <span className="min-w-0 truncate">
          {[subject(event), event.tool_name].filter(Boolean).join(" → ")}
          {event.reason && (
            <span className="text-soft block truncate text-xs">{word(REASONS, event.reason)}</span>
          )}
        </span>
        <span>{event.decision && <DecisionBadge value={event.decision} />}</span>
      </button>
      {open && <EventDetail event={event} />}
    </li>
  );
}

/** De qui ou de quoi parle l'événement. */
function subject({ agent_id, console_user, incident, rule_id }: SecurityEvent) {
  const number = incident?.number;
  return agent_id ?? console_user ?? (number ? `incident ${number}` : rule_id);
}

function EventDetail({ event }: { event: SecurityEvent }) {
  const fields = Object.entries(event)
    .filter(([, value]) => value !== null && !(Array.isArray(value) && value.length === 0))
    .toSorted(([one], [other]) => one.localeCompare(other));
  return (
    <div className="bg-page flex flex-col gap-3 px-4 py-3">
      <p className="flex flex-wrap gap-4">
        {event.session_id && (
          <Link href={withQuery("/evenements", { session: event.session_id, period: "30d" })}>
            Toute la session
          </Link>
        )}
        {event.correlation_id && (
          <Link
            href={withQuery("/evenements", { correlation: event.correlation_id, period: "30d" })}
          >
            Toute la demande
          </Link>
        )}
      </p>
      <Facts
        items={Object.fromEntries(
          fields.map(([name, value]) => [
            name,
            <code key={name} className="text-xs break-all whitespace-pre-wrap">
              {typeof value === "object" ? JSON.stringify(value, null, 1) : String(value)}
            </code>,
          ]),
        )}
      />
    </div>
  );
}

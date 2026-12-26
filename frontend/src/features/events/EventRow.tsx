import { useState } from "react";

import { DecisionBadge, SeverityBadge } from "../../components/badges";
import { Facts } from "../../components/layout";
import { Link } from "../../hooks/route";
import { withQuery } from "../../services/api";
import { moment } from "../../services/format";
import { EVENT_TYPES, REASONS, word } from "../../services/labels";
import type { SecurityEvent } from "../../services/types";

/** Un événement, et tous ses champs une fois déplié. */
export function EventRow({ event }: { event: SecurityEvent }) {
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
        {event.session_id && (
          <Link href={withQuery("/enquete", { session: event.session_id, period: "30d" })}>
            Enquêter sur la session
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

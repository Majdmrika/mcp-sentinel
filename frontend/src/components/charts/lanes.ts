import { withQuery } from "../../services/api";
import { moment, plural } from "../../services/format";
import { DECISIONS, ENTRY_ACTIONS, REASONS, SEVERITIES, word } from "../../services/labels";
import type { Alert, Call, Decision, IncidentEntry, Severity } from "../../services/types";

/** Un fait à placer dans le temps. Un geste ou un appel n'a pas de durée. */
export type Fact = {
  lane: number;
  from: number;
  to: number;
  /** Lignes de l'infobulle. */
  text: string;
  /** Page qui en dit plus. */
  href?: string;
};
export type Story = {
  lanes: string[];
  alerts: (Fact & { severity: Severity })[];
  calls: (Fact & { decision: Decision | undefined })[];
  gestures: Fact[];
  /** Début et fin de tout ce qui est montré, ou rien à montrer. */
  span: readonly [number, number] | undefined;
};

/** Agents qui ont leur propre ligne. Les autres partagent la dernière. */
export const MAX_AGENTS = 8;

/** Une ligne par règle, une par agent, une pour les gestes : chacun se suit de gauche à droite. */
export function story(
  alerts: readonly Alert[],
  calls: readonly Call[],
  entries: readonly IncidentEntry[],
): Story {
  const rules = [...new Set(alerts.map(({ rule_id }) => rule_id))].toSorted();
  const counts = new Map<string, number>();
  for (const { agent_id = "agent inconnu" } of calls) {
    counts.set(agent_id, (counts.get(agent_id) ?? 0) + 1);
  }
  const ranked = [...counts].toSorted(([, one], [, other]) => other - one).map(([name]) => name);
  const agents = ranked.length > MAX_AGENTS ? ranked.slice(0, MAX_AGENTS - 1) : ranked;
  const lanes = [...rules, ...agents];
  const others = ranked.length - agents.length;
  if (others > 0) lanes.push(`${others} autres agents`);
  const shared = lanes.length - 1;
  if (entries.length > 0) lanes.push("Journal");

  const found = {
    alerts: alerts
    .map((alert) => ({
      lane: rules.indexOf(alert.rule_id),
      from: Date.parse(alert.first_seen),
      to: Date.parse(alert.last_seen),
      severity: alert.severity,
      href: `/alertes/${alert.alert_id}`,
      text: [
        `${alert.rule_id} ${alert.rule_name}`,
        `gravité ${word(SEVERITIES, alert.severity)}, ${plural(alert.event_count, "événement")}`,
        `du ${moment(alert.first_seen)}`,
        `au ${moment(alert.last_seen)}`,
      ].join("\n"),
    }))
    // Dessinées dans cet ordre : une attaque qui dure passe derrière celles qu'elle recouvre.
    .toSorted((one, other) => other.to - other.from - (one.to - one.from)),
    calls: calls.map((call) => {
      const at = Date.parse(call.timestamp);
      const lane = agents.indexOf(call.agent_id ?? "agent inconnu");
      return {
        lane: lane < 0 ? shared : rules.length + lane,
        from: at,
        to: at,
        decision: call.decision,
        ...(call.session_id && {
          href: withQuery("/enquete", { session: call.session_id, period: "30d" }),
        }),
        text: [
          `${call.agent_id ?? "agent inconnu"} → ${call.tool_name ?? "outil non indiqué"}`,
          ...(call.resource ? [call.resource] : []),
          `${word(DECISIONS, call.decision)}, ${word(REASONS, call.reason)}`,
          moment(call.timestamp),
        ].join("\n"),
      };
    }),
    gestures: entries.map((entry) => {
      const at = Date.parse(entry.recorded_at);
      return {
        lane: lanes.length - 1,
        from: at,
        to: at,
        text: [
          `${word(ENTRY_ACTIONS, entry.action)}, par ${entry.author}`,
          moment(entry.recorded_at),
        ].join("\n"),
      };
    }),
  };
  const facts: Fact[] = [...found.alerts, ...found.calls, ...found.gestures];
  return {
    lanes,
    ...found,
    span:
      facts.length > 0
        ? [
            facts.reduce((least, { from }) => Math.min(least, from), Infinity),
            facts.reduce((most, { to }) => Math.max(most, to), -Infinity),
          ]
        : undefined,
  };
}

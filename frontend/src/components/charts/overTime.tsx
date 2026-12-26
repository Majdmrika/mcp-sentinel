import { moment } from "../../services/format";
import { SEVERITIES, SEVERITY_COLORS, SEVERITY_ORDER, word } from "../../services/labels";
import type { AlertsPoint, Period, TimelinePoint } from "../../services/types";
import { Empty } from "../layout";
import { Columns, type Series } from "./charts";

const HOUR = new Intl.DateTimeFormat("fr-FR", { hour: "2-digit", minute: "2-digit" });
const DATE = new Intl.DateTimeFormat("fr-FR", { day: "numeric", month: "short" });

const DECISION_SERIES: Series<TimelinePoint>[] = [
  { name: "autorisés", color: "bg-allow", value: (point) => point.allow },
  { name: "approbation demandée", color: "bg-approval", value: (point) => point.require_approval },
  { name: "refusés", color: "bg-deny", value: (point) => point.deny },
];

// La plus grave en bas : c'est elle qui se compare le mieux d'une colonne à l'autre.
const ALERT_SERIES: Series<AlertsPoint>[] = SEVERITY_ORDER.map((severity) => ({
  name: word(SEVERITIES, severity),
  color: SEVERITY_COLORS[severity],
  value: (point) => point[severity],
}));

/** Date courte sous un axe : l'heure sur un jour, la date au-delà. */
export const tick = (period: Period) => (time: string) =>
  (period === "24h" ? HOUR : DATE).format(new Date(time));

/** Colonnes d'une période : l'heure sur un jour, la date au-delà. */
export function OverTime<Point extends { time: string }>({
  period,
  label,
  points,
  series,
  empty,
}: {
  period: Period;
  label: string;
  points: readonly Point[];
  series: readonly Series<Point>[];
  empty: string;
}) {
  if (!points.some((point) => series.some(({ value }) => value(point) > 0))) {
    return <Empty>{empty}</Empty>;
  }
  return (
    <Columns
      label={label}
      points={points}
      series={series}
      tick={tick(period)}
      detail={moment}
    />
  );
}

export function DecisionsOverTime({
  period,
  points,
}: {
  period: Period;
  points: readonly TimelinePoint[];
}) {
  return (
    <OverTime
      period={period}
      label="Appels d'outils au fil du temps, par décision"
      points={points}
      series={DECISION_SERIES}
      empty="Aucun appel d'outil sur cette période."
    />
  );
}

export function AlertsOverTime({
  period,
  points,
}: {
  period: Period;
  points: readonly AlertsPoint[];
}) {
  return (
    <OverTime
      period={period}
      label="Alertes au fil du temps, par gravité"
      points={points}
      series={ALERT_SERIES}
      empty="Aucune alerte sur cette période."
    />
  );
}

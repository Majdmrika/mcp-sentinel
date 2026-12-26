import type { ReactNode } from "react";

import { DECISIONS, SEVERITIES, STATUSES, word } from "../services/labels";
import type { Decision, IncidentStatus, Severity } from "../services/types";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
};
const DECISION_COLORS: Record<string, string> = {
  allow: "bg-allow",
  require_approval: "bg-approval",
  deny: "bg-deny",
};

/** Pastille de couleur et mot : la couleur ne porte jamais l'information seule. */
export function Dot({ color, children }: { color: string; children: ReactNode }) {
  return (
    <span className="whitespace-nowrap">
      <span aria-hidden className={`mr-1.5 inline-block size-2 rounded-full ${color}`} />
      {children}
    </span>
  );
}

export function SeverityBadge({ value }: { value: Severity }) {
  return <Dot color={SEVERITY_COLORS[value] ?? "bg-low"}>{word(SEVERITIES, value)}</Dot>;
}

export function DecisionBadge({ value, count }: { value: Decision; count?: number }) {
  return (
    <Dot color={DECISION_COLORS[value] ?? "bg-low"}>
      {word(DECISIONS, value)}
      {count !== undefined && <span className="text-soft tabular-nums"> × {count}</span>}
    </Dot>
  );
}

export function StatusBadge({ value }: { value: IncidentStatus }) {
  const style =
    value === "new"
      ? "border-critical text-ink font-medium"
      : value === "in_progress"
        ? "border-accent text-ink"
        : "border-line text-soft";
  return (
    <span className={`inline-block rounded border px-1.5 py-0.5 text-xs whitespace-nowrap ${style}`}>
      {word(STATUSES, value)}
    </span>
  );
}

/** État d'une liaison ou d'un contrôle. */
export function Health({ ok, children }: { ok: boolean; children: ReactNode }) {
  return <Dot color={ok ? "bg-good" : "bg-critical"}>{children}</Dot>;
}

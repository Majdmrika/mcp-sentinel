import {
  Ban,
  Check,
  CircleAlert,
  CircleCheck,
  Hourglass,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";

import { cn } from "../design/cn";
import { DECISIONS, SEVERITIES, STATUSES, word } from "../services/labels";
import type { Decision, IncidentStatus, Priority, Severity } from "../services/types";

/**
 * Une gravité est une jauge, une décision est un signe : les deux ne se confondent pas, même avec
 * des couleurs proches. Le mot est toujours écrit.
 */
const LEVELS: Record<string, readonly [number, string]> = {
  critical: [4, "bg-critical"],
  high: [3, "bg-high"],
  medium: [2, "bg-medium"],
  low: [1, "bg-low"],
};
const BARS = ["h-1", "h-1.5", "h-2", "h-2.5"];

const DECISION_SIGNS: Record<string, readonly [LucideIcon, string]> = {
  allow: [Check, "text-allow"],
  require_approval: [Hourglass, "text-approval"],
  deny: [Ban, "text-deny"],
};

export function SeverityBadge({ value }: { value: Severity }) {
  const [level, color] = LEVELS[value] ?? [0, ""];
  return (
    <span className="inline-flex items-center gap-1.5 self-start whitespace-nowrap">
      <span aria-hidden className="flex items-end gap-0.5">
        {BARS.map((height, index) => (
          <span
            key={height}
            className={cn("w-0.5 rounded-full", height, index < level ? color : "bg-strong")}
          />
        ))}
      </span>
      {word(SEVERITIES, value)}
    </span>
  );
}

function Signed({
  icon: Icon,
  color,
  children,
}: {
  icon: LucideIcon;
  color: string;
  children: ReactNode;
}) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <Icon aria-hidden className={cn("size-3.5 shrink-0", color)} strokeWidth={2.5} />
      <span>{children}</span>
    </span>
  );
}

export function DecisionBadge({ value, count }: { value: Decision; count?: number }) {
  const [icon, color] = DECISION_SIGNS[value] ?? [CircleAlert, "text-low"];
  return (
    <Signed icon={icon} color={color}>
      {word(DECISIONS, value)}
      {count !== undefined && <span className="text-soft tabular-nums"> × {count}</span>}
    </Signed>
  );
}

/** Ordre de traitement. « choisie » : une personne l'a fixée, elle ne suit plus la gravité. */
export function PriorityBadge({ value, chosen }: { value: Priority; chosen: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span
        className={cn(
          "rounded border px-1 font-mono text-xs font-medium",
          value === "P1" ? "border-critical bg-critical/12" : "border-strong",
        )}
      >
        {value}
      </span>
      {chosen && <span className="text-soft text-xs">choisie</span>}
    </span>
  );
}

export function StatusBadge({ value }: { value: IncidentStatus }) {
  const style =
    value === "new"
      ? "border-critical bg-critical/12 text-ink font-medium"
      : value === "in_progress"
        ? "border-accent bg-accent/12 text-ink"
        : "border-line text-soft";
  return (
    <span className={`inline-block rounded-md border px-1.5 py-0.5 text-xs whitespace-nowrap ${style}`}>
      {word(STATUSES, value)}
    </span>
  );
}

const TONES = {
  good: [CircleCheck, "text-good"],
  bad: [CircleAlert, "text-critical"],
  wait: [Hourglass, "text-approval"],
  weak: [TriangleAlert, "text-medium"],
} as const;

/** État d'une chose : bon, mauvais, ou en attente d'une personne. */
export function Sign({ tone, children }: { tone: keyof typeof TONES; children: ReactNode }) {
  const [icon, color] = TONES[tone];
  return (
    <Signed icon={icon} color={color}>
      {children}
    </Signed>
  );
}

/** État d'une liaison ou d'un contrôle. */
export function Health({ ok, children }: { ok: boolean; children: ReactNode }) {
  return <Sign tone={ok ? "good" : "bad"}>{children}</Sign>;
}

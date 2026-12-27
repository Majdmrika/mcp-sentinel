import { useEffect, useState } from "react";

import { Answer, CARD, Empty, Page, Panel } from "../../components/layout";
import { PeriodChoice } from "../../components/ui/choice";
import { cn } from "../../design/cn";
import { Link } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { day, moment, plural } from "../../services/format";
import { MATURITIES, word } from "../../services/labels";
import type { Period, Threats } from "../../services/types";
import { AttackGrid } from "./AttackGrid";
import { Tactics } from "./Tactics";

export default function ThreatsPage() {
  const [period, setPeriod] = useState<Period | "all">("30d");
  const threats = useApi<Threats>(`/threats?period=${period}`);
  const loaded = threats.data !== undefined;
  useEffect(() => {
    if (loaded) document.getElementById(window.location.hash.slice(1))?.scrollIntoView();
  }, [loaded]);
  return (
    <Page
      title="Renseignement sur les menaces"
      intro="Ce que MITRE ATLAS publie sur les techniques reconnues par nos règles. Ce contexte aide à comprendre une alerte. Il ne prouve pas une compromission."
      actions={
        <PeriodChoice
          value={period}
          onChange={setPeriod}
          among={["24h", "7d", "30d", "all"] as const}
        />
      }
    >
      <Answer of={threats}>
        {({ techniques, tactics, catalogue }) => (
          <>
            <p className={cn(CARD, "px-4 py-3")}>
              {catalogue ? (
                <>
                  {catalogue.source}, version {catalogue.version} publiée le{" "}
                  {day(catalogue.published)}, {catalogue.techniques} techniques. Récupéré le{" "}
                  {day(catalogue.retrieved)}, à renouveler avant le {day(catalogue.expires)}.
                  {catalogue.expired && <strong> Ce catalogue est périmé.</strong>}
                </>
              ) : (
                "Le catalogue MITRE ATLAS est illisible : aucun contexte n'est affiché."
              )}
            </p>
            {tactics.length > 0 && <Tactics tactics={tactics} />}
            <AttackGrid period={period} />
            {techniques.length === 0 && <Empty>Aucune technique observée sur cette période.</Empty>}
            <div className="grid gap-5 lg:grid-cols-2">
              {techniques.map(({ technique_id, alerts, last_seen, rules, context }) => (
                <div key={technique_id} id={technique_id} className="scroll-mt-20">
                  <Panel
                    title={`${technique_id} ${context.technique_name ?? ""}`}
                    note={
                      <>
                        {plural(alerts, "alerte")}, la dernière le {moment(last_seen)}. Règles :{" "}
                        {rules.map((rule, index) => (
                          <span key={rule}>
                            {index > 0 && ", "}
                            <Link href={withQuery("/alertes", { rule, period })}>{rule}</Link>
                          </span>
                        ))}
                      </>
                    }
                  >
                    {context.summary ? (
                      <>
                        <p lang="en">{context.summary}</p>
                        <p className="text-soft mt-2">
                          Maturité : {word(MATURITIES, context.maturity)}. Tactiques :{" "}
                          <span lang="en">{context.tactics?.join(", ") || "–"}</span>.
                        </p>
                        <Listed title="Parades" items={context.mitigations} />
                        <Listed title="Cas publiés" items={context.cases} />
                        {context.url && (
                          <p className="mt-3">
                            <a href={context.url} target="_blank" rel="noreferrer">
                              Fiche MITRE ATLAS
                            </a>
                          </p>
                        )}
                      </>
                    ) : (
                      <p className="text-soft">
                        {context.status === "unavailable"
                          ? "Catalogue illisible : rien à dire de cette technique."
                          : "Cette technique est absente du catalogue."}
                      </p>
                    )}
                  </Panel>
                </div>
              ))}
            </div>
          </>
        )}
      </Answer>
    </Page>
  );
}

function Listed({ title, items = [] }: { title: string; items?: string[] | undefined }) {
  if (items.length === 0) return null;
  return (
    <details className="mt-3">
      <summary className="cursor-pointer">
        {title} ({items.length})
      </summary>
      <ul lang="en" className="mt-1 list-disc pl-5">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </details>
  );
}

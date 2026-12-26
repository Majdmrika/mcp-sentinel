import { useState } from "react";

import { DecisionsOverTime, OverTime } from "../../components/charts/overTime";
import { Answer, Panel } from "../../components/layout";
import { Select } from "../../components/ui/select";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import type { HistoryPoint, Period } from "../../services/types";

/** Comportement de la passerelle au fil du temps, pour tous ou pour un agent et un outil. */
export function History({
  period,
  agents,
  tools,
}: {
  period: Period;
  agents: readonly string[];
  tools: readonly string[];
}) {
  const [agent, setAgent] = useState("");
  const [tool, setTool] = useState("");
  const history = useApi<HistoryPoint[]>(
    withQuery("/monitoring/history", { period, agent, tool }),
    60,
  );
  return (
    <Panel title="Comportement au fil du temps" note="Source : Splunk">
      <div className="mb-5 grid max-w-xl grid-cols-2 gap-3">
        <Select
          label="Agent"
          all="Tous"
          value={agent}
          onChange={setAgent}
          options={agents.map((name) => [name, name] as const)}
        />
        <Select
          label="Outil"
          all="Tous"
          value={tool}
          onChange={setTool}
          options={tools.map((name) => [name, name] as const)}
        />
      </div>
      <Answer of={history}>
        {(points) => (
          <div className="grid gap-x-8 gap-y-6 lg:grid-cols-3">
            <section>
              <h3 className="mb-2 font-medium">Appels et décisions</h3>
              <DecisionsOverTime period={period} points={points} />
            </section>
            <section>
              <h3 className="mb-2 font-medium">Risque le plus haut, sur 100</h3>
              <OverTime
                period={period}
                label="Risque le plus haut au fil du temps"
                points={points}
                series={[
                  { name: "risque", color: "bg-high", value: (point) => point.risk ?? 0 },
                ]}
                empty="Aucun appel risqué sur cette période."
              />
            </section>
            <section>
              <h3 className="mb-2 font-medium">Temps de réponse, en millisecondes</h3>
              <OverTime
                period={period}
                label="Temps de réponse au fil du temps"
                points={points}
                series={[
                  {
                    name: "95 % des appels sous",
                    color: "bg-accent",
                    value: (point) => Math.round(point.latency ?? 0),
                  },
                ]}
                empty="Aucun outil exécuté sur cette période."
              />
            </section>
          </div>
        )}
      </Answer>
    </Panel>
  );
}

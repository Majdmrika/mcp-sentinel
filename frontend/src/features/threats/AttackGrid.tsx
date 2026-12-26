import { HeatTable } from "../../components/charts/HeatTable";
import { tick } from "../../components/charts/overTime";
import { Answer, Empty, Panel } from "../../components/layout";
import { Link } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../services/api";
import { moment } from "../../services/format";
import { ATTACKS, word } from "../../services/labels";
import type { AttackGrid as Grid, Period } from "../../services/types";

/** Quand chaque type d'attaque a été vu : une vague se distingue d'un bruit de fond. */
export function AttackGrid({ period }: { period: Period | "all" }) {
  const shown = period === "all" ? "30d" : period;
  const grid = useApi<Grid>(`/alerts/attacks?period=${shown}`);
  return (
    <Panel
      title="Types d'attaque au fil du temps"
      note={`Nombre d'alertes. Une alerte qui porte deux types compte dans les deux lignes.${
        period === "all" ? " Les 30 derniers jours seulement." : ""
      }`}
      flush
    >
      <Answer of={grid}>
        {({ times, attacks }) =>
          attacks.length === 0 ? (
            <Empty>Aucune alerte sur cette période.</Empty>
          ) : (
            <HeatTable
              label="Alertes par type d'attaque et par moment"
              corner="Type d'attaque"
              times={times}
              tick={tick(shown)}
              detail={moment}
              rows={attacks.map(({ attack, counts }) => ({
                key: attack ?? "",
                name: attack ? (
                  <Link href={withQuery("/alertes", { attack, period: shown })}>
                    {word(ATTACKS, attack)}
                  </Link>
                ) : (
                  <span className="text-soft">sans type indiqué</span>
                ),
                counts,
              }))}
            />
          )
        }
      </Answer>
    </Panel>
  );
}

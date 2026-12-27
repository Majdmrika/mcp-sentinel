import { Sign } from "../../components/badges";
import { Answer, Panel } from "../../components/layout";
import { Link } from "../../hooks/route";
import { useApi } from "../../hooks/useApi";
import { moment } from "../../services/format";
import { SERVICES, word } from "../../services/labels";
import type { Service } from "../../services/types";

const TONES = { up: "good", degraded: "weak", down: "bad" } as const;
const STATES = { up: "en marche", degraded: "gêné", down: "arrêté" } as const;

/** Chaque service, d'après son propre signe de vie ou sa réponse à l'instant. */
export function Services({ unapproved }: { unapproved: boolean }) {
  const services = useApi<Service[]>("/monitoring/services", 30);
  const working = services.data?.filter(({ state }) => state === "up").length;
  return (
    <Panel
      title="Services"
      actions={
        services.data && (
          <span className="text-soft">
            {working} sur {services.data.length} en marche
          </span>
        )
      }
    >
      <Answer of={services}>
        {(found) => (
          <ul className="grid grid-cols-1 gap-x-6 gap-y-2.5 sm:grid-cols-2 xl:grid-cols-4">
            {found.map(({ name, state, detail, seen_at }) => (
              <li key={name} title={seen_at ? `Dernier signe : ${moment(seen_at)}` : undefined}>
                <Sign tone={TONES[state]}>
                  {word(SERVICES, name)}
                  <span className={state === "up" ? "sr-only" : "text-soft"}> {STATES[state]}</span>
                </Sign>
                {detail && <span className="text-soft block pl-5 text-xs">{detail}</span>}
              </li>
            ))}
          </ul>
        )}
      </Answer>
      {unapproved && (
        <p className="mt-3">
          Tant qu'une personne n'a pas relu et approuvé les règles d'accès, tout appel d'outil est
          refusé. <Link href="/regles">Relire les règles</Link>
        </p>
      )}
    </Panel>
  );
}

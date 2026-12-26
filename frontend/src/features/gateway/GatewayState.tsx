import { Health } from "../../components/badges";
import { CARD } from "../../components/layout";
import { cn } from "../../design/cn";
import { Link } from "../../hooks/route";
import { GATEWAY_CHECKS, word } from "../../services/labels";
import type { GatewayState as State } from "../../services/types";

/** Ce que la passerelle dit d'elle-même. Il lui manque une seule chose, et elle refuse tout. */
export function GatewayState({ state }: { state: State }) {
  const checks = Object.entries(state.checks);
  const missing = checks.filter(([, ok]) => !ok);
  return (
    <section className={cn(CARD, "flex flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3")}>
      <h2 className="font-semibold">Passerelle MCP</h2>
      {!state.reachable && <Health ok={false}>ne répond pas</Health>}
      {checks.map(([name, ok]) => (
        <Health key={name} ok={ok}>
          {word(GATEWAY_CHECKS, name)}
          {!ok && " : non"}
        </Health>
      ))}
      {missing.some(([name]) => name === "policy") && (
        <p className="w-full">
          Tant qu'une personne n'a pas relu et approuvé les règles d'accès, tout appel d'outil est
          refusé. <Link href="/regles">Relire les règles</Link>
        </p>
      )}
    </section>
  );
}

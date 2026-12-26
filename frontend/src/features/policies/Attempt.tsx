import { useState, type FormEvent } from "react";

import { DecisionBadge, Sign } from "../../components/badges";
import { Facts, Panel } from "../../components/layout";
import { Button } from "../../components/ui/button";
import { Field, FIELD } from "../../components/ui/field";
import { Select } from "../../components/ui/select";
import { post } from "../../services/api";
import { OPERATIONS, REASONS, SENSITIVITIES, word } from "../../services/labels";
import type { Policies, Trial } from "../../services/types";

/** Demande imaginée, posée au vrai moteur de règles. Aucun outil n'est appelé. */
export function Attempt({ rights, tools }: Pick<Policies, "rights" | "tools">) {
  const [asked, setAsked] = useState({ agent: "", user: "", tool: "", target: "" });
  const [advice, setAdvice] = useState<Trial>();
  const [problem, setProblem] = useState<string>();
  const [busy, setBusy] = useState(false);
  const users = [...new Set(Object.values(rights.agents).flatMap((agent) => agent.users))];
  const target = tools[asked.tool]?.target ?? null;
  const missing = !asked.agent || !asked.user || !asked.tool || (target && !asked.target.trim());

  function change(changes: Partial<typeof asked>) {
    setAsked((kept) => ({ ...kept, ...changes }));
    // Un avis ne vaut que pour la demande qui l'a obtenu.
    setAdvice(undefined);
    setProblem(undefined);
  }

  async function send(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setProblem(undefined);
    try {
      const { agent, user, tool } = asked;
      const body = { agent, user, tool, ...(target && { target: asked.target.trim() }) };
      setAdvice(await post<Trial>("/policies/trial", body));
    } catch (error) {
      setProblem((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const pairs = (names: string[]) => names.toSorted().map((name) => [name, name] as const);
  return (
    <Panel
      title="Essayer une demande"
      note="Le moteur de règles donne son avis. Aucun outil n'est appelé, aucun droit n'est donné, et l'essai est inscrit au journal."
    >
      <form
        aria-label="Essayer une demande"
        onSubmit={(event) => void send(event)}
        className="grid items-end gap-3 sm:grid-cols-2 xl:grid-cols-5"
      >
        <Select
          label="Agent"
          value={asked.agent}
          onChange={(agent) => change({ agent })}
          options={pairs(Object.keys(rights.agents))}
        />
        <Select
          label="Pour"
          value={asked.user}
          onChange={(user) => change({ user })}
          options={pairs(users)}
        />
        <Select
          label="Outil"
          value={asked.tool}
          onChange={(tool) => change({ tool, target: "" })}
          options={pairs(Object.keys(tools))}
        />
        <Field label={target ? `Cible (${target})` : "Cible"}>
          <input
            value={asked.target}
            maxLength={200}
            disabled={!target}
            placeholder={target ? undefined : "cet outil n'en a pas"}
            onChange={({ target: input }) => change({ target: input.value })}
            className={`${FIELD} disabled:opacity-60`}
          />
        </Field>
        <Button type="submit" kind="primary" disabled={busy || Boolean(missing)}>
          {busy ? "En cours…" : "Demander l'avis"}
        </Button>
      </form>
      {problem && (
        <p role="alert" className="border-critical mt-4 border-l-2 pl-3">
          {problem}
        </p>
      )}
      {advice && (
        <section aria-live="polite" aria-label="Avis des règles" className="border-line mt-4 border-t pt-4">
          <Facts
            items={{
              "Avis": <DecisionBadge value={advice.decision} />,
              "Motif": word(REASONS, advice.reason),
              "Ressource": advice.resource ?? "–",
              "Opération": word(OPERATIONS, advice.operation),
              "Sensibilité": word(SENSITIVITIES, advice.sensitivity),
            }}
          />
          <p className="text-soft mt-3 text-xs">
            Un vrai appel passerait aussi par l'analyse de son contenu, le risque de la session et le
            nombre d'appels permis.
          </p>
          {!advice.approved && (
            <p className="mt-2">
              <Sign tone="bad">
                La passerelle refuserait quand même : ces règles ne sont pas approuvées.
              </Sign>
            </p>
          )}
          {advice.quarantined && (
            <p className="mt-2">
              <Sign tone="bad">La passerelle refuserait quand même : outil en quarantaine.</Sign>
            </p>
          )}
        </section>
      )}
    </Panel>
  );
}

import { Gesture } from "../../components/Gesture";
import { CARD, Facts } from "../../components/layout";
import { notify } from "../../components/ui/toast";
import { cn } from "../../design/cn";
import { Link } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { post } from "../../services/api";
import { moment } from "../../services/format";
import { RESPONSES, word } from "../../services/labels";
import type { ResponseAction } from "../../services/types";

/** Une réponse préparée par l'automatisation. Elle n'est exécutée que si une personne l'approuve. */
export function Response({
  response,
  incident,
  waiting = response.decision === null,
  done,
}: {
  response: ResponseAction;
  incident?: { number: number; title: string };
  waiting?: boolean;
  done: () => void;
}) {
  const session = useSession();
  return (
    <section
      aria-label={`Réponse ${response.number}`}
      className={cn(CARD, "flex flex-col gap-3 p-4")}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="font-semibold">
          {response.number}. {word(RESPONSES, response.kind)} : {response.target}
        </h3>
        {incident && (
          <Link href={`/incidents/${incident.number}`}>
            Incident {incident.number}, {incident.title}
          </Link>
        )}
      </div>
      <p>{response.reason}</p>
      {response.decision ? (
        <Facts
          items={{
            [response.decision === "approved" ? "Approuvée par" : "Refusée par"]: `${response.decided_by ?? "–"}, ${moment(response.decided_at)}`,
            "Motif": response.decision_reason ?? "–",
            "Résultat": response.outcome ?? "rien n'a été exécuté",
          }}
        />
      ) : (
        <>
          <p className="text-soft">
            Proposée le {moment(response.proposed_at)}. Rien n'est exécuté sans accord.
          </p>
          {waiting && session.may("analyst") && (
            <div className="flex flex-wrap gap-2">
              <Gesture
                label="Approuver"
                explain={`Tous les jetons de ${response.target} seront révoqués aussitôt. Un jeton révoqué ne peut pas être remis en service : il faudra en créer un autre.`}
                confirm="Révoquer les jetons"
                danger
                primary
                submit={({ reason }) =>
                  post<{ outcome: string }>(`/responses/${response.number}/approve`, { reason })
                }
                done={(result) => {
                  const { outcome } = result as { outcome: string };
                  notify(`Réponse ${response.number} exécutée : ${outcome}.`);
                  done();
                }}
              />
              <Gesture
                label="Refuser"
                explain="La proposition est abandonnée. Rien n'est exécuté."
                submit={({ reason }) => post(`/responses/${response.number}/refuse`, { reason })}
                done={() => {
                  notify(`Réponse ${response.number} refusée.`);
                  done();
                }}
              />
            </div>
          )}
        </>
      )}
    </section>
  );
}

import { Health, Sign } from "../../components/badges";
import { Gesture } from "../../components/Gesture";
import { Answer, Facts, Page, Panel } from "../../components/layout";
import { Table } from "../../components/ui/table";
import { notify } from "../../components/ui/toast";
import { useSession } from "../../hooks/session";
import { useApi } from "../../hooks/useApi";
import { post } from "../../services/api";
import { moment } from "../../services/format";
import { OPERATIONS, REASONS, SENSITIVITIES, word } from "../../services/labels";
import type { Approval, Policies } from "../../services/types";
import { Attempt } from "./Attempt";
import { Matrix } from "./Matrix";

export default function PoliciesPage() {
  const { may } = useSession();
  const policies = useApi<Policies>("/policies", 30);
  const approvals = useApi<Approval[]>("/approvals", 10);
  function done(text: string) {
    notify(text);
    policies.reload();
    approvals.reload();
  }
  return (
    <Page
      title="Règles d'accès"
      intro="Qui peut faire quoi. Tout ce qui n'est pas permis est refusé. Les règles sont des fichiers du dépôt : la console les montre et les fait approuver, elle ne les modifie pas."
    >
      <Answer of={approvals}>
        {(rows) =>
          rows.length === 0 ? null : (
            <>
              {rows.map((approval) => (
                <Waiting key={approval.approval_id} approval={approval} done={done} />
              ))}
            </>
          )
        }
      </Answer>
      <Answer of={policies}>
        {(current) => (
          <>
            <Version current={current} done={done} />
            {current.quarantines.map((blocked) => (
              <Quarantine key={blocked.tool} blocked={blocked} done={done} />
            ))}
            <Matrix rights={current.rights} tools={Object.keys(current.tools)} />
            {may("admin") && <Attempt rights={current.rights} tools={current.tools} />}
            <Panel title="Droits de chaque agent" flush>
              <Table
                label="Droits"
                rows={Object.entries(current.rights.agents)}
                id={([agent]) => agent}
                empty="Aucun agent déclaré."
                columns={[
                  { title: "Agent", cell: ([agent]) => agent },
                  { title: "Rôle", cell: ([, { role }]) => role },
                  { title: "Pour", cell: ([, { users }]) => users.join(", ") },
                  {
                    title: "Peut",
                    wide: true,
                    cell: ([, { role }]) => (
                      <ul className="flex flex-col gap-1">
                        {current.rights.roles[role]?.permissions.map((permission) => (
                          <li key={permission.tool + permission.resources.join()}>
                            {word(OPERATIONS, permission.operation)} avec{" "}
                            <code className="text-xs">{permission.tool}</code>
                            {permission.resources.length > 0 && (
                              <span className="text-soft">
                                {" "}
                                : {permission.resources.join(", ")}
                              </span>
                            )}
                          </li>
                        ))}
                      </ul>
                    ),
                  },
                ]}
              />
            </Panel>
            <Panel title="Outils connus des règles" flush>
              <Table
                label="Outils connus"
                rows={Object.entries(current.tools)}
                id={([tool]) => tool}
                empty="Inventaire illisible : tous les outils sont refusés."
                columns={[
                  { title: "Outil", cell: ([tool]) => <code className="text-xs">{tool}</code> },
                  {
                    title: "Opération",
                    cell: ([, { operation }]) => word(OPERATIONS, operation),
                  },
                  {
                    title: "Sensibilité",
                    wide: true,
                    cell: ([, { sensitivity }]) => word(SENSITIVITIES, sensitivity),
                  },
                ]}
              />
            </Panel>
            <Panel title="Texte des règles en service">
              {Object.entries(current.content).map(([name, text]) => (
                <details key={name} className="mt-1">
                  <summary className="cursor-pointer py-1 font-mono text-xs">{name}</summary>
                  <Source text={text} />
                </details>
              ))}
            </Panel>
          </>
        )}
      </Answer>
    </Page>
  );
}

function Source({ text }: { text: string }) {
  return (
    <pre className="bg-page border-line mt-2 max-h-96 w-full overflow-auto rounded-md border p-3 text-xs">
      {text}
    </pre>
  );
}

function Version({ current, done }: { current: Policies; done: (outcome: string) => void }) {
  const session = useSession();
  const last = current.last_approval;
  return (
    <Panel
      title="Version en service"
      actions={
        <Health ok={current.approved}>{current.approved ? "approuvée" : "non approuvée"}</Health>
      }
    >
      <Facts
        items={{
          "Empreinte": <code className="text-xs break-all">{current.fingerprint}</code>,
          "Dernière approbation": last ? `${moment(last.approved_at)}, par ${last.approved_by}` : "aucune",
          ...(last && { Motif: last.reason }),
        }}
      />
      {!current.approved && (
        <div className="mt-4 flex flex-col items-start gap-3">
          <p>
            La passerelle refuse tout tant que cette version n'est pas approuvée. Voici ce qui change
            par rapport à la dernière version approuvée.
          </p>
          <Source text={current.changes} />
          {session.may("admin") ? (
            <Gesture
              label="Approuver cette version"
              explain="Après lecture seulement. La passerelle appliquera ces règles dès sa prochaine demande. Votre mot de passe est demandé à nouveau."
              confirm="Approuver les règles"
              danger
              primary
              inputs={[
                { name: "reason", label: "Motif", maxLength: 200 },
                { name: "password", label: "Votre mot de passe", kind: "password" },
              ]}
              submit={({ reason, password }) =>
                post("/policies/approve", { fingerprint: current.fingerprint, reason, password })
              }
              done={() => done("Règles approuvées.")}
            />
          ) : (
            <p className="text-soft">Seul un compte d'administration peut approuver des règles.</p>
          )}
        </div>
      )}
    </Panel>
  );
}

function Waiting({ approval, done }: { approval: Approval; done: (outcome: string) => void }) {
  const session = useSession();
  const answer = (value: "granted" | "refused") => (values: Record<string, string>) =>
    post(`/approvals/${approval.approval_id}`, { answer: value, reason: values.reason });
  return (
    <Panel
      title={`${approval.agent_id} demande un accord`}
      actions={<Sign tone="wait">jusqu'au {moment(approval.expires_at)}</Sign>}
    >
      <Facts
        items={{
          "Pour": approval.user_id,
          "Outil": <code className="text-xs">{approval.tool}</code>,
          "Ressource": approval.resource ?? "–",
          "Pourquoi un accord": word(REASONS, approval.reason),
          "Risque": `${approval.risk_score} sur 100`,
          "Arguments": <code className="text-xs break-all whitespace-pre-wrap">
              {approval.details.arguments}
            </code>,
        }}
      />
      {session.may("analyst") && (
        <div className="mt-4 flex flex-wrap gap-2">
          <Gesture
            label="Autoriser"
            explain="L'agent pourra faire cette action une seule fois, avec ces arguments exacts."
            confirm="Autoriser une fois"
            danger
            primary
            submit={answer("granted")}
            done={() => done("Action autorisée une fois.")}
          />
          <Gesture
            label="Refuser"
            explain="L'agent recevra un refus."
            submit={answer("refused")}
            done={() => done("Action refusée.")}
          />
        </div>
      )}
    </Panel>
  );
}

function Quarantine({
  blocked,
  done,
}: {
  blocked: Policies["quarantines"][number];
  done: (outcome: string) => void;
}) {
  const session = useSession();
  return (
    <Panel
      title={`${blocked.tool} est en quarantaine`}
      actions={<Sign tone="bad">depuis le {moment(blocked.quarantined_at)}</Sign>}
    >
      <p className="mb-3">
        Sa définition n'est plus celle qui a été approuvée. Un outil modifié peut cacher des
        instructions destinées à l'agent.
      </p>
      <Facts
        items={{
          "Serveur": blocked.server,
          "Empreinte approuvée": <code className="text-xs">{blocked.approved_hash}</code>,
          "Empreinte observée": <code className="text-xs">{blocked.observed_hash}</code>,
        }}
      />
      {session.may("admin") && (
        <div className="mt-4">
          <Gesture
            label="Lever la quarantaine"
            explain="À faire après avoir vérifié que l'outil est revenu à sa définition approuvée. S'il est toujours modifié, il sera remis en quarantaine au prochain appel."
            danger
            submit={({ reason }) =>
              post(`/quarantines/${encodeURIComponent(blocked.tool)}/release`, { reason })
            }
            done={() => done(`Quarantaine de ${blocked.tool} levée.`)}
          />
        </div>
      )}
    </Panel>
  );
}

import { Sign } from "../../components/badges";
import { Answer, Page, Panel } from "../../components/layout";
import { Table } from "../../components/ui/table";
import { useApi } from "../../hooks/useApi";
import { moment, plural } from "../../services/format";
import { ROLES, word } from "../../services/labels";
import type { Administration } from "../../services/types";

export default function AdministrationPage() {
  const state = useApi<Administration>("/administration", 30);
  return (
    <Page
      title="Comptes et sessions"
      intro="Qui peut entrer dans la console, et qui y est entré. Un compte se crée, change de mot de passe ou se désactive avec la commande d'administration : la console n'en a pas le droit, même si elle était détournée."
    >
      <Answer of={state}>
        {({ accounts, sessions, idle_minutes, limit_hours }) => (
          <>
            <Panel
              title={plural(accounts.length, "compte")}
              note={
                <>
                  Commande : <code>docker compose run --rm admin users --help</code>
                </>
              }
              flush
            >
              <Table
                label="Comptes"
                rows={accounts}
                id={(row) => row.name}
                empty="Aucun compte."
                columns={[
                  { title: "Compte", wide: true, sort: (row) => row.name, cell: (row) => row.name },
                  {
                    title: "Rôle",
                    sort: (row) => row.role,
                    cell: (row) => word(ROLES, row.role),
                  },
                  {
                    title: "État",
                    sort: (row) => row.disabled_at,
                    cell: (row) =>
                      row.disabled_at ? (
                        <Sign tone="bad">désactivé le {moment(row.disabled_at)}</Sign>
                      ) : (
                        <Sign tone="good">actif</Sign>
                      ),
                  },
                  {
                    title: "Créé",
                    sort: (row) => Date.parse(row.created_at),
                    cell: (row) => `${moment(row.created_at)}, par ${row.created_by}`,
                  },
                  {
                    title: "Dernière activité",
                    sort: (row) => (row.last_seen_at ? Date.parse(row.last_seen_at) : null),
                    cell: (row) => (row.last_seen_at ? moment(row.last_seen_at) : "jamais"),
                  },
                ]}
              />
            </Panel>
            <Panel
              title={plural(sessions.length, "session ouverte", "sessions ouvertes")}
              note={`Une session se ferme après ${idle_minutes} minutes sans activité, et au bout de ${limit_hours} heures dans tous les cas.`}
              flush
            >
              <Table
                label="Sessions ouvertes"
                rows={sessions}
                id={(row) => `${row.name} ${row.created_at}`}
                empty="Aucune session ouverte."
                columns={[
                  {
                    title: "Compte",
                    wide: true,
                    cell: (row) => (
                      <>
                        {row.name}
                        {row.current && <span className="text-soft"> (cette fenêtre)</span>}
                      </>
                    ),
                  },
                  { title: "Ouverte", cell: (row) => moment(row.created_at) },
                  { title: "Dernière activité", cell: (row) => moment(row.last_seen_at) },
                  { title: "Fin au plus tard", cell: (row) => moment(row.expires_at) },
                ]}
              />
            </Panel>
          </>
        )}
      </Answer>
    </Page>
  );
}

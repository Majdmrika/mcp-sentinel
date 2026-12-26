import { useEffect, useState, type ReactNode } from "react";

import { Link, useRoute } from "../hooks/route";
import { useSession } from "../hooks/session";
import { useApi } from "../hooks/useApi";
import { post } from "../services/api";
import { moment, number, plural } from "../services/format";
import { ROLES, word } from "../services/labels";
import type { Listed, Notification } from "../services/types";
import { SeverityBadge } from "./badges";
import { Button, Empty, Problem } from "./layout";

const MENU = [
  ["/", "Vue d'ensemble"],
  ["/alertes", "Alertes de sécurité"],
  ["/incidents", "Incidents"],
  ["/evenements", "Événements"],
  ["/surveillance", "Agents et serveurs MCP"],
  ["/menaces", "Renseignement"],
  ["/regles", "Règles d'accès"],
  ["/splunk", "Intégration Splunk"],
  ["/rapports", "Rapports"],
] as const;

/** Cadre de toutes les pages : menu, personne connectée, messages. */
export function Shell({ children }: { children: ReactNode }) {
  const { path } = useRoute();
  const session = useSession();
  const [menu, setMenu] = useState(false);
  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      <a
        href="#contenu"
        className="bg-surface sr-only z-30 rounded-md p-3 focus:not-sr-only focus:absolute"
      >
        Aller au contenu
      </a>
      <aside className="border-line bg-surface shrink-0 border-b lg:sticky lg:top-0 lg:h-screen lg:w-60 lg:border-r lg:border-b-0 print:hidden">
        <div className="flex items-center justify-between px-4 py-3 lg:py-5">
          <Link href="/" className="text-ink flex items-center gap-2.5 font-semibold no-underline!">
            <Mark />
            MCP Sentinel
          </Link>
          <span className="lg:hidden">
            <Button onClick={() => setMenu(!menu)}>{menu ? "Fermer le menu" : "Menu"}</Button>
          </span>
        </div>
        <nav aria-label="Pages de la console" className={`${menu ? "" : "hidden"} pb-3 lg:block`}>
          <ul>
            {MENU.map(([href, name]) => {
              const here = href === "/" ? path === "/" : path.startsWith(href);
              return (
                <li key={href}>
                  <Link
                    href={href}
                    aria-current={here ? "page" : undefined}
                    onClick={() => setMenu(false)}
                    className="text-soft hover:text-ink aria-[current=page]:border-accent aria-[current=page]:bg-raised aria-[current=page]:text-ink block border-l-3 border-transparent px-4 py-2 no-underline! aria-[current=page]:font-medium"
                  >
                    {name}
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="border-line bg-surface sticky top-0 z-20 flex items-center justify-between gap-3 border-b px-4 py-2 sm:px-6 print:hidden">
          <p className="text-soft min-w-0 text-xs">
            <span className="sm:hidden">Données fictives</span>
            <span className="hidden sm:inline">
              Laboratoire : agents, personnes et documents sont fictifs
            </span>
          </p>
          <div className="flex items-center gap-3">
            <Messages />
            <span className="text-soft hidden text-xs sm:inline">
              <span className="text-ink font-medium">{session.name}</span>,{" "}
              {word(ROLES, session.role)}
            </span>
            <Button onClick={session.signOut}>Se déconnecter</Button>
          </div>
        </header>
        <div id="contenu" tabIndex={-1} className="outline-none">
          {children}
        </div>
      </div>
    </div>
  );
}

function Mark() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden className="text-accent size-6 fill-none stroke-current">
      <path d="M12 2.5 20 6v5.5c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10V6z" strokeWidth="1.8" />
      <path d="M8 12h3l1.5-3.5L14 15l1-3h1.5" strokeWidth="1.6" strokeLinejoin="round" />
    </svg>
  );
}

function Messages() {
  const session = useSession();
  const [open, setOpen] = useState(false);
  const { data, error, reload } = useApi<Listed<"messages", Notification>>("/notifications", 30);
  const [failure, setFailure] = useState<string>();
  const { messages = [], total = 0 } = data ?? {};
  const last = messages[0];
  const first = messages.at(-1);

  useEffect(() => {
    if (!open) return undefined;
    const close = ({ key }: KeyboardEvent) => key === "Escape" && setOpen(false);
    document.addEventListener("keydown", close);
    return () => document.removeEventListener("keydown", close);
  }, [open]);

  async function markRead() {
    if (!last || !first) return;
    try {
      await post("/notifications/read", {
        since: first.notification_id,
        up_to: last.notification_id,
      });
      setFailure(undefined);
      reload();
    } catch (problem) {
      setFailure((problem as Error).message);
    }
  }

  return (
    <div className="relative">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="border-line hover:bg-raised flex items-center gap-2 rounded-md border px-3 py-1.5 font-medium"
      >
        Messages{" "}
        {total > 0 && (
          <span className="rounded-full bg-[#c42f30] px-1.5 text-xs text-white tabular-nums">
            {number(total)}
          </span>
        )}
      </button>
      {open && (
        <section
          aria-label="Messages non lus"
          className="border-line bg-surface absolute right-0 mt-2 max-h-[70vh] w-96 max-w-[90vw] overflow-auto rounded-lg border shadow-xl"
        >
          {error ? (
            <Problem error={error} retry={reload} />
          ) : total === 0 ? (
            <Empty>Aucun message non lu.</Empty>
          ) : (
            <>
              <ul>
                {messages.map((message) => (
                  <li key={message.notification_id} className="border-line border-b px-4 py-3">
                    <div className="text-soft mb-1 flex justify-between text-xs">
                      <SeverityBadge value={message.severity} />
                      {moment(message.created_at)}
                    </div>
                    <Link
                      href={`/incidents/${message.incident_number}`}
                      onClick={() => setOpen(false)}
                    >
                      {message.message}
                    </Link>
                  </li>
                ))}
              </ul>
              {messages.length < total && (
                <p className="text-soft px-4 pt-3">
                  {plural(total - messages.length, "message plus ancien", "messages plus anciens")}{" "}
                  : marquez ceux-ci comme lus pour les voir.
                </p>
              )}
              {failure && (
                <p role="alert" className="px-4 pt-3">
                  {failure}
                </p>
              )}
              {session.may("analyst") && (
                <div className="p-3 text-right">
                  <Button onClick={() => void markRead()}>Marquer ces messages comme lus</Button>
                </div>
              )}
            </>
          )}
        </section>
      )}
    </div>
  );
}

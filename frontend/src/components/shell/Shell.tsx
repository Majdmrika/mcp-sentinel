import { FlaskConical, Menu as Burger, PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";

import { cn } from "../../design/cn";
import { useWide } from "../../design/wide";
import { Link } from "../../hooks/route";
import { follow } from "../../services/live";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";
import { Tooltip } from "../ui/tooltip";
import { Account } from "./Account";
import { Live } from "./Live";
import { Mark } from "./Mark";
import { Messages } from "./Messages";
import { Navigation } from "./Navigation";
import { Offline } from "./Offline";
import { Search } from "./Search";
import { useWaiting } from "./waiting";

/** Cadre de toutes les pages : menu, recherche, messages, personne connectée. */
export function Shell({ children }: { children: ReactNode }) {
  const [wide, setWide] = useWide();
  const [drawer, setDrawer] = useState(false);
  const client = useQueryClient();
  const waiting = useWaiting();
  useEffect(() => follow(client), [client]);
  const folding = wide ? "Réduire le menu" : "Déplier le menu";
  return (
    <div className="flex min-h-screen">
      <a
        href="#contenu"
        className="bg-surface sr-only z-30 rounded-md p-3 focus:not-sr-only focus:absolute"
      >
        Aller au contenu
      </a>
      <aside
        className={cn(
          "border-line bg-surface sticky top-0 flex h-screen shrink-0 flex-col border-r transition-[width] duration-200 max-md:hidden print:hidden",
          wide ? "w-60" : "w-16",
        )}
      >
        <Link
          href="/"
          aria-label="MCP Sentinel, accueil"
          className={cn(
            "text-ink flex h-14 shrink-0 items-center gap-2.5 font-semibold no-underline!",
            wide ? "px-4" : "justify-center",
          )}
        >
          <Mark />
          {wide && "MCP Sentinel"}
        </Link>
        <div className="min-h-0 flex-1 overflow-y-auto">
          <Navigation narrow={!wide} waiting={waiting} />
        </div>
        <div className={cn("border-line border-t p-2.5", !wide && "flex justify-center")}>
          <Tooltip text={folding}>
            <Button kind="quiet" size="icon" aria-label={folding} onClick={() => setWide(!wide)}>
              {wide ? <PanelLeftClose aria-hidden /> : <PanelLeftOpen aria-hidden />}
            </Button>
          </Tooltip>
        </div>
      </aside>
      <Dialog open={drawer} close={() => setDrawer(false)} title="Menu" hidden place="left">
        <div className="text-ink flex h-14 shrink-0 items-center gap-2.5 px-4 font-semibold">
          <Mark />
          MCP Sentinel
        </div>
        <Navigation onChoose={() => setDrawer(false)} waiting={waiting} />
      </Dialog>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="border-line bg-surface sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b px-3 sm:px-6 print:hidden">
          <div className="flex min-w-0 items-center gap-3">
            <Button
              kind="quiet"
              size="icon"
              aria-label="Menu"
              className="md:hidden"
              onClick={() => setDrawer(true)}
            >
              <Burger aria-hidden />
            </Button>
            <p className="text-soft flex min-w-0 items-center gap-1.5 text-xs">
              <FlaskConical aria-hidden className="size-3.5 shrink-0 max-sm:hidden" />
              <span className="lg:hidden">Données fictives</span>
              <span className="max-lg:hidden">
                Laboratoire : agents, personnes et documents sont fictifs
              </span>
            </p>
          </div>
          <div className="flex items-center gap-1 sm:gap-2">
            <Live />
            <Search />
            <Messages />
            <Account />
          </div>
        </header>
        <Offline />
        <div id="contenu" tabIndex={-1} className="outline-none">
          {children}
        </div>
      </div>
    </div>
  );
}

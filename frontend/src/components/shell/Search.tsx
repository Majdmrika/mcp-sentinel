import { Autocomplete } from "@base-ui/react/autocomplete";
import { FolderOpen, ListTree, Search as Loupe, Siren, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";

import { navigate } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { withQuery } from "../../services/api";
import type { Role } from "../../services/types";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";
import { MENU } from "./menu";

type Target = { href: string; text: string; icon: LucideIcon };

/** Sans accent ni majuscule : « evenements » trouve « Événements ». */
const plain = (text: string) =>
  text
    .normalize("NFD")
    .replace(/\p{Diacritic}/gu, "")
    .toLowerCase();

export function targets(typed: string, may: (role: Role) => boolean = () => true): Target[] {
  const wanted = typed.trim();
  const pages = MENU.flatMap(({ pages: found }) => found)
    .filter(({ name, role }) => (!role || may(role)) && plain(name).includes(plain(wanted)))
    .map(({ href, name, icon }) => ({ href, text: name, icon }));
  if (wanted === "") return pages;
  const number = /^\d{1,9}$/.test(wanted)
    ? [{ href: `/incidents/${wanted}`, text: `Ouvrir l'incident ${wanted}`, icon: FolderOpen }]
    : [];
  return [
    ...number,
    ...pages,
    {
      href: withQuery("/evenements", { text: wanted, period: "7d" }),
      text: `Chercher « ${wanted} » dans les événements`,
      icon: ListTree,
    },
    {
      href: withQuery("/alertes", { agent: wanted, period: "all" }),
      text: `Alertes de l'agent « ${wanted} »`,
      icon: Siren,
    },
  ];
}

/** Aller partout au clavier : Ctrl K, puis quelques lettres. */
export function Search() {
  const { may } = useSession();
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");

  useEffect(() => {
    const listen = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen(true);
      }
    };
    document.addEventListener("keydown", listen);
    return () => document.removeEventListener("keydown", listen);
  }, []);

  function close() {
    setOpen(false);
    setTyped("");
  }

  const found = targets(typed, may);
  return (
    <>
      <Button
        aria-keyshortcuts="Control+K"
        onClick={() => setOpen(true)}
        className="text-soft md:w-64 md:justify-between"
      >
        <span className="flex items-center gap-2">
          <Loupe aria-hidden />
          <span className="max-md:sr-only">Rechercher</span>
        </span>
        <kbd aria-hidden className="border-line rounded border px-1.5 font-sans text-xs max-md:hidden">Ctrl K</kbd>
      </Button>
      <Dialog open={open} close={close} title="Rechercher" hidden place="top">
        <Autocomplete.Root
          inline
          open
          items={found}
          filter={null}
          autoHighlight="always"
          value={typed}
          onValueChange={(value, { reason }) => reason !== "item-press" && setTyped(value)}
          itemToStringValue={(item: Target) => item.text}
        >
          <div className="border-line flex items-center gap-2.5 border-b px-4">
            <Loupe aria-hidden className="text-soft size-4 shrink-0" />
            <Autocomplete.Input
              aria-label="Page, numéro d'incident, agent ou texte"
              placeholder="Page, numéro d'incident, agent ou texte"
              maxLength={120}
              className="placeholder:text-soft min-h-12 w-full bg-transparent pr-8 outline-none"
            />
          </div>
          <Autocomplete.List className="overflow-auto p-1.5">
            {(item: Target) => (
              <Autocomplete.Item
                key={item.href}
                value={item}
                onClick={() => {
                  close();
                  navigate(item.href);
                }}
                className="data-highlighted:bg-raised flex cursor-default items-center gap-2.5 rounded-md px-2.5 py-2 outline-none"
              >
                <item.icon aria-hidden className="text-soft size-4 shrink-0" />
                <span className="min-w-0 truncate">{item.text}</span>
              </Autocomplete.Item>
            )}
          </Autocomplete.List>
        </Autocomplete.Root>
      </Dialog>
    </>
  );
}

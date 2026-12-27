import { Menu } from "@base-ui/react/menu";
import { Check, LogOut, UserRound } from "lucide-react";

import { chooseTheme, THEMES, useTheme, type Theme } from "../../design/theme";
import { useSession } from "../../hooks/session";
import { ROLES, word } from "../../services/labels";
import { buttonClass } from "../ui/button";

const ITEM =
  "data-highlighted:bg-raised flex cursor-default items-center gap-2 rounded-md px-2.5 py-1.5 outline-none";

/** Personne connectée, apparence et déconnexion. */
export function Account() {
  const session = useSession();
  const theme = useTheme();
  return (
    <Menu.Root>
      <Menu.Trigger
        aria-label={`Compte ${session.name}`}
        className={buttonClass({ kind: "quiet" }, "max-sm:px-2")}
      >
        <UserRound aria-hidden />
        <span className="text-ink max-w-40 truncate max-sm:hidden">{session.name}</span>
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Positioner align="end" sideOffset={8} className="z-30 outline-none">
          <Menu.Popup className="border-line bg-surface text-ink w-60 rounded-xl border p-1.5 shadow-2xl outline-none transition-opacity duration-150 data-ending-style:opacity-0 data-starting-style:opacity-0">
            <p className="px-2.5 py-1.5">
              <span className="block truncate font-medium">{session.name}</span>
              <span className="text-soft text-xs">{word(ROLES, session.role)}</span>
            </p>
            <Menu.Separator className="border-line my-1 border-t" />
            <Menu.RadioGroup value={theme} onValueChange={(chosen) => chooseTheme(chosen as Theme)}>
              <Menu.GroupLabel className="text-soft px-2.5 py-1 text-xs">Apparence</Menu.GroupLabel>
              {THEMES.map(([name, text]) => (
                <Menu.RadioItem key={name} value={name} closeOnClick={false} className={ITEM}>
                  <span className="size-4">
                    <Menu.RadioItemIndicator>
                      <Check aria-hidden className="text-accent size-4" />
                    </Menu.RadioItemIndicator>
                  </span>
                  {text}
                </Menu.RadioItem>
              ))}
            </Menu.RadioGroup>
            <Menu.Separator className="border-line my-1 border-t" />
            <Menu.Item onClick={session.signOut} className={ITEM}>
              <LogOut aria-hidden className="size-4" />
              Se déconnecter
            </Menu.Item>
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
}

import { cn } from "../../design/cn";
import { Link, useRoute } from "../../hooks/route";
import { useSession } from "../../hooks/session";
import { number } from "../../services/format";
import { Tooltip } from "../ui/tooltip";
import { MENU } from "./menu";

export function Navigation({
  narrow = false,
  onChoose,
  waiting = {},
}: {
  /** Icônes seules. Le nom reste lu, et s'affiche au survol. */
  narrow?: boolean;
  onChoose?: () => void;
  /** Ce qui attend une personne, par page. */
  waiting?: Record<string, number>;
}) {
  const { path } = useRoute();
  const { may } = useSession();
  return (
    <nav aria-label="Pages de la console" className="flex flex-col gap-4 px-2.5 py-2">
      {MENU.map(({ group, pages }) => (
        <div key={group}>
          <p className={cn("text-soft px-2.5 pb-1 text-xs", narrow && "sr-only")}>{group}</p>
          <ul className="flex flex-col gap-0.5">
            {pages.filter(({ role }) => !role || may(role)).map(({ href, name, icon: Icon }) => {
              const here = href === "/" ? path === "/" : path.startsWith(href);
              const count = waiting[href] ?? 0;
              const link = (
                <Link
                  href={href}
                  aria-label={count > 0 ? `${name}, ${number(count)} à traiter` : name}
                  aria-current={here ? "page" : undefined}
                  onClick={onChoose}
                  className={cn(
                    "text-soft hover:bg-raised/60 hover:text-ink aria-[current=page]:bg-raised aria-[current=page]:text-ink flex min-h-9 items-center gap-2.5 rounded-md px-2.5 no-underline! transition-colors aria-[current=page]:font-medium",
                    narrow && "relative justify-center px-0",
                  )}
                >
                  <Icon aria-hidden className={cn("size-[1.15rem] shrink-0", here && "text-accent")} />
                  {!narrow && <span className="min-w-0 truncate">{name}</span>}
                  {count > 0 && (
                    <span
                      className={cn(
                        "bg-accent/15 text-ink rounded-full px-1.5 text-xs leading-5 tabular-nums",
                        narrow ? "absolute top-0 right-0 text-[0.6875rem] leading-4" : "ml-auto",
                      )}
                    >
                      {count > 99 ? "99+" : count}
                    </span>
                  )}
                </Link>
              );
              return <li key={href}>{narrow ? <Tooltip text={name}>{link}</Tooltip> : link}</li>;
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

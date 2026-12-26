import { cn } from "../../design/cn";
import { Link, useRoute } from "../../hooks/route";
import { Tooltip } from "../ui/tooltip";
import { MENU } from "./menu";

export function Navigation({
  narrow = false,
  onChoose,
}: {
  /** Icônes seules. Le nom reste lu, et s'affiche au survol. */
  narrow?: boolean;
  onChoose?: () => void;
}) {
  const { path } = useRoute();
  return (
    <nav aria-label="Pages de la console" className="flex flex-col gap-4 px-2.5 py-2">
      {MENU.map(({ group, pages }) => (
        <div key={group}>
          <p className={cn("text-soft px-2.5 pb-1 text-xs", narrow && "sr-only")}>{group}</p>
          <ul className="flex flex-col gap-0.5">
            {pages.map(({ href, name, icon: Icon }) => {
              const here = href === "/" ? path === "/" : path.startsWith(href);
              const link = (
                <Link
                  href={href}
                  aria-label={name}
                  aria-current={here ? "page" : undefined}
                  onClick={onChoose}
                  className={cn(
                    "text-soft hover:bg-raised/60 hover:text-ink aria-[current=page]:bg-raised aria-[current=page]:text-ink flex min-h-9 items-center gap-2.5 rounded-md px-2.5 no-underline! transition-colors aria-[current=page]:font-medium",
                    narrow && "justify-center px-0",
                  )}
                >
                  <Icon aria-hidden className={cn("size-[1.15rem] shrink-0", here && "text-accent")} />
                  {!narrow && name}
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

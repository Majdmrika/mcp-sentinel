import { Dialog as Base } from "@base-ui/react/dialog";
import { X } from "lucide-react";
import { useRef, type ReactNode } from "react";

import { cn } from "../../design/cn";
import { Button } from "./button";

const PLACES = {
  center:
    "top-1/2 left-1/2 max-h-[90dvh] w-[min(34rem,calc(100vw-2rem))] -translate-x-1/2 -translate-y-1/2 rounded-xl border p-5 data-ending-style:scale-[0.98] data-starting-style:scale-[0.98]",
  top: "top-[12dvh] left-1/2 max-h-[70dvh] w-[min(38rem,calc(100vw-2rem))] -translate-x-1/2 rounded-xl border data-ending-style:scale-[0.98] data-starting-style:scale-[0.98]",
  left: "inset-y-0 left-0 w-72 max-w-[85vw] border-r data-ending-style:-translate-x-full data-starting-style:-translate-x-full",
};

/** Fenêtre au premier plan. Le clavier y reste jusqu'à sa fermeture. */
export function Dialog({
  open,
  close,
  title,
  hidden = false,
  place = "center",
  children,
}: {
  open: boolean;
  close: () => void;
  title: string;
  /** Titre lu par un lecteur d'écran, sans être affiché. */
  hidden?: boolean;
  place?: keyof typeof PLACES;
  children: ReactNode;
}) {
  const content = useRef<HTMLDivElement>(null);
  return (
    <Base.Root
      open={open}
      onOpenChange={(wanted) => !wanted && close()}
      // Un clic à côté ne doit pas faire perdre un motif en cours de rédaction.
      disablePointerDismissal={place === "center"}
    >
      <Base.Portal>
        <Base.Backdrop className="fixed inset-0 z-40 bg-black/55 transition-opacity duration-150 data-ending-style:opacity-0 data-starting-style:opacity-0" />
        <Base.Popup
          // Le curseur va dans le premier champ, et non sur « Fermer ».
          initialFocus={() =>
            content.current?.querySelector<HTMLElement>("input, textarea, [role=combobox]") ?? true
          }
          className={cn(
            "border-line bg-surface text-ink fixed z-50 flex flex-col overflow-auto shadow-2xl outline-none transition-[opacity,transform,scale] duration-150 data-ending-style:opacity-0 data-starting-style:opacity-0",
            PLACES[place],
          )}
        >
          <header
            className={cn(
              "flex items-start justify-between gap-4",
              // Posé par-dessus : rien ne doit bouger sous le doigt pendant un clic.
              hidden && "absolute top-1.5 right-1.5 z-10",
            )}
          >
            <Base.Title className={hidden ? "sr-only" : "text-base font-semibold"}>{title}</Base.Title>
            <Base.Close render={
                <Button
                  kind="quiet"
                  size="icon"
                  aria-label="Fermer"
                  className={cn(!hidden && "-mt-1.5 -mr-2")}
                />
              }
            >
              <X />
            </Base.Close>
          </header>
          <div ref={content} className="flex min-h-0 flex-col">
            {children}
          </div>
        </Base.Popup>
      </Base.Portal>
    </Base.Root>
  );
}

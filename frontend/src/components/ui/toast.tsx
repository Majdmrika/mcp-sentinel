import { Toast } from "@base-ui/react/toast";
import { Bell, CircleCheck, X } from "lucide-react";
import type { ReactNode } from "react";

import { Link } from "../../hooks/route";
import { Button } from "./button";

/** Page à ouvrir pour s'occuper de ce qui est annoncé. */
type Leads = { href: string };

const manager = Toast.createToastManager<Leads>();

/** Dit qu'un geste a abouti. Un échec, lui, reste affiché là où il s'est produit. */
export function notify(title: string) {
  manager.add({ title, timeout: 8000 });
}

/** Prévient de ce qui vient d'arriver, sans que la personne l'ait demandé. */
export function announce(title: string, href: string) {
  manager.add({ title, timeout: 20_000, data: { href } });
}

export function Toasts({ children }: { children: ReactNode }) {
  return (
    <Toast.Provider toastManager={manager}>
      {children}
      <Toast.Portal>
        <Toast.Viewport className="fixed right-4 bottom-4 z-50 flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2 print:hidden">
          <Stack />
        </Toast.Viewport>
      </Toast.Portal>
    </Toast.Provider>
  );
}

function Stack() {
  const { toasts, close } = Toast.useToastManager<Leads>();
  return toasts.map((toast) => (
    <Toast.Root
      key={toast.id}
      toast={toast}
      className="border-line bg-surface text-ink flex items-start gap-3 rounded-lg border p-3 shadow-xl transition-[opacity,transform] duration-200 data-ending-style:translate-y-2 data-ending-style:opacity-0 data-limited:hidden data-starting-style:translate-y-2 data-starting-style:opacity-0"
    >
      {toast.data ? (
        <>
          <Bell aria-hidden className="text-accent mt-0.5 size-4 shrink-0" />
          <Toast.Title className="min-w-0 flex-1 break-words">
            <Link href={toast.data.href} onClick={() => close(toast.id)}>
              {toast.title}
            </Link>
          </Toast.Title>
        </>
      ) : (
        <>
          <CircleCheck aria-hidden className="text-good mt-0.5 size-4 shrink-0" />
          <Toast.Title className="min-w-0 flex-1 break-words" />
        </>
      )}
      <Toast.Close render={<Button kind="quiet" size="icon" aria-label="Fermer" className="-my-1.5" />}>
        <X />
      </Toast.Close>
    </Toast.Root>
  ));
}

import { Toast } from "@base-ui/react/toast";
import { CircleCheck, X } from "lucide-react";
import type { ReactNode } from "react";

import { Button } from "./button";

const manager = Toast.createToastManager();

/** Dit qu'un geste a abouti. Un échec, lui, reste affiché là où il s'est produit. */
export function notify(title: string) {
  manager.add({ title, timeout: 8000 });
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
  const { toasts } = Toast.useToastManager();
  return toasts.map((toast) => (
    <Toast.Root
      key={toast.id}
      toast={toast}
      className="border-line bg-surface text-ink flex items-start gap-3 rounded-lg border p-3 shadow-xl transition-[opacity,transform] duration-200 data-ending-style:translate-y-2 data-ending-style:opacity-0 data-limited:hidden data-starting-style:translate-y-2 data-starting-style:opacity-0"
    >
      <CircleCheck aria-hidden className="text-good mt-0.5 size-4 shrink-0" />
      <Toast.Title className="min-w-0 flex-1 break-words" />
      <Toast.Close render={<Button kind="quiet" size="icon" aria-label="Fermer" className="-my-1.5" />}>
        <X />
      </Toast.Close>
    </Toast.Root>
  ));
}

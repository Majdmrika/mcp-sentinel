import { useQueryClient } from "@tanstack/react-query";
import { CloudOff } from "lucide-react";
import { useEffect, useRef } from "react";

import { api } from "../../services/api";
import { lastHeard, useLost } from "../../services/connection";
import { refreshAll } from "../../services/query";

const HOUR = new Intl.DateTimeFormat("fr-FR", { timeStyle: "medium" });
const RETRY_SECONDS = 5;

/** La console ne répond plus : ce qui est affiché date. Reprend tout seul. */
export function Offline() {
  const client = useQueryClient();
  const lost = useLost();
  const before = useRef(lost);

  useEffect(() => {
    if (before.current && !lost) refreshAll(client);
    before.current = lost;
    if (!lost) return undefined;
    const timer = window.setInterval(() => {
      api("/health/live", { background: true }).catch(() => {});
    }, RETRY_SECONDS * 1000);
    return () => window.clearInterval(timer);
  }, [client, lost]);

  if (!lost) return null;
  const since = lastHeard();
  return (
    <div
      role="alert"
      className="flex items-center justify-center gap-2 bg-[#c42f30] px-4 py-2 text-center text-white print:hidden"
    >
      <CloudOff aria-hidden className="size-4 shrink-0" />
      La console ne répond plus.
      {since && ` Ce qui est affiché date de ${HOUR.format(since)}.`} Nouvel essai en cours.
    </div>
  );
}

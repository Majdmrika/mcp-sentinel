import { useEffect, useRef } from "react";

import { useApi } from "../../hooks/useApi";
import type { Overview } from "../../services/types";
import { announce } from "../ui/toast";

/** Ce qui attend une personne, compté pour le menu. Une demande d'accord est annoncée : elle expire. */
export function useWaiting(): Record<string, number> {
  const { data } = useApi<Overview>("/overview?period=24h", 30);
  const approvals = data?.waiting.approvals;
  const known = useRef<number>(undefined);
  useEffect(() => {
    if (approvals === undefined) return;
    if (known.current !== undefined && approvals > known.current) {
      announce("Un agent demande un accord pour agir", "/regles");
    }
    known.current = approvals;
  }, [approvals]);
  if (!data) return {};
  const { incidents, responses, quarantines } = data.waiting;
  return { "/incidents": incidents + responses, "/regles": data.waiting.approvals + quarantines };
}

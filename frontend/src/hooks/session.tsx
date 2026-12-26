import { createContext, useContext } from "react";

import type { Role, Session } from "../services/types";

export type SessionContext = Session & { signOut: () => void };

export const Current = createContext<SessionContext | null>(null);

const RANKS: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };

export function useSession() {
  const session = useContext(Current);
  if (!session) throw new Error("Aucune session : page affichée hors de la console");
  return {
    ...session,
    /** Pour cacher ce qui serait refusé. Le contrôle, lui, est fait par le serveur. */
    may: (role: Role) => RANKS[session.role] >= RANKS[role],
  };
}

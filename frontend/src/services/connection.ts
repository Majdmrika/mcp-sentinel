import { useSyncExternalStore } from "react";

/** La console répond-elle ? Une réponse d'erreur compte : le serveur est là. */
type Connection = {
  lost: boolean;
  /** Heure de la dernière réponse, quelle qu'elle soit. */
  heard: Date | undefined;
};

let connection: Connection = { lost: false, heard: undefined };
const listeners = new Set<() => void>();

function change(next: Connection) {
  const told = next.lost !== connection.lost;
  connection = next;
  if (told) for (const listener of listeners) listener();
}

export function answered() {
  change({ lost: false, heard: new Date() });
}

export function silent() {
  change({ ...connection, lost: true });
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Vrai quand la dernière demande n'a eu aucune réponse. */
export function useLost(): boolean {
  return useSyncExternalStore(subscribe, () => connection.lost);
}

export function lastHeard(): Date | undefined {
  return connection.heard;
}

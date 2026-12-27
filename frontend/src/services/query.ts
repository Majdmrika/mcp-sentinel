import { QueryClient } from "@tanstack/react-query";

import { api } from "./api";

export const keyOf = (path: string | null) => ["api", path] as const;

export function createClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // Une panne se montre tout de suite. La relecture suivante la corrigera.
        retry: false,
        // La console est sur ce PC : elle répond même sans accès à Internet.
        networkMode: "always",
        refetchOnReconnect: false,
        refetchOnWindowFocus: false,
      },
    },
  });
}

/** Adresses dont la prochaine lecture est faite par l'écran seul. */
const quiet = new Set<string>();

export function read<T>(path: string): Promise<T> {
  return api<T>(path, { background: quiet.delete(path) });
}

/**
 * Relit sans qu'une personne l'ait demandé : la session n'en est pas prolongée. Rend faux si une
 * lecture était déjà partie : rien n'est alors relu.
 */
export function refreshQuietly(client: QueryClient, path: string): boolean {
  const key = { queryKey: keyOf(path), exact: true };
  if (client.isFetching(key) > 0) return false;
  quiet.add(path);
  void client.refetchQueries(key).finally(() => quiet.delete(path));
  return true;
}

/** Adresses dont la réponse est à l'écran. */
export function displayed(client: QueryClient): string[] {
  const active = client.getQueryCache().findAll({ type: "active" });
  return active.map(({ queryKey }) => queryKey[1]).filter((path) => typeof path === "string");
}

/** Relit tout ce qui est affiché, après une coupure. */
export function refreshAll(client: QueryClient) {
  for (const path of displayed(client)) refreshQuietly(client, path);
}

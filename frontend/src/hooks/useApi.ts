import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";

import { ApiError } from "../services/api";
import { keyOf, read, refreshQuietly } from "../services/query";

export type Loaded<T> = {
  /** Dernière réponse reçue. Reste affichée pendant qu'une autre arrive. */
  data: T | undefined;
  error: ApiError | undefined;
  /** Vrai tant que ce qui est affiché ne répond pas à la question posée. */
  loading: boolean;
  reload: () => void;
};

/** Lit une adresse de l'API, et la relit toutes les `every` secondes si l'écran est visible. */
export function useApi<T>(path: string | null, every?: number): Loaded<T> {
  const client = useQueryClient();
  const query = useQuery({
    queryKey: keyOf(path),
    queryFn: () => read<T>(path ?? ""),
    enabled: path !== null,
    placeholderData: keepPreviousData,
  });

  useEffect(() => {
    if (path === null || every === undefined) return undefined;
    const refresh = () => {
      if (document.visibilityState === "visible") void refreshQuietly(client, path);
    };
    const timer = window.setInterval(refresh, every * 1000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [client, path, every]);

  const reload = useCallback(() => {
    void client.refetchQueries({ queryKey: keyOf(path), exact: true });
  }, [client, path]);

  const { error } = query;
  return {
    data: query.data,
    error:
      error === null
        ? undefined
        : error instanceof ApiError
          ? error
          : new ApiError(0, String(error)),
    loading: path !== null && (query.isPending || query.isPlaceholderData),
    reload,
  };
}

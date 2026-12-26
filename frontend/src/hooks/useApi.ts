import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, api } from "../services/api";

type State<T> = {
  /** Adresse à laquelle répond ce qui suit. */
  path: string | null;
  data: T | undefined;
  error: ApiError | undefined;
};

type Loaded<T> = {
  /** Dernière réponse reçue. Reste affichée pendant qu'une autre arrive. */
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
};

/** Lit une adresse de l'API, et la relit toutes les `every` secondes si l'écran est visible. */
export function useApi<T>(path: string | null, every?: number): Loaded<T> {
  const [state, setState] = useState<State<T>>({ path: null, data: undefined, error: undefined });
  // Une réponse en retard, à une question abandonnée, n'est jamais affichée.
  const last = useRef(0);

  const read = useCallback(
    (background: boolean) => {
      if (path === null) return;
      last.current += 1;
      const mine = last.current;
      api<T>(path, { background }).then(
        (data) => {
          if (mine === last.current) setState({ path, data, error: undefined });
        },
        (problem: unknown) => {
          const error = problem instanceof ApiError ? problem : new ApiError(0, String(problem));
          if (mine === last.current) setState(({ data }) => ({ path, data, error }));
        },
      );
    },
    [path],
  );

  useEffect(() => {
    read(false);
    if (every === undefined) return undefined;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") read(true);
    }, every * 1000);
    return () => window.clearInterval(timer);
  }, [read, every]);

  const reload = useCallback(() => read(false), [read]);
  return {
    data: state.data,
    error: state.error,
    loading: path !== null && state.path !== path,
    reload,
  };
}

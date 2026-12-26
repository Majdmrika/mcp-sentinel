import { useSyncExternalStore, type AnchorHTMLAttributes, type MouseEvent } from "react";

/** Navigation par l'historique du navigateur : neuf pages n'ont pas besoin de plus. */
function subscribe(callback: () => void) {
  window.addEventListener("popstate", callback);
  return () => window.removeEventListener("popstate", callback);
}

export function useRoute(): { path: string; query: URLSearchParams } {
  const address = useSyncExternalStore(
    subscribe,
    () => window.location.pathname + window.location.search,
  );
  const { pathname, searchParams } = new URL(address, window.location.origin);
  return { path: pathname, query: searchParams };
}

export function navigate(to: string, { replace = false } = {}) {
  if (replace) window.history.replaceState(null, "", to);
  else window.history.pushState(null, "", to);
  window.dispatchEvent(new PopStateEvent("popstate"));
  if (!replace) window.scrollTo(0, 0);
}

type LinkProps = AnchorHTMLAttributes<HTMLAnchorElement> & { href: string };

export function Link({ href, onClick, children, ...rest }: LinkProps) {
  function follow(event: MouseEvent<HTMLAnchorElement>) {
    onClick?.(event);
    const elsewhere = event.ctrlKey || event.metaKey || event.shiftKey || event.button !== 0;
    if (event.defaultPrevented || elsewhere) return;
    event.preventDefault();
    navigate(href);
  }
  return (
    <a {...rest} href={href} onClick={follow}>
      {children}
    </a>
  );
}

/** Filtres gardés dans l'adresse : une vue filtrée se partage et survit à un rechargement. */
export function useFilters<Name extends string>(allowed: readonly Name[]) {
  const { path, query } = useRoute();
  const values: Partial<Record<Name, string>> = {};
  for (const name of allowed) {
    const value = query.get(name);
    if (value) values[name] = value;
  }
  function change(changes: Partial<Record<Name | "page", string>>) {
    const next = new URLSearchParams(query);
    // Un nouveau filtre ramène à la première page.
    next.delete("page");
    for (const [name, value] of Object.entries(changes)) {
      if (value) next.set(name, String(value));
      else next.delete(name);
    }
    navigate(next.size > 0 ? `${path}?${next}` : path, { replace: true });
  }
  return { values, page: Math.max(1, Number(query.get("page")) || 1), change };
}

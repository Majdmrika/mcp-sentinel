import { useSyncExternalStore } from "react";

export const THEMES = [
  ["dark", "Sombre"],
  ["light", "Clair"],
  ["system", "Comme le système"],
] as const;
export type Theme = (typeof THEMES)[number][0];

const KEY = "mcp-sentinel-theme";
const listeners = new Set<() => void>();

function stored(): Theme {
  const found = localStorage.getItem(KEY);
  return THEMES.find(([name]) => name === found)?.[0] ?? "dark";
}

function apply() {
  document.documentElement.dataset.theme = stored();
}

// Avant le premier affichage : la page ne change pas de couleur sous les yeux.
apply();

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useTheme() {
  return useSyncExternalStore(subscribe, stored);
}

export function chooseTheme(theme: Theme) {
  localStorage.setItem(KEY, theme);
  apply();
  for (const listener of listeners) listener();
}

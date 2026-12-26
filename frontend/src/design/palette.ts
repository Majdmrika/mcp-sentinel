import { useMemo, useSyncExternalStore } from "react";

import { useTheme } from "./theme";

const NAMES = [
  "ink",
  "soft",
  "line",
  "strong",
  "raised",
  "surface",
  "accent",
  "allow",
  "approval",
  "deny",
  "critical",
  "high",
  "medium",
  "low",
] as const;
export type Palette = Record<(typeof NAMES)[number], string>;

const system = window.matchMedia("(prefers-color-scheme: dark)");

function subscribe(listener: () => void) {
  system.addEventListener("change", listener);
  return () => system.removeEventListener("change", listener);
}

function read(dark: boolean): Palette {
  // Une variable garde « light-dark(…) » telle quelle : seule une couleur posée est résolue.
  const probe = document.createElement("span");
  probe.style.colorScheme = dark ? "dark" : "light";
  document.body.append(probe);
  const found = NAMES.map((name) => {
    probe.style.color = `var(--${name})`;
    return [name, getComputedStyle(probe).color] as const;
  });
  probe.remove();
  return Object.fromEntries(found) as Palette;
}

/** Couleurs de l'interface pour un dessin sur canevas, qui ne connaît pas les feuilles de style. */
export function usePalette(): Palette {
  const theme = useTheme();
  const night = useSyncExternalStore(subscribe, () => system.matches);
  const dark = theme === "dark" || (theme === "system" && night);
  return useMemo(() => read(dark), [dark]);
}

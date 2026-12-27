import { useState, useSyncExternalStore } from "react";

const KEY = "mcp-sentinel-menu";
/** En dessous, un menu déplié ferait défiler les tableaux de côté. */
const LARGE = "(min-width: 90rem)";

function subscribe(listener: () => void) {
  const screen = window.matchMedia(LARGE);
  screen.addEventListener("change", listener);
  return () => screen.removeEventListener("change", listener);
}

/** Menu déplié ou réduit : au choix de la personne, sinon selon la place disponible. */
export function useWide() {
  const large = useSyncExternalStore(subscribe, () => window.matchMedia(LARGE).matches);
  const [chosen, setChosen] = useState(() => localStorage.getItem(KEY));
  function choose(wide: boolean) {
    localStorage.setItem(KEY, wide ? "wide" : "narrow");
    setChosen(wide ? "wide" : "narrow");
  }
  return [chosen === null ? large : chosen === "wide", choose] as const;
}

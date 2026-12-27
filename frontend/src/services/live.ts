import type { QueryClient } from "@tanstack/react-query";

import { api } from "./api";
import { setLive } from "./connection";
import { displayed, refreshAll, refreshQuietly } from "./query";

/** Une rafale d'annonces ne provoque qu'une relecture. */
const GATHER_MS = 500;
const REOPEN_MS = 30_000;

/**
 * Adresses que chaque annonce concerne. Celles que Splunk remplit gardent leur propre rythme : un
 * événement y arrive quelques secondes après la base.
 */
const CONCERNED: Record<string, RegExp> = {
  alerts: /^\/(overview|threats|alerts(\/(timeline|attacks|[0-9a-f-]{36}))?)$/,
  incidents: /^\/(overview|alerts|incidents)$/,
  responses: /^\/(overview|responses)$/,
  notifications: /^\/(overview|notifications)$/,
  approvals: /^\/(overview|approvals)$/,
  quarantines: /^\/(overview|policies|monitoring)$/,
  policies: /^\/(overview|policies|monitoring(\/services)?)$/,
  tokens: /^\/monitoring$/,
  delivery: /^\/(splunk(\/rejections)?|monitoring\/services)$/,
};

export function concerns(name: string, path: string): boolean {
  const [place = ""] = path.split("?");
  if (name === "everything") return true;
  if (name.startsWith("incident:")) return place === `/incidents/${name.slice(9)}`;
  return CONCERNED[name]?.test(place) ?? false;
}

/**
 * Suit les annonces du serveur tant que l'onglet est visible, et relit ce qui a changé. Elles ne
 * portent que des noms : chaque lecture repasse par les contrôles de l'API. Quand le flux est
 * coupé, les relectures régulières de chaque page suffisent, en plus lent.
 */
export function follow(client: QueryClient): () => void {
  let source: EventSource | undefined;
  let gathering: number | undefined;
  let reopening: number | undefined;
  let before = false;
  const due = new Set<string>();

  function flush() {
    gathering = undefined;
    for (const path of due) {
      // Une lecture déjà partie a pu manquer ce changement : la suivante attend qu'elle finisse.
      if (refreshQuietly(client, path)) due.delete(path);
    }
    if (due.size > 0) gather();
  }

  function gather() {
    gathering ??= window.setTimeout(flush, GATHER_MS);
  }

  function changed({ data }: MessageEvent<string>) {
    const names = JSON.parse(data) as string[];
    for (const path of displayed(client)) {
      if (names.some((name) => concerns(name, path))) due.add(path);
    }
    if (due.size > 0) gather();
  }

  function close() {
    source?.close();
    source = undefined;
    window.clearTimeout(reopening);
    setLive(false);
  }

  function open() {
    if (source || document.visibilityState !== "visible") return;
    const opened = new EventSource("/api/stream");
    source = opened;
    opened.addEventListener("ready", () => {
      setLive(true);
      // Ce qui a changé pendant une coupure n'a pas été annoncé.
      if (before) refreshAll(client);
      before = true;
    });
    opened.addEventListener("change", changed);
    opened.addEventListener("closed", () => {
      close();
      // La session est finie : cette lecture le constate et ramène à la page de connexion.
      refreshAll(client);
    });
    opened.addEventListener("error", () => {
      setLive(false);
      // Dit tout de suite si la console entière ne répond plus.
      api("/health/live", { background: true }).catch(() => {});
      // Refusé, et non coupé : le navigateur ne réessaiera pas de lui-même.
      if (opened.readyState !== EventSource.CLOSED) return;
      close();
      reopening = window.setTimeout(open, REOPEN_MS);
    });
  }

  function turn() {
    if (document.visibilityState === "visible") open();
    // Un navigateur n'ouvre que six connexions vers la console : un onglet caché rend la sienne.
    else close();
  }

  open();
  document.addEventListener("visibilitychange", turn);
  return () => {
    document.removeEventListener("visibilitychange", turn);
    window.clearTimeout(gathering);
    close();
  };
}

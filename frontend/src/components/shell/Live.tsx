import { cn } from "../../design/cn";
import { useLive } from "../../services/connection";

/** Dit si les changements s'affichent d'eux-mêmes, ou seulement à la prochaine relecture. */
export function Live() {
  const live = useLive();
  return (
    <output
      title={
        live
          ? "Ce que MCP Sentinel enregistre s'affiche aussitôt. Les chiffres lus dans Splunk suivent en moins d'une minute."
          : "Le direct reprendra tout seul. D'ici là, chaque page se relit régulièrement."
      }
      className="text-soft flex items-center gap-1.5 text-xs whitespace-nowrap"
    >
      <span
        aria-hidden
        className={cn("size-2 rounded-full", live ? "bg-good" : "border-strong border-2")}
      />
      <span className="max-lg:sr-only">{live ? "En direct" : "Relecture régulière"}</span>
    </output>
  );
}

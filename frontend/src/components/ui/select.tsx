import { Select as Base } from "@base-ui/react/select";
import { Check, ChevronsUpDown } from "lucide-react";

import { FIELD, LABEL } from "./field";

/** Liste de choix. La valeur vide veut dire « aucun choix ». */
export function Select({
  label,
  value,
  onChange,
  options,
  all,
}: {
  label: string;
  value: string | undefined;
  onChange: (value: string) => void;
  options: readonly (readonly [string, string])[];
  /** Texte du choix vide. */
  all?: string;
}) {
  const items = [...(all === undefined ? [] : [["", all] as const]), ...options].map(
    ([option, text]) => ({ value: option, label: text }),
  );
  return (
    <Base.Root items={items} value={value ?? ""} onValueChange={(chosen) => onChange(chosen ?? "")}>
      <div className="flex min-w-0 flex-col gap-1">
        <Base.Label className={LABEL}>{label}</Base.Label>
        <Base.Trigger
          className={`${FIELD} hover:border-strong flex items-center justify-between gap-2 text-left`}
        >
          <Base.Value className="min-w-0 truncate">
            {(chosen: string) => items.find((item) => item.value === chosen)?.label ?? "Choisir…"}
          </Base.Value>
          <Base.Icon>
            <ChevronsUpDown aria-hidden className="text-soft size-3.5" />
          </Base.Icon>
        </Base.Trigger>
      </div>
      <Base.Portal>
        <Base.Positioner alignItemWithTrigger={false} sideOffset={4} className="z-50 outline-none">
          <Base.Popup className="border-line bg-surface text-ink max-h-[min(24rem,var(--available-height))] min-w-(--anchor-width) max-w-[90vw] overflow-auto rounded-lg border p-1 shadow-xl transition-opacity duration-100 data-ending-style:opacity-0 data-starting-style:opacity-0">
            <Base.List>
              {items.map((item) => (
                <Base.Item
                  key={item.value}
                  value={item.value}
                  className="data-highlighted:bg-raised flex cursor-default items-center gap-2 rounded-md py-1.5 pr-3 pl-2 outline-none"
                >
                  <span className="size-4 shrink-0">
                    <Base.ItemIndicator>
                      <Check aria-hidden className="text-accent size-4" />
                    </Base.ItemIndicator>
                  </span>
                  <Base.ItemText>{item.label}</Base.ItemText>
                </Base.Item>
              ))}
            </Base.List>
          </Base.Popup>
        </Base.Positioner>
      </Base.Portal>
    </Base.Root>
  );
}

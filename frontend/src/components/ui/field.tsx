import type { ReactNode } from "react";

export const LABEL = "text-soft text-xs";
export const FIELD =
  "border-line bg-surface text-ink min-h-9 w-full rounded-md border px-2.5 py-1.5 transition-colors placeholder:text-soft";

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex min-w-0 flex-col gap-1">
      <span className={LABEL}>{label}</span>
      {children}
    </label>
  );
}

/** Texte cherché à la validation, pas à chaque lettre. */
export function TextFilter({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}) {
  return (
    <Field label={label}>
      <input
        key={value}
        type="search"
        defaultValue={value}
        maxLength={120}
        placeholder={placeholder}
        className={FIELD}
        onBlur={({ target }) => target.value.trim() !== value && onChange(target.value.trim())}
        onKeyDown={({ key, currentTarget }) =>
          key === "Enter" && onChange(currentTarget.value.trim())
        }
      />
    </Field>
  );
}

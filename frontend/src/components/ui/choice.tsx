import { PERIODS } from "../../services/labels";

/** Choix exclusif, montré en entier. */
export function Choice<Value extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: readonly (readonly [Value, string])[];
  value: Value;
  onChange: (value: Value) => void;
}) {
  return (
    <fieldset
      aria-label={label}
      className="border-line bg-surface flex max-w-full min-w-0 gap-0.5 overflow-x-auto rounded-lg border p-0.5"
    >
      {options.map(([option, text]) => (
        <button
          key={option}
          type="button"
          aria-pressed={option === value}
          onClick={() => onChange(option)}
          className="aria-pressed:bg-raised aria-pressed:text-ink text-soft hover:text-ink rounded-md px-3 py-1.5 whitespace-nowrap transition-colors aria-pressed:font-medium"
        >
          {text}
        </button>
      ))}
    </fieldset>
  );
}

export function PeriodChoice<Value extends string>({
  value,
  onChange,
  among,
}: {
  value: Value;
  onChange: (value: Value) => void;
  among: readonly Value[];
}) {
  return (
    <Choice
      label="Période"
      options={among.map((period) => [period, PERIODS[period] ?? period] as const)}
      value={value}
      onChange={onChange}
    />
  );
}

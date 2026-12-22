interface StatusRowProps {
  label: string;
  value: string;
  ok: boolean;
}

export function StatusRow({ label, value, ok }: StatusRowProps) {
  return (
    <div className="flex items-center justify-between gap-6 py-3">
      <dt className="text-slate-300">{label}</dt>
      <dd className={ok ? "font-medium text-emerald-400" : "font-medium text-amber-400"}>
        <span aria-hidden="true">{ok ? "● " : "▲ "}</span>
        {value}
      </dd>
    </div>
  );
}

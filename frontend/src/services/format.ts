const FULL = new Intl.DateTimeFormat("fr-FR", { dateStyle: "short", timeStyle: "medium" });
const DAY = new Intl.DateTimeFormat("fr-FR", { dateStyle: "long" });
const NUMBER = new Intl.NumberFormat("fr-FR");

/** Date et heure de ce PC. */
export function moment(value: string | null | undefined): string {
  return value ? FULL.format(new Date(value)) : "–";
}

export function day(value: string | null | undefined): string {
  return value ? DAY.format(new Date(value)) : "–";
}

export function number(value: number): string {
  return NUMBER.format(value);
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${number(count)} ${count > 1 ? many : one}`;
}

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "–";
  if (seconds < 1) return "moins d'une seconde";
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172_800) return `${number(Math.round(seconds / 360) / 10)} h`;
  return `${number(Math.round(seconds / 8640) / 10)} jours`;
}

/** Une liste de noms, abrégée au-delà de deux. */
export function names(values: string[]): string {
  if (values.length === 0) return "–";
  const more = values.length - 2;
  return values.slice(0, 2).join(", ") + (more > 0 ? ` et ${more} de plus` : "");
}

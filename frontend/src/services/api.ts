/** Seule porte vers le serveur. Le navigateur ne connaît ni Splunk ni la base de données. */

import { answered, silent } from "./connection";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let signedOut = () => {};

/** À appeler quand le serveur ne reconnaît plus la session. */
export function whenSignedOut(callback: () => void) {
  signedOut = callback;
}

type Options = {
  method?: "GET" | "POST" | "DELETE";
  body?: unknown;
  /** Demande faite par l'écran seul : elle ne prolonge pas la session. */
  background?: boolean;
};

export async function api<T>(path: string, options: Options = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.background) headers["MCP-Sentinel-Background"] = "1";
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method: options.method ?? "GET",
      headers,
      ...(options.body !== undefined && { body: JSON.stringify(options.body) }),
    });
  } catch {
    silent();
    throw new ApiError(0, "La console ne répond pas.");
  }
  answered();
  if (response.status === 204) return undefined as T;
  const content: unknown = await response.json().catch(() => null);
  if (response.ok && content !== null) return content as T;
  if (response.status === 401 && path !== "/session") signedOut();
  throw new ApiError(response.status, explain(response.status, content));
}

export function post<T = void>(path: string, body?: unknown): Promise<T> {
  return api<T>(path, { method: "POST", body: body ?? {} });
}

function explain(status: number, content: unknown): string {
  const detail = (content as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return sentence(detail);
  if (status === 422) return "Un champ est vide, trop long ou contient un signe refusé.";
  return `Le serveur a répondu par une erreur (${status}).`;
}

function sentence(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? "" : ".");
}

/** Adresse d'une liste filtrée, sans les filtres vides. */
export function withQuery(path: string, query: Record<string, string | number | undefined>) {
  const filled = Object.entries(query).filter(([, value]) => value !== undefined && value !== "");
  if (filled.length === 0) return path;
  return `${path}?${new URLSearchParams(filled.map(([name, value]) => [name, String(value)]))}`;
}

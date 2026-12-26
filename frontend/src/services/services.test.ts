import { describe, expect, it, vi } from "vitest";

import { serve } from "../test-server";
import { api, post, whenSignedOut, withQuery } from "./api";
import { duration, names } from "./format";
import { word } from "./labels";
import { concerns } from "./live";
import { searchLink } from "./splunk";

describe("api", () => {
  it("signale les demandes que l'écran fait seul", async () => {
    const calls = serve({ "GET /api/notifications": [] });
    await api("/notifications", { background: true });
    await api("/notifications");
    const marks = calls.map(({ headers }) => headers.get("MCP-Sentinel-Background"));
    expect(marks).toEqual(["1", null]);
  });

  it("prévient quand la session est perdue, mais pas pour un mauvais mot de passe", async () => {
    const lost = vi.fn<() => void>();
    whenSignedOut(lost);
    const refused = { status: 401, body: { detail: "non" } };
    serve({ "POST /api/session": refused, "GET /api/alerts": refused });
    await expect(post("/session", {})).rejects.toThrow("Non.");
    expect(lost).not.toHaveBeenCalled();
    await expect(api("/alerts")).rejects.toThrow("Non.");
    expect(lost).toHaveBeenCalledOnce();
  });

  it("explique un échec sans détail et une panne de réseau", async () => {
    serve({ "GET /api/a": { status: 500, body: "x" } });
    await expect(api("/a")).rejects.toThrow("Le serveur a répondu par une erreur (500).");
    vi.stubGlobal("fetch", () => Promise.reject(new TypeError("réseau")));
    await expect(api("/a")).rejects.toThrow("La console ne répond pas.");
  });

  it("n'écrit que les filtres remplis dans une adresse", () => {
    expect(withQuery("/a", { b: "", c: undefined })).toBe("/a");
    expect(withQuery("/a", { b: "x y", page: 2 })).toBe("/a?b=x+y&page=2");
  });
});

describe("annonces", () => {
  it.each([
    ["alerts", "/alerts?period=7d&page=1", true],
    ["alerts", "/alerts/timeline?period=24h", true],
    ["alerts", "/alerts/0b7c1a52-5a0e-4f3e-9a55-0f6a1f1f2d3c", true],
    ["incidents", "/incidents?state=open", true],
    ["incident:7", "/incidents/7", true],
    ["incident:7", "/incidents/71", false],
    ["notifications", "/incidents", false],
    ["everything", "/events?period=24h", true],
    ["inconnue", "/alerts", false],
    // Lues dans Splunk, où un événement arrive après la base : elles suivent leur propre rythme.
    ["alerts", "/alerts/decisions?alert=1", false],
    ["incident:7", "/incidents/7/calls", false],
  ])("« %s » relit %s : %s", (name, path, expected) => {
    expect(concerns(name, path)).toBe(expected);
  });
});

describe("textes", () => {
  it("montre un code inconnu au lieu de le cacher", () => {
    expect(word({}, "nouveau_code")).toBe("nouveau_code");
    expect(word({}, null)).toBe("–");
  });

  it("choisit une unité lisible pour une durée", () => {
    const shown = [null, 0.2, 34.2, 600, 45_000, 400_000].map(duration);
    expect(shown).toEqual(["–", "moins d'une seconde", "34 s", "10 min", "12,5 h", "4,6 jours"]);
  });

  it("abrège une longue liste", () => {
    expect(names([])).toBe("–");
    expect(names(["a", "b", "c", "d"])).toBe("a, b et 2 de plus");
  });
});

it("ouvre dans Splunk la recherche affichée", () => {
  const link = new URL(searchLink("http://splunk.test:8000", 'index=mcp_* "a&b"', "7d"));
  expect(link.pathname).toBe("/app/mcp_sentinel/search");
  expect(link.searchParams.get("q")).toBe('search index=mcp_* "a&b"');
  expect(link.searchParams.get("earliest")).toBe("-7d");
});

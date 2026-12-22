import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { StatusPage } from "./StatusPage";

function respond(status: number, body: unknown) {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json(body, { status }));
}

describe("StatusPage", () => {
  beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
  });

  it("affiche l'état renvoyé par le backend", async () => {
    respond(200, { status: "ready", database: "ok", migrations: "ok" });
    render(<StatusPage />);
    expect(await screen.findByText("joignable")).toBeInTheDocument();
    expect(screen.getByText("à jour")).toBeInTheDocument();
  });

  it("affiche une base injoignable quand le backend répond 503", async () => {
    respond(503, { status: "not_ready", database: "unreachable", migrations: "unknown" });
    render(<StatusPage />);
    expect(await screen.findByText("injoignable")).toBeInTheDocument();
    expect(screen.queryByText("joignable")).not.toBeInTheDocument();
  });

  it("n'annonce jamais un état valide si le backend est arrêté", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Failed to fetch"));
    render(<StatusPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Le backend ne répond pas");
    expect(screen.queryByText("en marche")).not.toBeInTheDocument();
  });

  it("refuse une réponse au format inconnu", async () => {
    respond(200, { status: "ready" });
    render(<StatusPage />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });
});

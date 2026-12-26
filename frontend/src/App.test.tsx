import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";
import { ALERT, INCIDENT, NO_MESSAGE, serve, session } from "./test-server";

const SIGNED_OUT = { status: 401, body: { detail: "connexion requise" } };

// jsdom ne sait pas dessiner : la chronologie est éprouvée dans un vrai navigateur, dans e2e.
const drawing = vi.hoisted(() => ({ broken: false }));
vi.mock("./components/charts/Chronology", () => ({
  default() {
    if (drawing.broken) throw new Error("dessin impossible");
    return null;
  },
}));

beforeEach(() => window.history.replaceState(null, "", "/incidents/7"));

function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe("connexion", () => {
  it("ne montre rien avant la connexion, puis la page demandée", async () => {
    const calls = serve({
      "GET /api/session": SIGNED_OUT,
      "POST /api/session": session("viewer"),
      "GET /api/notifications": NO_MESSAGE,
      "GET /api/incidents/7": INCIDENT,
    });
    render(<App />);
    fireEvent.change(await screen.findByLabelText("Nom du compte"), { target: { value: "lou" } });
    fill("Mot de passe", "secret-de-test");
    expect(calls.map(({ path }) => path)).toEqual(["/api/session"]);
    fireEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findByRole("heading", { name: "Incident 7" })).toBeVisible();
    expect(window.location.pathname).toBe("/incidents/7");
  });

  it("efface le mot de passe refusé et dit pourquoi", async () => {
    serve({
      "GET /api/session": SIGNED_OUT,
      "POST /api/session": { status: 401, body: { detail: "nom ou mot de passe incorrect" } },
    });
    render(<App />);
    fireEvent.change(await screen.findByLabelText("Nom du compte"), { target: { value: "lou" } });
    fill("Mot de passe", "mauvais");
    fireEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Nom ou mot de passe incorrect.");
    expect(screen.getByLabelText("Mot de passe")).toHaveValue("");
  });

  it("redemande la connexion quand la session est finie", async () => {
    serve({
      "GET /api/session": session("viewer"),
      "GET /api/notifications": NO_MESSAGE,
      "GET /api/incidents/7": SIGNED_OUT,
    });
    render(<App />);
    expect(await screen.findByText(/Votre session est finie/)).toBeVisible();
    expect(screen.queryByRole("navigation")).toBeNull();
  });

  it("distingue une panne d'une session absente", async () => {
    serve({ "GET /api/session": { status: 503, body: { detail: "PostgreSQL ne répond pas" } } });
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent("PostgreSQL ne répond pas.");
    expect(screen.queryByLabelText("Mot de passe")).toBeNull();
  });
});

describe("gestes d'un analyste", () => {
  const answers = {
    "GET /api/notifications": NO_MESSAGE,
    "GET /api/incidents/7": INCIDENT,
  };

  it("cache les gestes à un compte en lecture", async () => {
    serve({ ...answers, "GET /api/session": session("viewer") });
    render(<App />);
    expect(await screen.findByText("Attaque grave")).toBeVisible();
    for (const name of ["Prendre en charge", "Clore", "Approuver", "Refuser"]) {
      expect(screen.queryByRole("button", { name })).toBeNull();
    }
  });

  it("n'approuve une réponse qu'après un motif et une confirmation", async () => {
    const calls = serve({
      ...answers,
      "GET /api/session": session("analyst"),
      "POST /api/responses/2/approve": { outcome: "1 jeton(s) révoqué(s)" },
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Approuver" }));
    const form = screen.getByRole("form", { name: "Approuver" });
    expect(form).toHaveTextContent("Un jeton révoqué ne peut pas être remis en service");
    const confirm = within(form).getByRole("button", { name: "Révoquer les jetons" });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(form).getByLabelText("Motif"), { target: { value: "Fuite confirmée" } });
    expect(calls.filter(({ method }) => method === "POST")).toEqual([]);
    fireEvent.click(confirm);
    expect(await screen.findByText(/1 jeton\(s\) révoqué\(s\)/)).toBeVisible();
    const sent = calls.filter(({ method }) => method === "POST");
    expect(sent.map(({ path, body }) => [path, body])).toEqual([
      ["/api/responses/2/approve", { reason: "Fuite confirmée" }],
    ]);
  });

  it("garde le texte saisi quand le serveur refuse", async () => {
    serve({
      ...answers,
      "GET /api/session": session("analyst"),
      "POST /api/incidents/7/notes": { status: 409, body: { detail: "l'incident 7 est clos" } },
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Ajouter une note" }));
    fill("Observation", "Longue observation");
    fireEvent.click(
      within(screen.getByRole("form")).getByRole("button", { name: "Ajouter une note" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("L'incident 7 est clos.");
    expect(screen.getByLabelText("Observation")).toHaveValue("Longue observation");
  });

  it("montre un texte hostile comme du texte", async () => {
    serve({ ...answers, "GET /api/session": session("viewer") });
    const { container } = render(<App />);
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeVisible();
    expect(container.querySelector("img")).toBeNull();
  });

  it("garde l'incident lisible quand un dessin échoue", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    drawing.broken = true;
    serve({ ...answers, "GET /api/session": session("analyst") });
    render(<App />);
    expect(await screen.findByText(/Le dessin n'a pas pu s'afficher/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Clore" })).toBeVisible();
    drawing.broken = false;
    vi.restoreAllMocks();
  });
});

describe("alertes", () => {
  it("ne confond pas une décision pas encore lue dans Splunk avec une absence de décision", async () => {
    window.history.replaceState(null, "", "/alertes");
    let answer = () => {};
    const splunk = new Promise<void>((resolve) => (answer = resolve));
    serve({
      "GET /api/session": session("viewer"),
      "GET /api/notifications": NO_MESSAGE,
      "GET /api/alerts": { alerts: [ALERT], total: 1, page: 1, page_size: 25, rules: [] },
      "GET /api/alerts/decisions": { body: { a1: { deny: 1 } }, after: splunk },
    });
    render(<App />);
    expect(await screen.findByText("lecture…")).toBeVisible();
    answer();
    await waitFor(() => expect(screen.queryByText("lecture…")).toBeNull());
    expect(within(screen.getByRole("table")).getByText(/refusé/)).toBeVisible();
  });
});

describe("navigation", () => {
  it("change de page sans recharger, et connaît la page en cours", async () => {
    serve({
      "GET /api/session": session("viewer"),
      "GET /api/notifications": NO_MESSAGE,
      "GET /api/incidents/7": INCIDENT,
      "GET /api/reports": { status: 503, body: { detail: "PostgreSQL ne répond pas" } },
      "GET /api/incidents": { incidents: [], total: 0, page: 1, page_size: 25 },
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("link", { name: "Rapports" }));
    expect(await screen.findByRole("heading", { name: "Rapports" })).toBeVisible();
    expect(screen.getByRole("link", { name: "Rapports" })).toHaveAttribute("aria-current", "page");
    // Une panne se voit : elle n'est pas remplacée par des zéros.
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("PostgreSQL"));
  });

  it("dit combien d'incidents existent et passe à la page suivante", async () => {
    window.history.replaceState(null, "", "/incidents");
    const page = (number: number, title: string) => ({
      incidents: [{ ...INCIDENT.incident, number, title, alerts: 1 }],
      total: 62,
      page: number,
      page_size: 25,
    });
    serve({
      "GET /api/session": session("viewer"),
      "GET /api/notifications": NO_MESSAGE,
      "GET /api/incidents?state=open&page=1": page(1, "Premier"),
      "GET /api/incidents?state=open&page=2": page(2, "Vingt-sixième"),
    });
    render(<App />);
    expect(await screen.findByRole("heading", { name: "62 incidents ouverts" })).toBeVisible();
    expect(screen.getByText("1 / 3")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Suivante" }));
    expect(await screen.findByRole("link", { name: "2. Vingt-sixième" })).toBeVisible();
  });

  it("compte tous les messages et ne marque comme lus que ceux qu'il montre", async () => {
    window.history.replaceState(null, "", "/inconnue");
    const message = (id: number) => ({
      notification_id: id,
      incident_number: 7,
      severity: "high",
      message: `Message ${id}`,
      created_at: "2026-12-26T10:00:00Z",
    });
    const calls = serve({
      "GET /api/session": session("analyst"),
      "GET /api/notifications": { ...NO_MESSAGE, messages: [message(9), message(4)], total: 5 },
      "POST /api/notifications/read": { read: 2 },
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Messages 5" }));
    await waitFor(() => expect(screen.getByText(/3 messages plus anciens/)).toBeVisible());
    fireEvent.click(screen.getByRole("button", { name: "Marquer ces messages comme lus" }));
    await waitFor(() =>
      expect(calls.find(({ method }) => method === "POST")?.body).toEqual({ since: 4, up_to: 9 }),
    );
  });

  it("dit qu'une adresse n'existe pas", async () => {
    window.history.replaceState(null, "", "/inconnue");
    serve({ "GET /api/session": session("viewer"), "GET /api/notifications": NO_MESSAGE });
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Page introuvable" })).toBeVisible();
  });
});

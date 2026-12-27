import type { Page } from "@playwright/test";

import { ADVICE } from "./data";
import { expect, REAL, test } from "./fixtures";

test.skip(REAL, "Réponses simulées.");

async function choose(page: Page, label: string, option: string) {
  await page.getByRole("combobox", { name: label, exact: true }).click();
  await page.getByRole("option", { name: option, exact: true }).click();
}

test("une liste découpée en pages est triée par le serveur", async ({ app, page }) => {
  await app.open("/alertes?page=2");
  const header = page.getByRole("columnheader", { name: "Gravité" });
  await expect(page.getByRole("columnheader", { name: "Date" })).toHaveAttribute(
    "aria-sort",
    "descending",
  );
  for (const [order, sort] of [
    ["desc", "descending"],
    ["asc", "ascending"],
  ] as const) {
    await header.getByRole("button").click();
    await expect(header).toHaveAttribute("aria-sort", sort);
    // Un nouveau tri ramène à la première page.
    await expect(page).toHaveURL(new RegExp(`/alertes\\?sort=severity&order=${order}$`));
    await expect
      .poll(() => app.reads.findLast(({ path }) => path === "/alerts")?.query)
      .toBe(`?sort=severity&order=${order}&period=7d&page=1`);
  }
});

test("les alertes disent quand les règles sont passées pour la dernière fois", async ({
  app,
  page,
}) => {
  await app.open("/alertes");
  await expect(page.getByText(/Dernier passage des règles dans Splunk : 26\/12\/2026/)).toBeVisible();
  app.reply("GET /splunk/runs", { status: 503, body: { detail: "Splunk ne répond pas" } });
  await page.reload();
  await expect(page.getByText(/Dernier passage des règles inconnu/)).toBeVisible();
  // Splunk arrêté, les alertes déjà reçues restent lisibles.
  await expect(page.getByRole("table", { name: "Alertes" })).toBeVisible();
});

test("les incidents se filtrent par personne et par priorité", async ({ app, page }) => {
  await app.open("/incidents");
  await expect(page.getByRole("columnheader", { name: "Priorité" })).toHaveAttribute(
    "aria-sort",
    "descending",
  );
  await choose(page, "Suivi par", "personne");
  await choose(page, "Priorité", "P1, immédiate");
  await expect
    .poll(() => app.reads.findLast(({ path }) => path === "/incidents")?.query)
    .toBe("?priority=P1&assignee=-&state=open&page=1");
});

test("un incident se confie à quelqu'un et change de priorité", async ({ app, page }) => {
  await app.open("/incidents/7");
  await expect(page.getByRole("heading", { name: "252 appels d'outils" })).toBeVisible();
  const calls = page.getByRole("table", { name: "Appels à l'origine de l'incident" });
  await expect(calls.locator("tbody tr")).toHaveCount(10);
  await page.getByRole("button", { name: "Montrer les 200 lignes" }).click();
  await expect(calls.locator("tbody tr")).toHaveCount(200);
  const window = page.getByRole("dialog");

  await page.getByRole("button", { name: "Confier à quelqu'un" }).click();
  await choose(page, "Analyste", "camille");
  await window.getByRole("button", { name: "Confier l'incident" }).click();
  await expect(page.getByText("Incident confié.")).toBeVisible();

  await page.getByRole("button", { name: "Changer la priorité" }).click();
  await choose(page, "Priorité", "P3, normale");
  await window.getByRole("button", { name: "Choisir cette priorité" }).click();
  await expect(page.getByText("Priorité choisie.")).toBeVisible();

  expect(app.posts).toEqual([
    { path: "/incidents/7/assign", body: { assignee: "camille" } },
    { path: "/incidents/7/priority", body: { priority: "P3" } },
  ]);
});

test("une demande essayée montre l'avis des règles, sans rien promettre", async ({ app, page }) => {
  app.reply("POST /policies/trial", { body: ADVICE });
  await app.open("/regles");
  const ask = page.getByRole("button", { name: "Demander l'avis" });
  await choose(page, "Agent", "agent-rh");
  await choose(page, "Pour", "lou.durand");
  await choose(page, "Outil", "read_public_file");
  // Cet outil vise un document : sans lui, la demande est incomplète.
  await expect(ask).toBeDisabled();
  await page.getByLabel("Cible (path)").fill("salaires.csv");
  await ask.click();
  const advice = page.getByRole("region", { name: "Avis des règles" });
  await expect(advice).toContainText("refusé");
  await expect(advice).toContainText("ressource non permise");
  await expect(advice).toContainText("ces règles ne sont pas approuvées");
  expect(app.posts).toEqual([
    {
      path: "/policies/trial",
      body: {
        agent: "agent-rh",
        user: "lou.durand",
        tool: "read_public_file",
        target: "salaires.csv",
      },
    },
  ]);
  // Un avis ne vaut que pour la demande posée.
  await choose(page, "Outil", "execute_mock_action");
  await expect(advice).toBeHidden();
  await expect(ask).toBeEnabled();
});

test("le comportement d'un seul agent se lit au fil du temps", async ({ app, page }) => {
  await app.open("/surveillance");
  await choose(page, "Agent", "agent-inconnu");
  await expect
    .poll(() => app.reads.findLast(({ path }) => path === "/monitoring/history")?.query)
    .toBe("?period=7d&agent=agent-inconnu");
  await expect(page.getByRole("figure", { name: "Temps de réponse au fil du temps" })).toBeVisible();
});

test("les comptes ne sont proposés qu'à un compte d'administration", async ({ app, page }) => {
  await app.open("/");
  await expect(page.getByRole("link", { name: "Comptes et sessions" })).toBeVisible();
  app.as("analyst");
  app.reply("GET /administration", { status: 403, body: { detail: "rôle insuffisant" } });
  await app.open("/administration");
  await expect(page.getByRole("alert")).toContainText("Rôle insuffisant.");
  await expect(page.getByRole("link", { name: "Comptes et sessions" })).toHaveCount(0);
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: /Page, numéro/ }).pressSequentially("comptes");
  await expect(page.getByRole("option", { name: "Comptes et sessions" })).toHaveCount(0);
});

test("un service arrêté se voit sur la vue d'ensemble", async ({ app, page }) => {
  await app.open("/");
  await expect(page.getByText("6 sur 8 en marche")).toBeVisible();
  const service = page.getByRole("listitem").filter({ hasText: "Réception des alertes" });
  await expect(service).toContainText("arrêté");
  await expect(service).toContainText("ne donne plus signe de vie");
});

import { expect, REAL, test } from "./fixtures";

test.skip(REAL, "Gestes simulés : ils changeraient les données d'une vraie console.");

test("un geste se fait dans une fenêtre, au clavier, et rend la main", async ({ app, page }) => {
  await app.open("/incidents/7");
  const button = page.getByRole("button", { name: "Ajouter une note" });
  await button.focus();
  await page.keyboard.press("Enter");
  const window = page.getByRole("dialog", { name: "Ajouter une note" });
  await expect(window.getByLabel("Observation")).toBeVisible();
  const inside = () => window.evaluate((box) => box.contains(document.activeElement));
  await expect.poll(inside).toBe(true);

  // Le clavier ne sort pas de la fenêtre.
  for (let press = 0; press < 8; press += 1) {
    await page.keyboard.press("Tab");
    await expect.poll(inside).toBe(true);
  }

  // Un clic à côté ne perd pas ce qui est écrit, Échap ferme.
  await window.getByLabel("Observation").fill("Observation en cours");
  await page.mouse.click(5, 400);
  await expect(window.getByLabel("Observation")).toHaveValue("Observation en cours");
  await page.keyboard.press("Escape");
  await expect(window).toBeHidden();
  await expect(button).toBeFocused();
  expect(app.posts).toEqual([]);
});

test("clore un incident envoie le verdict choisi et le confirme", async ({ app, page }) => {
  await app.open("/incidents/7");
  await page.getByRole("button", { name: "Clore", exact: true }).click();
  const window = page.getByRole("dialog", { name: "Clore" });
  const confirm = window.getByRole("button", { name: "Clore l'incident" });
  await expect(confirm).toBeDisabled();
  await window.getByRole("combobox", { name: "Verdict" }).click();
  await page.getByRole("option", { name: "exercice" }).click();
  await window.getByLabel("Conclusion").fill("Essai prévu.");
  await confirm.click();
  await expect(window).toBeHidden();
  await expect(page.getByText("Incident clos.")).toBeVisible();
  expect(app.posts).toEqual([
    { path: "/incidents/7/close", body: { verdict: "exercise", summary: "Essai prévu." } },
  ]);
});

test("un mot de passe refusé s'efface, le motif reste", async ({ app, page }) => {
  app.reply("POST /policies/approve", { status: 403, body: { detail: "mot de passe incorrect" } });
  await app.open("/regles");
  await page.getByRole("button", { name: "Approuver cette version" }).click();
  const window = page.getByRole("dialog");
  await window.getByLabel("Motif").fill("Relu");
  await window.getByLabel("Votre mot de passe").fill("mauvais");
  await window.getByRole("button", { name: "Approuver les règles" }).click();
  await expect(window.getByRole("alert")).toHaveText("Mot de passe incorrect.");
  await expect(window.getByLabel("Votre mot de passe")).toHaveValue("");
  await expect(window.getByLabel("Motif")).toHaveValue("Relu");
});

test("un compte en lecture ne voit aucun geste", async ({ app, page }) => {
  app.as("viewer");
  for (const path of ["/incidents/7", "/incidents?vue=reponses", "/regles", "/alertes/1"]) {
    await app.open(path);
    await expect(
      page.getByRole("button", {
        name: /Approuver|Refuser|Autoriser|Clore|note|charge|quarantaine|Ouvrir un incident|Confier|Changer la priorité|Demander l'avis/,
      }),
    ).toHaveCount(0);
  }
});

test("un filtre choisi dans une liste passe dans l'adresse et survit à un rechargement", async ({
  app,
  page,
}) => {
  await app.open("/alertes");
  await page.getByRole("combobox", { name: "Gravité" }).click();
  await page.getByRole("option", { name: "critique" }).click();
  await expect(page).toHaveURL(/severity=critical/);
  await page.reload();
  await app.settled();
  await expect(page.getByRole("combobox", { name: "Gravité" })).toContainText("critique");
  await page.getByRole("combobox", { name: "Gravité" }).click();
  await page.getByRole("option", { name: "Toutes" }).click();
  await expect(page).not.toHaveURL(/severity/);
  await expect(page.getByRole("combobox", { name: "Gravité" })).toHaveText("Toutes");
});

test("un tableau complet se trie, et une ligne sans valeur reste en bas", async ({
  app,
  page,
}) => {
  await app.open("/splunk");
  const table = page.getByRole("table", { name: "Règles de détection" });
  const first = table.locator("tbody tr").first();
  const last = table.locator("tbody tr").last();
  const header = table.getByRole("columnheader", { name: "Alertes", exact: true });
  await header.getByRole("button").click();
  await expect(header).toHaveAttribute("aria-sort", "descending");
  await expect(first).toContainText("MCP-002");
  await header.getByRole("button").click();
  await expect(header).toHaveAttribute("aria-sort", "ascending");
  await expect(first).toContainText("MCP-006");
  for (const order of ["ascending", "descending"]) {
    const date = table.getByRole("columnheader", { name: "Dernière alerte" });
    await date.getByRole("button").click();
    await expect(date).toHaveAttribute("aria-sort", order);
    await expect(last).toContainText("MCP-006");
  }
});

import { expect, REAL, test } from "./fixtures";

test.skip(!REAL, "Demande une vraie console, avec des données que l'on peut changer.");

test("ce qu'une autre fenêtre change s'affiche ici sans rien recharger", async ({
  app,
  page,
  context,
}) => {
  const address = `/incidents/${process.env.CONSOLE_INCIDENT}`;
  await app.open(address);
  await expect(page.getByText("En direct", { exact: true })).toBeVisible();
  const other = await context.newPage();
  await other.goto(address);
  const note = `Observation en direct ${Date.now()}`;
  await other.getByRole("button", { name: "Ajouter une note" }).click();
  await other.getByLabel("Observation").fill(note);
  await other.getByRole("dialog").getByRole("button", { name: "Ajouter une note" }).click();
  // Bien avant la relecture régulière, faite toutes les 30 secondes.
  await expect(page.getByText(note)).toBeVisible({ timeout: 5_000 });
});

test("la priorité choisie se retrouve dans la liste", async ({ app, page }) => {
  const number = process.env.CONSOLE_INCIDENT ?? "";
  const window = page.getByRole("dialog");
  await app.open(`/incidents/${number}`);
  // Une priorité déjà choisie serait refusée : l'essai doit pouvoir se rejouer.
  const [name, code] = (await page.getByRole("main").getByText("P4", { exact: true }).count())
    ? ["P3, normale", "P3"]
    : ["P4, basse", "P4"];
  await page.getByRole("button", { name: "Changer la priorité" }).click();
  await page.getByRole("combobox", { name: "Priorité" }).click();
  await page.getByRole("option", { name }).click();
  await window.getByRole("button", { name: "Choisir cette priorité" }).click();
  await expect(page.getByText("Priorité choisie.")).toBeVisible();

  await app.open(`/incidents?priority=${code}&text=${number}`);
  const row = page.getByRole("row").filter({ has: page.getByRole("link", { name: `${number}. ` }) });
  await expect(row).toContainText(code);
  await expect(row).toContainText("choisie");
});

test("une règle s'essaie sans qu'aucun outil soit appelé", async ({ app, page }) => {
  await app.open("/regles");
  for (const [field, choice] of [
    ["Agent", "agent-stagiaire"],
    ["Pour", "camille.desrosiers"],
    ["Outil", "read_sensitive_file"],
  ] as const) {
    await page.getByRole("combobox", { name: field, exact: true }).click();
    await page.getByRole("option", { name: choice, exact: true }).click();
  }
  await page.getByLabel(/^Cible/).fill("salaires.csv");
  await page.getByRole("button", { name: "Demander l'avis" }).click();
  const advice = page.getByRole("region", { name: "Avis des règles" });
  await expect(advice).toContainText("refusé");
  await expect(advice).toContainText("outil non permis");
  await expect(advice).toContainText("sensitive/salaires.csv");
});

test("un incident est pris en charge, confié, noté puis clos pour de vrai", async ({ app, page }) => {
  await app.open(`/incidents/${process.env.CONSOLE_INCIDENT_TO_CLOSE}`);
  const facts = page.getByRole("main");
  const window = page.getByRole("dialog");

  await page.getByRole("button", { name: "Prendre en charge" }).click();
  await window.getByRole("button", { name: "Prendre en charge" }).click();
  await expect(facts.getByText("en cours", { exact: true })).toBeVisible();

  // Confié à un autre compte de la console, s'il y en a un.
  await page.getByRole("button", { name: "Confier à quelqu'un" }).click();
  await page.getByRole("combobox", { name: "Analyste" }).click();
  const others = page.getByRole("option").filter({ hasNotText: "Choisir" });
  if ((await others.count()) > 0) {
    const other = (await others.first().innerText()).trim();
    await others.first().click();
    await window.getByRole("button", { name: "Confier l'incident" }).click();
    await expect(page.getByText("Incident confié.")).toBeVisible();
    await expect(facts.getByText(other, { exact: true })).toBeVisible();
  } else {
    await page.keyboard.press("Escape");
    await page.keyboard.press("Escape");
  }

  const note = `Observation d'essai ${Date.now()}`;
  await page.getByRole("button", { name: "Ajouter une note" }).click();
  await page.getByLabel("Observation").fill(note);
  await window.getByRole("button", { name: "Ajouter une note" }).click();
  await expect(facts.getByText(note)).toBeVisible();

  await page.getByRole("button", { name: "Clore", exact: true }).click();
  await page.getByRole("combobox", { name: "Verdict" }).click();
  await page.getByRole("option", { name: "exercice" }).click();
  await page.getByLabel("Conclusion").fill("Clos par un essai de l'interface.");
  await page.getByRole("button", { name: "Clore l'incident" }).click();
  await expect(page.getByText("Incident clos.")).toBeVisible();

  // Relu depuis la base, et non gardé par la page.
  await page.reload();
  await app.settled();
  await expect(facts.getByText(note)).toBeVisible();
  await expect(facts.getByText("clos", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Clore", exact: true })).toHaveCount(0);
});

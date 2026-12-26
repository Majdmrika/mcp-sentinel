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
  const number = process.env.CONSOLE_INCIDENT_TO_CLOSE;
  test.skip(!number, "Demande un incident à clore : CONSOLE_INCIDENT_TO_CLOSE.");
  await app.open(`/incidents/${number}`);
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

test("une enquête va du graphe à une session, avec les mêmes nombres partout", async ({
  app,
  page,
}) => {
  await app.open("/enquete?period=30d");
  await expect(page.getByTestId("chronologie").locator("canvas")).toBeVisible();
  const graph = page.getByRole("figure", { name: "Qui a demandé quoi" });
  const total = async () => {
    const title = await page.getByRole("heading", { name: /appels? d'outils?$/ }).innerText();
    return Number(title.replaceAll(/\D/g, ""));
  };
  // Le graphe porte sur tous les appels, pas seulement sur ceux de la liste.
  const agents = await graph.locator("button").evaluateAll((nodes) => {
    const left = Math.min(...nodes.map((node) => node.getBoundingClientRect().left));
    return nodes
      .filter((node) => node.getBoundingClientRect().left === left)
      .map((node) => Number(node.lastElementChild?.textContent?.replaceAll(/\D/g, "")));
  });
  expect(agents.reduce((sum, calls) => sum + calls, 0)).toBe(await total());

  const first = graph.locator("button").first();
  const agent = (await first.locator("span").first().innerText()).trim();
  await first.click();
  await graph.getByRole("link", { name: "En savoir plus" }).click();
  await expect(page).toHaveURL(
    ({ pathname, searchParams }) =>
      pathname === "/enquete" &&
      searchParams.get("agent") === agent &&
      searchParams.get("period") === "30d",
  );
  await app.settled();
  const calls = page.getByRole("table", { name: "Appels de l'enquête" });
  await expect(calls.getByRole("row").nth(1)).toContainText(agent);

  await calls.getByRole("row").nth(1).getByRole("link").click();
  await expect(page).toHaveURL(/\/enquete\?session=/);
  await page.getByRole("link", { name: "Tous ses événements" }).click();
  await expect(page).toHaveURL(/\/evenements\?session=/);
  await expect(page.getByRole("heading", { name: /événements?$/ })).toBeVisible();
});

test("une alerte que personne ne suit ouvre un incident, jusqu'au rapport", async ({
  app,
  page,
}) => {
  const window = page.getByRole("dialog");
  await app.open("/alertes?status=none&period=30d");
  const alert = page.getByRole("table").getByRole("link").first();
  const address = await alert.getAttribute("href");
  await alert.click();
  await page.getByRole("button", { name: "Ouvrir un incident" }).click();
  await window.getByLabel("Pourquoi").fill("Suivie par un essai de l'interface.");
  await window.getByRole("button", { name: "Ouvrir un incident" }).click();
  await expect(page).toHaveURL(/\/incidents\/\d+$/);
  const followed = page.getByRole("table", { name: "Alertes de l'incident" });
  await expect(followed.locator(`a[href="${address}"]`)).toBeVisible();
  await expect(page.getByTestId("chronologie").locator("canvas")).toBeVisible();
  await page.getByRole("link", { name: "Rapport à imprimer" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Rapport technique, incident");
  await expect(page.getByRole("main")).toContainText("Suivie par un essai de l'interface.");
});

test("une réponse est refusée, une autre approuvée, et la page le relit dans la base", async ({
  app,
  page,
}) => {
  test.skip(!process.env.CONSOLE_RESPONSES, "Révoque pour de vrai les jetons d'un agent.");
  const window = page.getByRole("dialog");
  for (const [gesture, confirm, told] of [
    ["Refuser", "Refuser", /refusée/],
    ["Approuver", "Révoquer les jetons", /exécutée/],
  ] as const) {
    await app.open("/incidents?vue=reponses");
    const waiting = page.getByRole("region", { name: /^Réponse \d+$/ });
    const first = waiting.first();
    const name = (await first.getAttribute("aria-label")) ?? "";
    const incident = await first.getByRole("link", { name: /^Incident/ }).getAttribute("href");
    await first.getByRole("button", { name: gesture }).click();
    await window.getByLabel("Motif").fill(`Essai de l'interface : ${gesture}`);
    await window.getByRole("button", { name: confirm }).click();
    await expect(page.getByText(told)).toBeVisible();
    await app.open(incident ?? "");
    const kept = page.getByRole("region", { name, exact: true });
    await expect(kept).toContainText(`Essai de l'interface : ${gesture}`);
    await expect(kept.getByRole("button")).toHaveCount(0);
  }
});

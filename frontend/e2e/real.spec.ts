import { expect, REAL, test } from "./fixtures";

test.skip(!REAL, "Demande une vraie console, avec des données que l'on peut changer.");

test("un incident est pris en charge, noté puis clos pour de vrai", async ({ app, page }) => {
  await app.open(`/incidents/${process.env.CONSOLE_INCIDENT_TO_CLOSE}`);
  const facts = page.getByRole("main");
  const window = page.getByRole("dialog");

  await page.getByRole("button", { name: "Prendre en charge" }).click();
  await window.getByRole("button", { name: "Prendre en charge" }).click();
  await expect(facts.getByText("en cours", { exact: true })).toBeVisible();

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

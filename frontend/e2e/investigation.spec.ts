import type { Page } from "@playwright/test";

import { expect, REAL, test } from "./fixtures";

test.skip(REAL, "réponses choisies par l'essai");

/** Lignes des règles, au-dessus de celles des agents. */
const RULES = 4;

/** Parcourt une ligne du dessin jusqu'à un fait que l'on peut choisir. */
async function aim(page: Page, lane: number) {
  const drawing = page.getByTestId("chronologie");
  await drawing.scrollIntoViewIfNeeded();
  await expect(drawing.locator("canvas")).toBeVisible();
  // Une page qui s'ouvre glisse de quelques pixels : mesurée trop tôt, elle ferait viser à côté.
  await drawing.evaluate((place) =>
    Promise.all(
      document
        .getAnimations()
        .filter(({ effect }) => effect instanceof KeyframeEffect && effect.target?.contains(place))
        .map(({ finished }) => finished),
    ).then(() => undefined),
  );
  const box = await drawing.boundingBox();
  if (!box) throw new Error("chronologie absente");
  // Le haut de la ligne d'un agent porte ses appels autorisés.
  const y = box.y + 4 + 28 * lane + (lane < RULES ? 14 : 6);
  for (let x = box.x + 120; x < box.x + box.width; x += 3) {
    await page.mouse.move(x, y);
    const cursor = await drawing.evaluate((place) =>
      [place, ...place.querySelectorAll("div")].map((part) => getComputedStyle(part).cursor),
    );
    if (cursor.includes("pointer")) return { x, y };
  }
  throw new Error(`rien à choisir sur la ligne ${lane}`);
}

test("la chronologie mène à l'alerte et à la session, sans enfreindre la politique du navigateur", async ({
  app,
  page,
}) => {
  await app.open("/enquete?period=7d");
  const alert = await aim(page, 0);
  // L'infobulle est dessinée : la page ne reçoit aucun texte à interpréter.
  await expect(page.getByTestId("chronologie")).not.toContainText("MCP-001");
  await page.mouse.click(alert.x, alert.y);
  await expect(page).toHaveURL(/\/alertes\/00000000-/);
  await page.goBack();
  const call = await aim(page, 5);
  await page.mouse.click(call.x, call.y);
  await expect(page).toHaveURL(/\/enquete\?session=00000000-.*&period=30d/);
  await expect(page.getByText("Tous ses événements")).toBeVisible();
});

test("la chronologie se rapproche au clavier et garde sa place après une relecture", async ({
  app,
  page,
}) => {
  await app.open("/enquete");
  const drawing = page.getByTestId("chronologie");
  await expect(drawing.locator("canvas")).toBeVisible();
  const whole = await drawing.screenshot();
  await page.getByRole("button", { name: "Rapprocher" }).focus();
  await page.keyboard.press("Enter");
  await page.keyboard.press("Enter");
  const close = await drawing.screenshot();
  expect(close.equals(whole)).toBe(false);
  const before = app.reads.filter(({ path }) => path === "/investigation").length;
  await app.say("ready");
  await app.say("change", ["everything"]);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect
    .poll(() => app.reads.filter(({ path }) => path === "/investigation").length)
    .toBeGreaterThan(before);
  await page.waitForTimeout(300);
  expect((await drawing.screenshot()).equals(close)).toBe(true);
  await page.getByRole("button", { name: "Tout voir" }).click();
  await page.mouse.move(0, 0);
  await expect.poll(async () => (await drawing.screenshot()).equals(whole)).toBe(true);
});

test("un filtre d'enquête passe dans l'adresse et dans la question posée au serveur", async ({
  app,
  page,
}) => {
  await app.open("/enquete");
  await page.getByLabel("Agent", { exact: true }).fill("agent-rh");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/agent=agent-rh/);
  await expect
    .poll(() => app.reads.findLast(({ path }) => path === "/investigation")?.query)
    .toMatch(/agent=agent-rh.*period=24h|period=24h.*agent=agent-rh/);
  const graph = page.getByRole("figure", { name: "Qui a demandé quoi" });
  await graph.getByRole("button", { name: /^read_public_file/ }).click();
  await graph.getByRole("link", { name: "En savoir plus" }).click();
  await expect(page).toHaveURL(/\/enquete\?tool=read_public_file/);
  await page.getByRole("button", { name: "Effacer les filtres" }).click();
  await expect(page).not.toHaveURL(/tool=/);
});

test("Splunk arrêté, l'incident montre encore la chronologie de ses alertes", async ({
  app,
  page,
}) => {
  app.reply("GET /incidents/7/calls", { status: 503, body: { detail: "Splunk ne répond pas" } });
  await app.open("/incidents/7");
  await expect(page.getByRole("alert")).toContainText("Splunk ne répond pas.");
  await expect(page.getByTestId("chronologie").locator("canvas")).toBeVisible();
  await expect(page.getByRole("table", { name: "Alertes de l'incident" })).toBeVisible();
  // Une panne ne se lit jamais comme « aucun appel ».
  await expect(page.getByText(/Aucun appel d'outil/)).toHaveCount(0);
});

test("la grille et les tactiques mènent aux alertes et aux techniques", async ({ app, page }) => {
  await app.open("/menaces");
  await page.getByRole("button", { name: "Tout", exact: true }).click();
  await expect(page.getByText("Les 30 derniers jours seulement.")).toBeVisible();
  const grid = page.getByRole("table", { name: "Alertes par type d'attaque et par moment" });
  await expect(grid.getByRole("row")).toHaveCount(4);
  await expect(grid.getByRole("row", { name: /sans type indiqué/ }).getByRole("link")).toHaveCount(0);
  await grid.getByRole("link", { name: "injection indirecte" }).click();
  await expect(page).toHaveURL(/\/alertes\?attack=indirect_prompt_injection&period=30d/);
});

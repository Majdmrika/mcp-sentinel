import { expect, REAL, test } from "./fixtures";

test("la recherche mène partout au clavier", async ({ app, page }) => {
  await app.open("/");
  await page.keyboard.press("Control+k");
  const field = page.getByRole("combobox", { name: /Page, numéro d'incident/ });
  await expect(field).toBeFocused();
  await field.pressSequentially("evene");
  await expect(page.getByRole("option").first()).toHaveText("Événements");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/evenements$/);
  await expect(field).toBeHidden();

  await app.settled();
  await page.keyboard.press("Control+k");
  await field.pressSequentially(process.env.CONSOLE_INCIDENT ?? "7");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/incidents\/\d+$/);

  await app.settled();
  await page.keyboard.press("Control+k");
  await field.pressSequentially("agent-rh");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/alertes\?agent=agent-rh&period=all$/);
});

test("le thème et le menu choisis restent après un rechargement", async ({ app, page }) => {
  await app.open("/");
  const html = page.locator("html");
  await expect(html).toHaveAttribute("data-theme", "dark");
  const dark = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await page.getByRole("button", { name: /^Compte/ }).click();
  await page.getByRole("menuitemradio", { name: "Clair" }).click();
  await expect(html).toHaveAttribute("data-theme", "light");
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).not.toBe(dark);
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: "Déplier le menu" }).click();
  await page.reload();
  await app.settled();
  await expect(html).toHaveAttribute("data-theme", "light");
  await page.getByRole("button", { name: "Réduire le menu" }).click();
  // Réduit, le menu garde ses noms pour un lecteur d'écran et les montre au survol.
  const link = page.getByRole("link", { name: "Rapports" });
  await link.hover();
  await expect(page.getByText("Rapports", { exact: true })).toBeVisible();
});

test("à 1280 px, le tableau des alertes se lit sans défiler de côté", async ({ app, page }) => {
  await app.open("/alertes");
  const table = page.getByRole("table");
  const hidden = await table.evaluate((element) => {
    const frame = element.parentElement ?? element;
    return frame.scrollWidth - frame.clientWidth;
  });
  expect(hidden).toBeLessThanOrEqual(0);
});

test("sur un téléphone, le menu est un tiroir", async ({ app, page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await app.open("/");
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Menu" });
  await drawer.getByRole("link", { name: "Rapports" }).click();
  await expect(page).toHaveURL(/\/rapports$/);
  await expect(drawer).toBeHidden();
});

test("un rapport s'imprime en clair et sans menu", async ({ app, page }) => {
  await app.open(`/rapports/incident/${process.env.CONSOLE_INCIDENT ?? "7"}`);
  await page.emulateMedia({ media: "print" });
  await expect(page.getByRole("navigation", { name: "Pages de la console" })).toBeHidden();
  const background = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  expect(background).toBe("rgb(255, 255, 255)");
});

test.describe("pannes", () => {
  test.skip(REAL, "Pannes simulées.");

  test("une coupure s'affiche, puis la console reprend seule", async ({ app, page }) => {
    await page.clock.install();
    await app.open("/incidents");
    app.disconnect(true);
    await page.clock.runFor(31_000);
    const banner = page.getByText(/La console ne répond plus/);
    await expect(banner).toContainText("Ce qui est affiché date de");
    // Ce qui était lu reste lisible.
    await expect(page.getByRole("heading", { name: "62 incidents ouverts" })).toBeVisible();
    app.disconnect(false);
    await page.clock.runFor(6_000);
    await expect(banner).toBeHidden();
    await expect(page.getByRole("alert")).toHaveCount(0);
  });

  test("une relecture automatique ne prolonge pas la session", async ({ app, page }) => {
    await page.clock.install();
    await app.open("/incidents");
    await page.clock.runFor(31_000);
    const reads = () => app.reads.filter(({ path }) => path === "/incidents");
    await expect.poll(() => reads().length).toBe(2);
    expect(reads().map(({ background }) => background)).toEqual([false, true]);
    await page.getByRole("button", { name: "Clos", exact: true }).click();
    await expect.poll(() => reads().length).toBe(3);
    expect(reads()[2]?.background).toBe(false);
  });

  test("une panne ne se lit pas comme une liste vide", async ({ app, page }) => {
    app.reply("GET /alerts", { status: 503, body: { detail: "PostgreSQL ne répond pas" } });
    await app.open("/alertes");
    await expect(page.getByRole("alert")).toContainText("PostgreSQL ne répond pas.");
    await expect(page.getByText(/Aucune alerte/)).toHaveCount(0);
    app.reply("GET /alerts", { body: { alerts: [], total: 0, page: 1, page_size: 25, rules: [] } });
    await page.getByRole("button", { name: "Réessayer" }).click();
    await expect(page.getByText("Aucune alerte ne correspond à ces filtres.")).toBeVisible();
  });

  test("une page qui ne se charge pas laisse le menu en place", async ({ app, page }) => {
    app.expect(/Failed to load resource|dynamically imported module|error occurred in/);
    await app.open("/");
    await page.route("**/assets/ReportsPage*", (route) => route.abort());
    await page.getByRole("link", { name: "Rapports" }).click();
    await expect(page.getByRole("heading", { name: "Page indisponible" })).toBeVisible();
    await page.getByRole("link", { name: "Incidents", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Incidents" })).toBeVisible();
  });

  test("une session finie ne laisse rien à lire", async ({ app, page }) => {
    await app.open("/incidents");
    app.reply("GET /reports", { status: 401, body: { detail: "connexion requise" } });
    await page.getByRole("link", { name: "Rapports" }).click();
    await expect(page.getByText(/Votre session est finie/)).toBeVisible();
    await expect(page.getByRole("navigation")).toHaveCount(0);
  });
});

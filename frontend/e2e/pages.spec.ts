import { gzipSync } from "node:zlib";

import { AxeBuilder } from "@axe-core/playwright";

import { expect, REAL, test } from "./fixtures";

const NUMBER = process.env.CONSOLE_INCIDENT ?? "7";
const PAGES = [
  ["/", "Vue d'ensemble"],
  ["/alertes", "Alertes de sécurité"],
  [`/alertes/${process.env.CONSOLE_ALERT ?? "1"}`, "Alerte"],
  ["/incidents", "Incidents"],
  ["/incidents?vue=reponses", "Incidents"],
  [`/incidents/${NUMBER}`, `Incident ${NUMBER}`],
  ["/enquete?period=30d", "Enquête"],
  ["/evenements", "Événements"],
  ["/surveillance", "Agents et serveurs MCP"],
  ["/menaces", "Renseignement sur les menaces"],
  ["/regles", "Règles d'accès"],
  ["/splunk", "Intégration Splunk"],
  ["/rapports", "Rapports"],
  ["/administration", "Comptes et sessions"],
  [`/rapports/incident/${NUMBER}`, `Rapport technique, incident ${NUMBER}`],
  ["/inconnue", "Page introuvable"],
] as const;
const WIDTHS = [390, 768, 1280, 1920, 2560];

for (const [path, title] of PAGES) {
  test(`${path} s'affiche, sans défaut d'accessibilité ni débordement`, async ({ app, page }) => {
    await app.open(path);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(title);
    if (!REAL) await expect(page.getByRole("alert")).toHaveCount(0);

    for (const theme of ["dark", "light"]) {
      await page.evaluate((name) => (document.documentElement.dataset.theme = name), theme);
      // Une couleur en transition fausserait la mesure du contraste.
      await page.evaluate(() =>
        Promise.allSettled(
          document
            .getAnimations()
            .filter((animation) => animation instanceof CSSTransition)
            .map((transition) => transition.finished),
        ),
      );
      const { violations } = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
        .analyze();
      expect(violations.map(({ id, nodes }) => [theme, id, nodes[0]?.html])).toEqual([]);
    }

    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 });
      const extra = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(extra, `débordement à ${width} px`).toBeLessThanOrEqual(0);
    }
  });
}

test("la page de connexion est accessible", async ({ app, page }) => {
  test.skip(REAL, "déjà franchie par chaque essai");
  app.reply("GET /session", { status: 401, body: { detail: "connexion requise" } });
  await page.goto("/");
  await expect(page.getByLabel("Nom du compte")).toBeVisible();
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(violations.map(({ id }) => id)).toEqual([]);
});

test("le premier écran reste léger", async ({ app, page }) => {
  const sizes: Promise<number>[] = [];
  page.on("response", (response) => {
    if (response.url().endsWith(".js")) {
      sizes.push(response.body().then((body) => gzipSync(body).length));
    }
  });
  await app.open("/");
  const total = (await Promise.all(sizes)).reduce((sum, size) => sum + size, 0);
  expect(total).toBeGreaterThan(50_000);
  expect(total).toBeLessThan(200_000);
});

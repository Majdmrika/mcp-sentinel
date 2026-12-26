import { ANSWERS } from "./data";
import { expect, REAL, test } from "./fixtures";

test.skip(REAL, "Annonces simulées. Le vrai flux est éprouvé dans real.spec.ts.");

test("une annonce relit ce qu'elle concerne, une seule fois, sans prolonger la session", async ({
  app,
  page,
}) => {
  await app.open("/incidents");
  await expect(page.getByText("En direct")).toBeVisible();
  const reads = (path: string) => app.reads.filter((read) => read.path === path);
  const people = reads("/people").length;
  // Une rafale, comme pendant une attaque.
  for (let time = 0; time < 20; time += 1) await app.say("change", ["incident:9", "incidents"]);
  await expect.poll(() => reads("/incidents").length).toBeGreaterThan(1);
  await page.waitForTimeout(1500);
  expect(reads("/incidents").length).toBeLessThanOrEqual(3);
  expect(reads("/incidents").at(-1)?.background).toBe(true);
  expect(reads("/people")).toHaveLength(people);
});

test("un nouveau message s'affiche aussitôt et mène à son incident", async ({ app, page }) => {
  await app.open("/evenements");
  await expect(page.getByText("En direct", { exact: true })).toBeVisible();
  const { messages, ...rest } = ANSWERS["/notifications"];
  await expect(page.getByRole("button", { name: "Messages 5" })).toBeVisible();
  const [last] = messages;
  if (!last) throw new Error("données d'essai vides");
  const added = { ...last, notification_id: 10, message: "Incident 7 : priorité P1." };
  app.reply("GET /notifications", { body: { ...rest, messages: [added, ...messages], total: 6 } });
  await app.say("change", ["notifications"]);
  await expect(page.getByRole("button", { name: "Messages 6" })).toBeVisible();
  await page.getByRole("link", { name: "Incident 7 : priorité P1." }).click();
  await expect(page).toHaveURL(/\/incidents\/7$/);
});

test("une demande d'accord d'un agent est annoncée partout", async ({ app, page }) => {
  await app.open("/rapports");
  await expect(page.getByText("En direct")).toBeVisible();
  const { waiting, ...rest } = ANSWERS["/overview"];
  await expect(page.getByRole("link", { name: "Règles d'accès, 1 à traiter" })).toBeVisible();
  app.reply("GET /overview", { body: { ...rest, waiting: { ...waiting, approvals: 2 } } });
  await app.say("change", ["approvals"]);
  await page.getByRole("link", { name: "Un agent demande un accord pour agir" }).click();
  await expect(page).toHaveURL(/\/regles$/);
});

test("un flux refusé se voit, puis reprend seul et relit tout", async ({ app, page }) => {
  await page.clock.install();
  await app.open("/incidents");
  await expect(page.getByText("En direct")).toBeVisible();
  await app.breakStream();
  await expect(page.getByText("Relecture régulière")).toBeVisible();
  const before = app.reads.filter(({ path }) => path === "/people").length;
  await page.clock.runFor(31_000);
  await expect(page.getByText("En direct")).toBeVisible();
  await expect
    .poll(() => app.reads.filter(({ path }) => path === "/people").length)
    .toBeGreaterThan(before);
});

test("un onglet caché rend sa liaison et la reprend quand il revient", async ({ app, page }) => {
  await app.open("/incidents");
  expect(await app.openStreams()).toBe(1);
  await app.show(false);
  expect(await app.openStreams()).toBe(0);
  await app.show(true);
  expect(await app.openStreams()).toBe(1);
  await expect(page.getByText("En direct")).toBeVisible();
});

test("la fin de la session, dite par le flux, ramène à la connexion", async ({ app, page }) => {
  await app.open("/incidents");
  app.reply("GET /incidents", { status: 401, body: { detail: "connexion requise" } });
  await app.say("closed");
  await expect(page.getByText(/Votre session est finie/)).toBeVisible();
  expect(await app.openStreams()).toBe(0);
});

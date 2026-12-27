import { defineConfig } from "@playwright/test";

const PORT = 4173;

/**
 * Essais dans un vrai navigateur, celui de ce PC ou de GitHub : rien n'est téléchargé.
 * Sans CONSOLE_URL, l'interface construite est servie avec la politique de sécurité du serveur et
 * des réponses fictives. Avec CONSOLE_URL, les pages sont ouvertes sur une vraie console.
 */
export default defineConfig({
  testDir: "e2e",
  outputDir: "node_modules/.cache/playwright",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers: 4,
  reporter: "line",
  use: {
    baseURL: process.env.CONSOLE_URL ?? `http://127.0.0.1:${PORT}`,
    channel: process.env.PLAYWRIGHT_CHANNEL ?? "chrome",
    locale: "fr-FR",
    timezoneId: "Europe/Paris",
    viewport: { width: 1280, height: 800 },
  },
  ...(!process.env.CONSOLE_URL && {
    webServer: { command: `node e2e/server.mjs ${PORT}`, port: PORT, reuseExistingServer: false },
  }),
});

import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    // Le navigateur ne parle qu'à la console : aucun identifiant Splunk ne passe par ici.
    // L'en-tête Host est gardé tel quel : la console le compare à l'origine de la page.
    proxy: { "/api": { target: "http://127.0.0.1:8200", changeOrigin: false } },
  },
  build: {
    // Un petit fichier recopié en « data: » serait bloqué par la politique du navigateur.
    assetsInlineLimit: 0,
  },
  test: {
    include: ["src/**/*.test.{ts,tsx}"],
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    restoreMocks: true,
  },
});

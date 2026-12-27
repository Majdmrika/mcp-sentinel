import "@testing-library/jest-dom/vitest";
import { cleanup, configure } from "@testing-library/react";
import { afterEach, vi } from "vitest";

// Absent de jsdom. Les essais se font comme sur un petit écran : menu réduit.
vi.stubGlobal("matchMedia", (query: string) => ({
  matches: false,
  media: query,
  addEventListener: () => {},
  removeEventListener: () => {},
}));

// Absent de jsdom aussi. Muet : chaque essai qui suit le direct le remplace.
vi.stubGlobal(
  "EventSource",
  class {
    addEventListener() {}
    close() {}
  },
);

// Chaque page est un fichier à part : sur une machine chargée, le premier peut se faire attendre.
configure({ asyncUtilTimeout: 5000 });

afterEach(cleanup);

import { readFileSync } from "node:fs";

import { expect, test as base, type Cookie, type Page, type Route } from "@playwright/test";

import type { Role } from "../src/services/types";
import { ANSWERS, session } from "./data";

/** Vraie console à éprouver, avec un compte de test, au lieu des réponses fictives. */
export const REAL = process.env.CONSOLE_URL !== undefined;

/** Session ouverte une fois : le serveur limite, à raison, le nombre de connexions. */
let cookies: Cookie[] = [];

type Reply = { status?: number; body?: unknown };

type Stream = EventTarget & { readyState: number };
declare global {
  var streams: Stream[];
}

/** Dans la page, un flux que l'essai commande : Playwright ne sait pas garder une réponse ouverte. */
function commandStreams() {
  globalThis.streams = [];
  globalThis.EventSource = class extends EventTarget {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSED = 2;
    readyState = 0;

    constructor() {
      super();
      globalThis.streams.push(this);
      queueMicrotask(() => {
        this.readyState = 1;
        this.dispatchEvent(new MessageEvent("ready", { data: "[]" }));
      });
    }

    close() {
      this.readyState = 2;
    }
  } as unknown as typeof EventSource;
}

class Console {
  readonly posts: { path: string; body: unknown }[] = [];
  /** Lectures reçues, et si l'écran les a faites seul. */
  readonly reads: { path: string; query: string; background: boolean }[] = [];
  private readonly replies = new Map<string, Reply>();
  private role: Role = "admin";
  private cut = false;

  constructor(
    readonly page: Page,
    private readonly expected: RegExp[],
  ) {}

  async start() {
    if (REAL) {
      await this.page.context().addCookies(cookies);
      return;
    }
    await this.page.addInitScript(commandStreams);
    await this.page.route("**/api/**", (route) => this.answer(route));
  }

  private async answer(route: Route) {
    if (this.cut) return route.abort("connectionrefused");
    const request = route.request();
    const { pathname, search } = new URL(request.url());
    const path = pathname.slice("/api".length);
    if (request.method() !== "GET") {
      this.posts.push({ path, body: request.postDataJSON() });
    } else {
      const background = "mcp-sentinel-background" in request.headers();
      this.reads.push({ path, query: search, background });
    }
    const chosen =
      this.replies.get(`${request.method()} ${path}`) ??
      (path === "/session" && request.method() !== "DELETE"
        ? { body: session(this.role) }
        : request.method() === "GET"
          ? { body: ANSWERS[path as keyof typeof ANSWERS] }
          : { status: 204 });
    const { status = chosen.body === undefined ? (chosen.status ?? 404) : 200, body } = chosen;
    if (status === 204) return route.fulfill({ status });
    return route.fulfill({ status, json: body ?? { detail: "inconnu" } });
  }

  as(role: Role) {
    this.role = role;
  }

  reply(request: string, reply: Reply) {
    this.replies.set(request, reply);
    if ((reply.status ?? 200) >= 400) this.expect(/Failed to load resource/);
  }

  /** Le serveur annonce quelque chose. */
  async say(event: string, names: string[] = []) {
    await this.page.evaluate(
      ([type, data]) => {
        for (const stream of globalThis.streams.filter(({ readyState }) => readyState === 1)) {
          stream.dispatchEvent(new MessageEvent(type, { data }));
        }
      },
      [event, JSON.stringify(names)] as const,
    );
  }

  /** Le serveur refuse le flux : le navigateur ne réessaie pas de lui-même. */
  async breakStream() {
    await this.page.evaluate(() => {
      for (const stream of globalThis.streams) {
        stream.readyState = 2;
        stream.dispatchEvent(new Event("error"));
      }
    });
  }

  openStreams() {
    return this.page.evaluate(
      () => globalThis.streams.filter(({ readyState }) => readyState < 2).length,
    );
  }

  /** L'onglet passe derrière un autre, ou revient. */
  async show(visible: boolean) {
    await this.page.evaluate((state) => {
      Object.defineProperty(document, "visibilityState", { configurable: true, value: state });
      document.dispatchEvent(new Event("visibilitychange"));
    }, visible ? "visible" : "hidden");
  }

  /** Coupe ou rétablit le serveur. */
  disconnect(cut: boolean) {
    this.cut = cut;
    this.expect(/Failed to load resource/);
  }

  /** Message du navigateur que l'essai provoque lui-même. */
  expect(message: RegExp) {
    this.expected.push(message);
  }

  async open(path: string) {
    await this.page.goto(path);
    if (REAL) await this.signIn();
    await this.settled();
  }

  /** Toutes les réponses sont affichées. */
  async settled() {
    // Au premier démarrage, un PC chargé met plus de cinq secondes à ouvrir la page.
    const timeout = 30_000;
    await expect(this.page.getByRole("heading", { level: 1 })).toBeVisible({ timeout });
    await expect(this.page.getByRole("status", { name: "Chargement…" })).toHaveCount(0, { timeout });
  }

  private async signIn() {
    const name = this.page.getByLabel("Nom du compte");
    await this.page.getByRole("heading", { level: 1 }).waitFor();
    if (!(await name.isVisible())) return;
    const password = readFileSync(process.env.CONSOLE_PASSWORD_FILE ?? "", "utf8").trim();
    await name.fill(process.env.CONSOLE_NAME ?? "");
    await this.page.getByLabel("Mot de passe").fill(password);
    await this.page.getByRole("button", { name: "Se connecter" }).click();
    await this.page.getByRole("button", { name: /^Compte/ }).waitFor();
    cookies = await this.page.context().cookies();
  }
}

/** Chaque essai échoue si le navigateur signale une erreur ou une infraction à la politique. */
export const test = base.extend<{ app: Console }>({
  app: async ({ page }, run) => {
    const problems: string[] = [];
    // La page de connexion demande d'abord s'il existe une session : 401 est la réponse attendue.
    const expected = REAL ? [/status of 401/] : [];
    page.on("console", (message) => {
      if (message.type() === "error" || message.type() === "warning") problems.push(message.text());
    });
    page.on("pageerror", (error) => problems.push(error.message));
    const opened = new Console(page, expected);
    await opened.start();
    await run(opened);
    expect(problems.filter((text) => !expected.some((known) => known.test(text)))).toEqual([]);
  },
});

export { expect };

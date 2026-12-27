import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, it } from "vitest";

import type { Alert, Call, Flow } from "../../services/types";
import { arrange, MAX_NODES } from "./arrange";
import { Flows } from "./Flows";
import { HeatTable } from "./HeatTable";
import { MAX_AGENTS, story } from "./lanes";

const flow = (changes: Partial<Flow> = {}): Flow => ({
  agent_id: "agent-rh",
  tool_name: "read_public_file",
  resource: "public/guide.md",
  decision: "allow",
  calls: 10,
  sessions: 1,
  risk: 0,
  ...changes,
});

it("ne perd aucun appel, même quand les noms sont trop nombreux", () => {
  const flows = Array.from({ length: 30 }, (_, index) =>
    flow({ resource: `public/${index}.md`, calls: index + 1 }),
  );
  const { columns, ribbons } = arrange(flows);
  const total = flows.reduce((sum, { calls }) => sum + calls, 0);
  for (const nodes of columns) {
    expect(nodes.reduce((sum, { calls }) => sum + calls, 0)).toBe(total);
  }
  const resources = columns[2] ?? [];
  expect(resources).toHaveLength(MAX_NODES);
  expect(resources[0]?.name).toBe("public/29.md");
  expect(resources.at(-1)).toMatchObject({ name: null, others: 30 - MAX_NODES + 1 });
  expect(ribbons).toHaveLength(30);
});

it("garde chaque ruban à l'intérieur des cases qu'il relie", () => {
  const flows = [
    flow({ calls: 900 }),
    flow({ decision: "deny", calls: 1 }),
    flow({ agent_id: "agent-accueil", tool_name: "search_documents", resource: null, calls: 40 }),
  ];
  const { ribbons, height } = arrange(flows);
  for (const { path, starts, thickness } of ribbons) {
    expect(thickness).toBeGreaterThanOrEqual(1.5);
    for (const [index, node] of path.entries()) {
      const start = starts[index] ?? -1;
      expect(start).toBeGreaterThanOrEqual(node.top);
      expect(start + thickness).toBeLessThanOrEqual(node.top + node.height + 0.001);
      expect(node.top + node.height).toBeLessThanOrEqual(height + 0.001);
    }
  }
  // Un document absent n'est pas un document sans nom : il garde sa propre case.
  expect(ribbons.map(({ path }) => path[2].name)).toContain(null);
});

it("suit un nom choisi et dit où en savoir plus", () => {
  render(
    <Flows
      links={[flow(), flow({ decision: "deny", calls: 5 })]}
      explore={(column, name) => `/vers/${column}/${name}`}
    />,
  );
  const agent = screen.getByRole("button", { name: /agent-rh/ });
  fireEvent.click(agent);
  expect(agent.getAttribute("aria-pressed")).toBe("true");
  expect(screen.getByText(/15 appels, 5 refusés/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "En savoir plus" }).getAttribute("href")).toBe(
    "/vers/agent_id/agent-rh",
  );
});

it("donne une ligne à chaque règle et à chaque agent, sans en cacher", () => {
  const alert = {
    alert_id: "a",
    rule_id: "MCP-007",
    rule_name: "Data Exfiltration",
    severity: "critical",
    event_count: 2,
    first_seen: "2026-12-26T08:00:00Z",
    last_seen: "2026-12-26T09:00:00Z",
  } as Alert;
  const calls = Array.from({ length: MAX_AGENTS + 2 }, (_, index): Call => ({
    event_id: String(index),
    timestamp: `2026-12-26T0${index % 6}:30:00Z`,
    agent_id: `agent-${index}`,
    decision: "deny",
  }));
  const entry = {
    revision: 1,
    recorded_at: "2026-12-26T10:00:00Z",
    action: "noted",
    author: "camille",
    text: "",
  };
  const brief = { ...alert, alert_id: "b", last_seen: "2026-12-26T08:01:00Z" };
  const told = story([brief, alert], calls, [entry]);
  // La plus longue d'abord : la suivante se dessine par-dessus.
  expect(told.alerts.map(({ href }) => href)).toEqual(["/alertes/a", "/alertes/b"]);
  expect(told.lanes).toHaveLength(1 + MAX_AGENTS + 1);
  expect(told.lanes.at(-2)).toBe("3 autres agents");
  expect(told.calls).toHaveLength(calls.length);
  expect(told.calls.filter(({ lane }) => told.lanes[lane] === "3 autres agents")).toHaveLength(3);
  expect(told.lanes[told.gestures[0]?.lane ?? -1]).toBe("Journal");
  expect(told.span).toEqual([
    Date.parse("2026-12-26T00:30:00Z"),
    Date.parse("2026-12-26T10:00:00Z"),
  ]);
  expect(story([], [], []).span).toBeUndefined();
});

it("écrit chaque nombre de la grille, zéros et total compris", () => {
  render(
    <HeatTable
      label="Attaques"
      corner="Type"
      times={["1", "2", "3"]}
      rows={[{ key: "a", name: "injection", counts: [0, 4, 8] }]}
      tick={(time) => time}
      detail={(time) => `jour ${time}`}
    />,
  );
  const row = within(screen.getByRole("table", { name: "Attaques" })).getByRole("row", {
    name: /injection/,
  });
  const cells = within(row).getAllByRole("cell");
  expect(cells.map(({ textContent }) => textContent)).toEqual(["0", "4", "8", "12"]);
  expect(cells[0]?.style.backgroundColor).toBe("");
});

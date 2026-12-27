import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it } from "vitest";

import { ceiling, Columns } from "./charts";

it("choisit une graduation ronde qui contient toutes les valeurs", () => {
  expect([0, 4, 5, 11, 260, 999].map(ceiling)).toEqual([4, 4, 5, 20, 500, 1000]);
});

it("dessine à l'échelle et donne les mêmes chiffres en tableau", () => {
  const points = [
    { time: "1", yes: 30, no: 10 },
    { time: "2", yes: 0, no: 0 },
  ];
  render(
    <Columns
      label="Décisions"
      points={points}
      series={[
        { name: "oui", color: "bg-allow", value: (point) => point.yes },
        { name: "non", color: "bg-deny", value: (point) => point.no },
      ]}
      tick={(time) => time}
      detail={(time) => `jour ${time}`}
    />,
  );
  const [first, second] = screen.getAllByTestId("colonne");
  const heights = [...(first?.children ?? [])].map((bar) => (bar as HTMLElement).style.height);
  // Graduation la plus haute : 50.
  expect(heights).toEqual(["60%", "20%"]);
  expect(second?.children).toHaveLength(0);
  expect(screen.getByRole("row", { name: "jour 1 30 10", hidden: true })).toBeInTheDocument();
  fireEvent.mouseEnter(first as HTMLElement);
  expect(screen.getAllByText("jour 1")).toHaveLength(2);
});

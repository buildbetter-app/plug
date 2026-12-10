import { fireEvent, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { connections, declaredFields, condition } from "../ontology/schema";
import Explorer from "../ontology/Explorer";
import { demoWork, renderWork } from "./harness";
import type { Ontology } from "../api/types";

const fixture: Ontology = {
  format: "plug.ontology/2",
  version: 3,
  node_types: {
    supplier: {
      display_name: "Vendor",
      fields_schema: { properties: { name: { type: "string", minLength: 1 } } },
      compose: [{ trait: "named", config: {} }],
    },
    event: { display_name: "Event", fields_schema: {} },
  },
  traits: {
    named: {
      fields_schema: {
        properties: { name: { type: "string" } },
        required: ["name"],
      },
    },
  },
  edge_types: {
    serves: {
      from_traits: ["named"],
      to_types: ["event"],
      max_out: 1,
      allow_external: true,
    },
    relates: {},
    later: { from_types: ["event"], to_types: ["event"] },
  },
  plugins: {
    "plug.shell": {
      version: 1,
      ontology_view: {
        initial_type: "supplier",
        relationship_labels: { serves: "supplies" },
      },
    },
  },
};

it("resolves direction, wildcard and trait endpoints without counting records", () => {
  const out = connections(fixture, "supplier", "from");
  expect(out.find((e) => e.key === "serves")).toMatchObject({
    types: ["event"],
    external: true,
    matchesBy: ["named"],
  });
  expect(out.find((e) => e.key === "relates")?.any).toBe(true);
  expect(connections(fixture, "supplier", "to").map((e) => e.key)).toEqual([
    "relates",
  ]);
  expect(
    connections(fixture, "event", "to").find((e) => e.key === "serves")?.types,
  ).toEqual(["supplier"]);
  expect(
    connections(fixture, "event", "to").some((e) => e.key === "later"),
  ).toBe(true);
  expect(
    connections(fixture, "event", "from").some((e) => e.key === "later"),
  ).toBe(true);
  const [name] = declaredFields(fixture, "supplier");
  expect(name.required).toBe(true);
  expect(name.definitions.map((d) => d.source)).toEqual(["named", "supplier"]);
  expect(condition('node.fields.kind == "x" || other()')).toBe(
    'node.fields.kind == "x" || other()',
  );
});

it("opens an arbitrary manifest type, traverses its connection, and keeps the editor draft", async () => {
  const w = await demoWork();
  w.graph.ontology = fixture;
  const select = vi.fn();
  renderWork(
    w,
    <Explorer
      onOverview={vi.fn()}
      direction="from"
      onDirection={vi.fn()}
      onSelect={select}
    />,
  );
  expect(screen.getByRole("heading", { name: "Vendor" })).toBeTruthy();
  const area = within(screen.getByRole("region", { name: "Connections" }));
  expect(area.getByText("supplies")).toBeTruthy();
  fireEvent.click(
    within(
      area.getByText("supplies").closest(".ontology-relation") as HTMLElement,
    ).getByRole("button", { name: "Event" }),
  );
  expect(select).toHaveBeenCalledWith("event", "Vendor");
  fireEvent.click(screen.getByRole("button", { name: "Review JSON" }));
  fireEvent.change(
    screen.getByRole("textbox", { name: "Candidate ontology" }),
    { target: { value: "{draft" } },
  );
  fireEvent.click(screen.getByRole("button", { name: "Back to explorer" }));
  fireEvent.click(screen.getByRole("button", { name: "Review JSON" }));
  expect(
    (
      screen.getByRole("textbox", {
        name: "Candidate ontology",
      }) as HTMLTextAreaElement
    ).value,
  ).toBe("{draft");
});

it("identifies a stale type link and offers the current types", async () => {
  const w = await demoWork();
  w.graph.ontology = fixture;
  renderWork(
    w,
    <Explorer
      onOverview={vi.fn()}
      selected="deleted"
      direction="from"
      onDirection={vi.fn()}
      onSelect={vi.fn()}
    />,
  );
  expect(screen.getByText("deleted")).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "Vendor" })).toBeNull();
  expect(screen.getByRole("option", { name: "Vendor" })).toBeTruthy();
});

it("keeps one row per relationship in the overview and searches trait selectors", async () => {
  const w = await demoWork();
  w.graph.ontology = fixture;
  renderWork(
    w,
    <Explorer
      overview
      onOverview={vi.fn()}
      onSelect={vi.fn()}
      onDirection={vi.fn()}
    />,
  );
  expect(
    (screen.getByRole("combobox", { name: "Type" }) as HTMLSelectElement).value,
  ).toBe("");
  const rows = within(
    screen.getByRole("region", { name: "All relationships" }),
  );
  expect(rows.getAllByRole("listitem")).toHaveLength(3);
  fireEvent.change(rows.getByRole("textbox"), { target: { value: "named" } });
  expect(rows.getAllByRole("listitem")).toHaveLength(1);
  expect(rows.getByText("supplies")).toBeTruthy();
});

it("opens on specific incoming rules when only wildcard rules point out", async () => {
  const w = await demoWork();
  w.graph.ontology = {
    ...fixture,
    edge_types: { relates: {}, serves: fixture.edge_types!.serves },
  };
  renderWork(
    w,
    <Explorer
      selected="event"
      onOverview={vi.fn()}
      onDirection={vi.fn()}
      onSelect={vi.fn()}
    />,
  );
  expect(
    screen
      .getByRole("button", { name: /To Event/ })
      .getAttribute("aria-pressed"),
  ).toBe("true");
  expect(
    screen.getByText("Relationships for any target type", { exact: false }),
  ).toBeTruthy();
});

it("names both roles in an asymmetric relationship between two records of the same type", async () => {
  const w = await demoWork();
  w.graph.ontology = {
    ...fixture,
    edge_types: {
      replaces: {
        from_types: ["event"],
        to_types: ["event"],
        on_delete_to: "restrict",
      },
    },
  };
  for (const direction of ["from", "to"] as const) {
    const view = renderWork(
      w,
      <Explorer
        selected="event"
        direction={direction}
        onOverview={vi.fn()}
        onDirection={vi.fn()}
        onSelect={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByText("Connection details"));
    expect(
      screen.getByText("Deleting the source Event removes this connection."),
    ).toBeTruthy();
    expect(
      screen.getByText(
        "Deleting the target Event is blocked while this connection exists.",
      ),
    ).toBeTruthy();
    view.unmount();
  }
});

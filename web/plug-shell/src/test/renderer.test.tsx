import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import type { ViewKind } from "../api/types";
import DeclarativeRenderer from "../surfaces/DeclarativeRenderer";
import { demoWork, renderWork } from "./harness";

async function show(kind: ViewKind) {
  const work = await demoWork();
  renderWork(
    work,
    <DeclarativeRenderer
      spec={{ kind, node_type: "task" }}
      target={kind === "detail" ? "issue-142" : undefined}
    />,
  );
  return work;
}
it("shows active board columns, hides terminal work behind Show done, and keeps quick create", async () => {
  const w = await show("board");
  expect(screen.getAllByRole("region")).toHaveLength(4);
  expect(screen.queryByRole("region", { name: "Done" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /Show done/ }));
  expect(screen.getAllByRole("region")).toHaveLength(5);
  expect(
    within(screen.getByRole("region", { name: "Done" })).getByText("Land the space wire contract"),
  ).toBeTruthy();
  expect(screen.getByLabelText("Active work lease")).toBeTruthy();
  const open = screen.getByRole("region", { name: "Open" });
  fireEvent.click(within(open).getByText("Define the workspace navigation model"));
  expect(w.inspect).toHaveBeenCalledWith(expect.objectContaining({ id: "issue-142" }));
  fireEvent.click(screen.getByLabelText("Quick create task"));
  expect(w.create).toHaveBeenCalledWith("task");
});
it("marks work with a pending decision as Needs you and links the badge to Decisions", async () => {
  const w = await show("board");
  const card = screen.getByText("GATE: Choose Redis stream mitigation").closest("article")!;
  fireEvent.click(within(card).getByRole("button", { name: "Needs you" }));
  expect(w.openDecision).toHaveBeenCalledWith("redis");
  expect(w.inspect).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /^Needs you\s*\d/ }));
  const titles = screen
    .getAllByRole("article")
    .map((a) => within(a).getAllByRole("button")[1]?.textContent);
  expect(titles.sort()).toEqual([
    "GATE: Choose Redis stream mitigation",
    "GATE: Ship navigation v2 now or wait for the beta?",
    "Verify session cookie boundaries",
  ]);
});
it("shows the Needs you badge on list rows too", async () => {
  const w = await show("table");
  const row = screen.getByText("Verify session cookie boundaries").closest("tr")!;
  fireEvent.click(within(row).getByRole("button", { name: "Needs you" }));
  expect(w.openDecision).toHaveBeenCalledWith("security");
  expect(within(screen.getByRole("table")).getByText("Project")).toBeTruthy();
});
it("maps inline state transitions to the ontology's action name", async () => {
  const w = await show("table"),
    command = vi.spyOn(w.client, "command");
  fireEvent.change(screen.getByLabelText("State for Build the interactive board renderer"), {
    target: { value: "in_review" },
  });
  await waitFor(() =>
    expect(command).toHaveBeenCalledWith("std.state_machine", "transition", {
      node_id: "issue-145",
      action: "submit_review",
      to_state: "in_review",
    }),
  );
});
it("filters table rows by search, project and priority", async () => {
  await show("table");
  fireEvent.change(screen.getByRole("searchbox", { name: "Search tasks" }), {
    target: { value: "navigation" },
  });
  // Header + "workspace navigation model" + "keyboard navigation" + "navigation v2"
  expect(screen.getAllByRole("row")).toHaveLength(4);
  fireEvent.click(screen.getByRole("button", { name: "Filter" }));
  fireEvent.change(screen.getByLabelText("Priority", { selector: "select" }), {
    target: { value: "1" },
  });
  expect(screen.getAllByRole("row")).toHaveLength(3);
  fireEvent.change(screen.getByLabelText("Project", { selector: "select" }), {
    target: { value: "identity" },
  });
  expect(screen.getByText("No matching tasks")).toBeTruthy();
});
it("navigates the rendered issue rows with j, k, Enter and c", async () => {
  const w = await show("table");
  fireEvent.keyDown(window, { key: "j" });
  fireEvent.keyDown(window, { key: "j" });
  fireEvent.keyDown(window, { key: "k" });
  fireEvent.keyDown(document.activeElement!, { key: "Enter" });
  expect(w.inspect).toHaveBeenCalledWith(expect.objectContaining({ id: "issue-142" }));
  for (let i = 0; i < 40; i++) fireEvent.keyDown(window, { key: "j" });
  // Bounded by the last rendered row, never past it.
  expect(document.activeElement?.textContent).toContain("GATE: Ship navigation v2");
  fireEvent.keyDown(window, { key: "c" });
  expect(w.create).toHaveBeenCalled();
});
it("wraps long list titles instead of forcing them onto one line", async () => {
  await show("table");
  const title = screen.getByText("Stream commit events to connected clients");
  expect(title.className).toContain("whitespace-normal");
});
it("shows release ancestry, deploy state, shipped tasks, milestones and release gate", async () => {
  await show("timeline");
  expect(screen.getByText("staging")).toBeTruthy();
  expect(screen.getByText("production")).toBeTruthy();
  expect(screen.getByText("prod_release_go · pending")).toBeTruthy();
  expect(screen.getByText(/issue-151 · Land the space wire contract/)).toBeTruthy();
  expect(screen.getByText("Promoted from")).toBeTruthy();
  expect(screen.getByText("Layer 3")).toBeTruthy();
});
it("renders detail relationships, discussion, attachments, lease and editable CRDT text", async () => {
  const w = await show("detail");
  expect(screen.getByText("Relationships")).toBeTruthy();
  expect(screen.getByRole("button", { name: /Files \(\d+\)/ })).toBeTruthy();
  expect(await screen.findByText("Keep the board and list selection in sync.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Edit" }));
  const text = await screen.findByRole("textbox", { name: "Description" });
  fireEvent.change(text, { target: { value: "Updated **description**" } });
  fireEvent.click(screen.getByRole("button", { name: "Save text" }));
  await waitFor(async () =>
    expect(
      (await w.client.rpc("node.get", { node_id: "issue-142" })).fields.description,
    ).toBe("Updated **description**"),
  );
});
it("creates typed schema fields using tx.apply", async () => {
  const w = await show("form");
  fireEvent.change(screen.getByLabelText("Title"), {
    target: { value: "Keyboard review" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Create task" }));
  await waitFor(async () =>
    expect(
      (await w.client.rpc("node.query", { node_type: "task" })).nodes.find(
        (n) => n.fields.title === "Keyboard review",
      )?.fields,
    ).toMatchObject({ priority: 2, labels: [], kind: "task" }),
  );
});
it("reviews the exact plan digest and clears stale plans after edits", async () => {
  const w = await show("rail_plan_review");
  const input = screen.getByRole("textbox", { name: "Candidate ontology" });
  const candidate = { ...w.graph.ontology, version: 2 };
  fireEvent.change(input, { target: { value: JSON.stringify(candidate) } });
  fireEvent.click(screen.getByRole("button", { name: "Run plan" }));
  await screen.findByText("Plan review");
  expect(screen.getByText(/~ \/version/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Apply plan" }));
  const req = vi.mocked(w.stepUp).mock.calls[0][0];
  expect(req.target).toMatchObject({
    target_digest: expect.stringMatching(/^[0-9a-f]{64}$/),
  });
  fireEvent.change(input, { target: { value: "{}" } });
  expect(screen.queryByRole("button", { name: "Apply plan" })).toBeNull();
});

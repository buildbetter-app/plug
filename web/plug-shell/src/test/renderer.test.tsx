import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { PlugClient } from "../api/plugClient";
import { Demo } from "../api/demo";
import type { ViewKind } from "../api/types";
import { loadGraph } from "../model";
import { Workspace, type Work } from "../workspace";
import DeclarativeRenderer from "../surfaces/DeclarativeRenderer";

async function show(kind: ViewKind) {
  const client = new PlugClient("demo", new Demo()),
    graph = await loadGraph(client);
  const work: Work = {
    client,
    graph,
    session: await client.me(),
    project: "",
    milestone: "",
    inspect: vi.fn(),
    create: vi.fn(),
    stepUp: vi.fn(),
    run: async (action) => {
      await action();
      return true;
    },
  };
  render(
    <Workspace.Provider value={work}>
      <DeclarativeRenderer
        spec={{ kind, node_type: "task" }}
        target={kind === "detail" ? "issue-142" : undefined}
      />
    </Workspace.Provider>,
  );
  return work;
}
it("renders all five board columns, issue metadata, details and quick create", async () => {
  const w = await show("board");
  expect(screen.getAllByRole("region")).toHaveLength(5);
  expect(screen.getByLabelText("Active work lease")).toBeTruthy();
  const open = screen.getByRole("region", { name: "Open" });
  fireEvent.click(
    within(open).getByText("Define the workspace navigation model"),
  );
  expect(w.inspect).toHaveBeenCalledWith(
    expect.objectContaining({ id: "issue-142" }),
  );
  fireEvent.click(screen.getByLabelText("Quick create issue"));
  expect(w.create).toHaveBeenCalledWith("task");
});
it("maps inline state transitions to the ontology's action name", async () => {
  const w = await show("table"),
    command = vi.spyOn(w.client, "command");
  fireEvent.change(
    screen.getByLabelText("State for Build the interactive board renderer"),
    { target: { value: "in_review" } },
  );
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
  fireEvent.change(screen.getByRole("textbox", { name: "Search issues" }), {
    target: { value: "navigation" },
  });
  expect(screen.getAllByRole("row")).toHaveLength(3);
  fireEvent.click(screen.getByRole("button", { name: "Filter" }));
  fireEvent.change(screen.getByLabelText("Priority", { selector: "select" }), {
    target: { value: "1" },
  });
  expect(screen.getAllByRole("row")).toHaveLength(2);
  fireEvent.change(screen.getByLabelText("Project", { selector: "select" }), {
    target: { value: "identity" },
  });
  expect(screen.getByText("No matching issues")).toBeTruthy();
});
it("navigates the issue list with j, k, Enter and c", async () => {
  const w = await show("table");
  fireEvent.keyDown(window, { key: "j" });
  fireEvent.keyDown(window, { key: "j" });
  fireEvent.keyDown(window, { key: "k" });
  fireEvent.keyDown(document.activeElement!, { key: "Enter" });
  expect(w.inspect).toHaveBeenCalledWith(
    expect.objectContaining({ id: "issue-142" }),
  );
  fireEvent.keyDown(window, { key: "c" });
  expect(w.create).toHaveBeenCalled();
});
it("shows policy, epoch, digest, and binds a veto to that exact obligation", async () => {
  const w = await show("approval_inbox"),
    card = screen.getByText("prod_release_go").closest("article")!;
  expect(within(card).getByText("Epoch 1")).toBeTruthy();
  expect(within(card).getByText("c".repeat(64))).toBeTruthy();
  fireEvent.click(within(card).getByRole("button", { name: "Veto" }));
  const req = vi.mocked(w.stepUp).mock.calls[0][0];
  expect(req.target).toEqual({
    obligation_attest: {
      obligation_id: "go",
      expected_epoch: 1,
      outcome: "veto",
    },
  });
  await req.perform();
  expect(
    (await w.client.rpc("node.get", { node_id: "go" })).fields.status,
  ).toBe("vetoed");
});
it("renders structured obligation response schemas (radio cards, multi-select, text) and submits validated response", async () => {
  const demo = new Demo();
  const client = new PlugClient("demo", demo);
  const graph = await loadGraph(client);
  const structuredNode = {
    id: "decision-1",
    node_type: "_obligation",
    rev: 1,
    fields: {
      policy_key: "human_decision",
      status: "pending",
      epoch: 1,
      target_node_id: "issue-142",
      prompt: "Redis at 81% — choose mitigation",
      response_schema: {
        type: "object",
        properties: {
          action: {
            type: "string",
            title: "Mitigation",
            enum: ["xtrim", "scale", "wait"],
            "x-options": [
              {
                value: "xtrim",
                label: "One-time XTRIM",
                description: "Immediate ~300 MB relief",
                recommended: true,
              },
              { value: "scale", label: "Scale cluster" },
              { value: "wait", label: "Wait for code fix" },
            ],
          },
          notify: {
            type: "array",
            title: "Notify teams",
            items: { type: "string", enum: ["ops", "eng", "exec"] },
            uniqueItems: true,
          },
          reason: {
            type: "string",
            title: "Reason",
            placeholder: "Optional context",
          },
        },
        required: ["action"],
      },
    },
  };
  graph.nodes = [structuredNode, ...graph.nodes];
  graph.byId.set(structuredNode.id, structuredNode);
  const command = vi.spyOn(client, "command").mockResolvedValue({
    revision: 99,
    results: [],
  });
  const work: Work = {
    client,
    graph,
    session: await client.me(),
    project: "",
    milestone: "",
    inspect: vi.fn(),
    create: vi.fn(),
    stepUp: vi.fn(),
    run: async (action) => {
      await action();
      return true;
    },
  };
  render(
    <Workspace.Provider value={work}>
      <DeclarativeRenderer
        spec={{ kind: "approval_inbox", node_type: "_obligation" }}
      />
    </Workspace.Provider>,
  );
  const card = screen
    .getByText("Redis at 81% — choose mitigation")
    .closest("article")!;
  // Submitting without required radio choice shows inline error and does not send command
  fireEvent.click(within(card).getByRole("button", { name: "Submit" }));
  expect(within(card).getByRole("alert").textContent).toContain("Mitigation");
  expect(command).not.toHaveBeenCalled();

  // Pick single-choice card, toggle multi-choice chips, enter text, add note, and submit
  fireEvent.click(within(card).getByRole("radio", { name: /One-time XTRIM/ }));
  fireEvent.click(within(card).getByRole("button", { name: "Ops" }));
  fireEvent.click(within(card).getByRole("button", { name: "Eng" }));
  fireEvent.change(within(card).getByLabelText("Reason"), {
    target: { value: "safe immediate relief" },
  });
  fireEvent.click(within(card).getByRole("button", { name: "Add note" }));
  fireEvent.change(within(card).getByLabelText("Note (optional)"), {
    target: { value: "run off-peak" },
  });
  fireEvent.click(within(card).getByRole("button", { name: "Submit" }));
  await waitFor(() =>
    expect(command).toHaveBeenCalledWith(
      "std.obligations",
      "obligation.attest",
      {
        obligation_id: "decision-1",
        expected_epoch: 1,
        outcome: "approve",
        response: {
          action: "xtrim",
          notify: ["ops", "eng"],
          reason: "safe immediate relief",
        },
        note: "run off-peak",
      },
      undefined,
    ),
  );
});
it("shows release ancestry, deploy state, shipped tasks, milestones and release gate", async () => {
  await show("timeline");
  expect(screen.getByText("staging")).toBeTruthy();
  expect(screen.getByText("production")).toBeTruthy();
  expect(screen.getByText("prod_release_go · pending")).toBeTruthy();
  expect(
    screen.getByText(/issue-151 · Land the space wire contract/),
  ).toBeTruthy();
  expect(screen.getByText("Promoted from")).toBeTruthy();
  expect(screen.getByText("Layer 3")).toBeTruthy();
});
it("renders detail relationships, discussion, attachments, lease and editable CRDT text", async () => {
  const w = await show("detail");
  expect(screen.getByText("Relationships")).toBeTruthy();
  expect(screen.getByText("Attachments")).toBeTruthy();
  expect(
    screen.getByText("Keep the board and list selection in sync."),
  ).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Edit" }));
  const text = await screen.findByRole("textbox", { name: "Description" });
  fireEvent.change(text, { target: { value: "Updated description" } });
  fireEvent.click(screen.getByRole("button", { name: "Save text" }));
  await waitFor(async () =>
    expect(
      (await w.client.rpc("node.get", { node_id: "issue-142" })).fields
        .description,
    ).toBe("Updated description"),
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

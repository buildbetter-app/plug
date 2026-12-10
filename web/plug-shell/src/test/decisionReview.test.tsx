import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { decisionItem, isPending, ungatedDecisionTasks } from "../decisions";
import { graphOf } from "../model";
import Decisions from "../surfaces/Decisions";
import { DismissDecisionDialog } from "../surfaces/DecisionConfirm";
import { demoWork, renderWork } from "./harness";
import type { GraphNode } from "../api/types";

async function setup() {
  const w = await demoWork();
  w.graph.ontology.plugins = {
    ...w.graph.ontology.plugins,
    "std.obligations": {
      requirements: [
        {
          mode: "must_be_satisfied",
          node_types: ["task"],
          policy_key: "human_decision",
          applies_when: 'node.fields.kind == "decision"',
        },
        { mode: "none_unanswered", node_types: ["task"], policy_key: "human_decision" },
      ],
      policies: { human_decision: { dismiss_reasons: ["no_longer_needed", "proceeded_without_answer", "superseded"] } },
    },
  };
  w.graph.byId.get("wire-gate")!.fields.policy_key = "human_decision";
  return w;
}

it("uses the ontology's type, predicate, mode and policy to find work still missing a gate", async () => {
  const { graph } = await setup();
  const task = graph.byId.get("issue-153")!;
  const gate = graph.byId.get("redis")!;
  const ids = () => ungatedDecisionTasks(graph).map((row) => row.target.id);
  expect(ids()).not.toContain(task.id);
  for (const status of ["vetoed", "dismissed"]) {
    gate.fields.status = status;
    expect(isPending(gate)).toBe(false);
    expect(ids()).toContain(task.id);
  }
  gate.fields.status = "satisfied";
  expect(ids()).not.toContain(task.id);
  gate.fields.policy_key = "other";
  expect(ids()).toContain(task.id);
  task.fields.kind = "feature";
  expect(ids()).not.toContain(task.id);
  const req = graph.ontology.plugins!["std.obligations"].requirements as { applies_when: string }[];
  req[0].applies_when = 'node.fields.kind == "feature"';
  expect(ids()).toContain(task.id);
  task.fields.state = "done";
  expect(ids()).not.toContain(task.id);
});

it("shows exact empty-state counts on mobile and opens a gate directly on existing work", async () => {
  const w = await setup();
  for (const n of w.graph.nodes.filter(isPending)) if (n.id !== "wire-gate") n.fields.status = "dismissed";
  w.desktop = false;
  const count = ungatedDecisionTasks(w.graph).length;
  const cmd = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 3, results: [] });
  renderWork(w, <Decisions />);
  expect(screen.queryByText("You're all caught up")).toBeNull();
  expect(screen.getByRole("button", { name: "View 1 closed without your decision" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: `View ${count} proceeding without a decision` }));
  const list = await screen.findByRole("list", { name: "Proceeding without a decision" });
  const row = within(list)
    .getAllByRole("listitem")
    .find((li) => li.textContent?.includes("issue-153"))!;
  fireEvent.click(within(row).getByRole("button", { name: "Open decision gate" }));
  const dialog = within(await screen.findByRole("dialog", { name: "Open decision gate" }));
  fireEvent.change(dialog.getByLabelText("Decision prompt"), { target: { value: "Proceed with this change?" } });
  fireEvent.click(dialog.getByRole("button", { name: "Open decision gate" }));
  await waitFor(() =>
    expect(cmd).toHaveBeenCalledWith(
      "std.obligations",
      "obligation.open",
      { target_id: "issue-153", policy_key: "human_decision", prompt: "Proceed with this change?" },
      undefined,
      expect.any(String),
    ),
  );
});

it("previews terminal dismissals with the displayed epochs before one atomic command", async () => {
  const w = await setup();
  const gate = w.graph.byId.get("wire-gate")!;
  const sibling = { ...gate, id: "sibling", fields: { ...gate.fields, epoch: 6 } };
  w.graph = graphOf([...w.graph.nodes, sibling], w.graph.edges, [], w.graph.ontology);
  const cmd = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 8, results: [] });
  renderWork(w, <Decisions />);
  fireEvent.click(screen.getByRole("button", { name: /Closed without your decision/ }));
  fireEvent.click(screen.getByRole("button", { name: "Dismiss all (2)…" }));
  const confirm = within(await screen.findByRole("dialog"));
  expect(confirm.getByText("Clears your queue without recording approval.")).toBeTruthy();
  expect(confirm.getAllByRole("listitem")).toHaveLength(2);
  expect((confirm.getByLabelText("Reason") as HTMLSelectElement).value).toBe("proceeded_without_answer");
  expect(cmd).not.toHaveBeenCalled();
  fireEvent.click(confirm.getByRole("button", { name: "Confirm dismissal" }));
  expect(cmd).toHaveBeenCalledTimes(1);
  expect(cmd).toHaveBeenCalledWith(
    "std.obligations",
    "obligation.dismiss",
    {
      items: expect.arrayContaining([
        { obligation_id: gate.id, expected_epoch: 1, reason: "proceeded_without_answer" },
        { obligation_id: "sibling", expected_epoch: 6, reason: "proceeded_without_answer" },
      ]),
    },
    undefined,
    expect.any(String),
  );
});

it("requires an active gate's reason and retries only task cancellation after the dismissal commits", async () => {
  const w = await setup();
  const cmd = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 2, results: [] });
  cmd.mockResolvedValueOnce({ revision: 2, results: [] }).mockRejectedValueOnce(new Error("connection lost"));
  renderWork(w, <Decisions />);
  await screen.findByRole("article", { name: /Choose Redis/ });
  fireEvent.keyDown(screen.getByRole("button", { name: "More decision actions" }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Dismiss without approving…" }));
  const dialog = within(await screen.findByRole("dialog"));
  expect((dialog.getByRole("button", { name: "Confirm dismissal" }) as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(dialog.getByLabelText("Reason"), { target: { value: "no_longer_needed" } });
  fireEvent.click(dialog.getByRole("checkbox"));
  fireEvent.click(dialog.getByRole("button", { name: "Confirm dismissal" }));
  fireEvent.click(await dialog.findByRole("button", { name: "Retry task cancellation" }));
  await waitFor(() =>
    expect(cmd.mock.calls.map((c) => c[1])).toEqual(["obligation.dismiss", "transition", "transition"]),
  );
  expect(cmd.mock.calls[1]).toEqual(cmd.mock.calls[2]);
  expect(cmd.mock.calls[1][2]).toEqual({ node_id: "issue-153", action: "cancel" });
});

it("requires a pending replacement on the same policy and target for superseded", async () => {
  const w = await setup();
  const n = w.graph.byId.get("redis")!;
  const next = {
    ...n,
    id: "replacement",
    fields: { ...n.fields, prompt: "Updated prompt" },
    created_at_ms: n.created_at_ms! + 100,
  };
  w.graph = graphOf(
    [...w.graph.nodes, next],
    [...w.graph.edges, { from: "issue-153", kind: "_requires", props: {}, to: { kind: "local", value: next.id } }],
    [],
    w.graph.ontology,
  );
  const cmd = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 2, results: [] });
  renderWork(w, <DismissDecisionDialog items={[decisionItem(w.graph, n)]} onClose={vi.fn()} />);
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "superseded" } });
  const button = screen.getByRole("button", { name: "Confirm dismissal" }) as HTMLButtonElement;
  expect(button.disabled).toBe(true);
  fireEvent.change(screen.getByLabelText(/Replacement for/), { target: { value: next.id } });
  fireEvent.click(button);
  expect(cmd.mock.calls[0][2]).toEqual({
    obligation_id: "redis",
    expected_epoch: 1,
    reason: "superseded",
    superseded_by: next.id,
  });
});

it("warns before a retroactive approval and shows the resolved gate accurately", async () => {
  const w = await setup();
  const cmd = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 4, results: [] });
  const ui = <Decisions selectedId="wire-gate" onSelect={vi.fn()} />;
  const v = renderWork(w, ui);
  await screen.findByRole("button", { name: "Reopen work" });
  fireEvent.keyDown(screen.getByRole("button", { name: "More decision actions" }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Approve retroactively" }));
  const modal = within(await screen.findByRole("dialog"));
  expect(modal.getByText(/approval after the work has already closed/)).toBeTruthy();
  expect(cmd).not.toHaveBeenCalled();
  fireEvent.click(modal.getByRole("button", { name: "Confirm retroactive approval" }));
  await waitFor(() =>
    expect(cmd.mock.calls[0][2]).toEqual({ obligation_id: "wire-gate", expected_epoch: 1, outcome: "approve" }),
  );
  const resolved = w.graph.nodes.map((n): GraphNode =>
    n.id === "wire-gate" ? { ...n, fields: { ...n.fields, status: "satisfied" } } : n,
  );
  v.rerenderWork({ ...w, graph: graphOf(resolved, w.graph.edges, [], w.graph.ontology) });
  expect(await screen.findByText("Already resolved")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Reopen work" })).toBeNull();
  v.rerenderWork({
    ...w,
    graph: graphOf(
      resolved.filter((n) => n.id !== "issue-151"),
      w.graph.edges,
      [],
      w.graph.ontology,
    ),
  });
  expect(await screen.findByText(/target is unavailable/)).toBeTruthy();
});

it("dismisses at most 50 displayed epochs even if more closed decisions remain", async () => {
  const w = await setup();
  const template = w.graph.byId.get("wire-gate")!;
  const extra = Array.from({ length: 50 }, (_, i) => ({
    ...template,
    id: "historical-" + i,
    fields: { ...template.fields, epoch: i + 2 },
  }));
  w.graph = graphOf([...w.graph.nodes, ...extra], w.graph.edges, [], w.graph.ontology);
  const cmd = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 55, results: [] });
  renderWork(w, <Decisions />);
  fireEvent.click(screen.getByRole("button", { name: "Dismiss next (50)…" }));
  const modal = within(await screen.findByRole("dialog"));
  expect(modal.getAllByRole("listitem")).toHaveLength(50);
  fireEvent.click(modal.getByRole("button", { name: "Confirm dismissal" }));
  expect(cmd.mock.calls).toHaveLength(1);
  const rows = (cmd.mock.calls[0][2] as { items: { obligation_id: string; expected_epoch: number }[] }).items;
  expect(rows).toHaveLength(50);
  for (const row of rows) expect(row.expected_epoch).toBe(w.graph.byId.get(row.obligation_id)?.fields.epoch);
});

it("dismisses an active binary decision with a note and leaves its task open", async () => {
  const w = await setup();
  const binary = w.graph.nodes.find((n) => n.node_type === "_obligation" && n.fields.target_node_id === "issue-154")!;
  binary.fields.policy_key = "human_decision";
  const cmd = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 4, results: [] });
  renderWork(w, <Decisions selectedId={binary.id} onSelect={vi.fn()} />);
  fireEvent.keyDown(screen.getByRole("button", { name: "More decision actions" }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Dismiss without approving…" }));
  const modal = within(await screen.findByRole("dialog"));
  fireEvent.change(modal.getByLabelText("Reason"), { target: { value: "no_longer_needed" } });
  fireEvent.change(modal.getByLabelText("Note (optional)"), { target: { value: "Scope changed" } });
  fireEvent.click(modal.getByRole("button", { name: "Confirm dismissal" }));
  expect(cmd.mock.calls).toHaveLength(1);
  expect(cmd.mock.calls[0].slice(0, 3)).toEqual([
    "std.obligations",
    "obligation.dismiss",
    {
      obligation_id: binary.id,
      expected_epoch: 1,
      reason: "no_longer_needed",
      note: "Scope changed",
    },
  ]);
});

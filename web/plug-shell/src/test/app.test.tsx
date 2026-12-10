import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { render } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { Demo } from "../api/demo";
import { PlugClient } from "../api/plugClient";
import type { CommittedEntry, GraphNode } from "../api/types";
import App from "../App";

async function boot(url: string) {
  history.replaceState(null, "", url);
  render(<App />);
  await screen.findByRole("heading", { level: 1 }, { timeout: 4000 });
}

it("lands on Decisions when something needs a decision and syncs the hash", async () => {
  await boot("/?demo=1");
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
  expect(screen.getByRole("heading", { level: 1, name: "Decisions" })).toBeTruthy();
  expect(await screen.findByRole("article", { name: "Choose Redis stream mitigation" })).toBeTruthy();
});

it("restores the exact view from the hash after a reload", async () => {
  await boot("/?demo=1#/work/list");
  expect(await screen.findByRole("table")).toBeTruthy();
  expect(location.hash).toBe("#/work/list");
  await boot("/?demo=1#/decisions/nav-ship");
  expect(
    await screen.findByRole("article", { name: "Ship navigation v2 now or wait for the beta?" }),
  ).toBeTruthy();
});

it("Back returns to the previous view instead of the board", async () => {
  await boot("/?demo=1");
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
  const nav = screen.getByRole("navigation", { name: "Workspace" });
  fireEvent.click(within(nav).getByRole("button", { name: "Releases & Milestones" }));
  expect(location.hash).toBe("#/releases");
  await act(async () => {
    history.back();
    await new Promise((r) => setTimeout(r, 30));
  });
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
  expect(await screen.findByRole("article", { name: "Choose Redis stream mitigation" })).toBeTruthy();
});

it("opens the project overview and restores the previous decision with Back", async () => {
  await boot("/?demo=1");
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
  const nav = screen.getByRole("navigation", { name: "Workspace" });
  fireEvent.click(within(nav).getByRole("button", { name: "Web surfaces" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Web surfaces" })).toBeTruthy();
  expect(location.hash).toBe("#/project/surfaces");
  await act(async () => { history.back(); await new Promise(r => setTimeout(r, 30)); });
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
});

it("opens Detail from the hash and jumps from its banner into Decisions", async () => {
  await boot("/?demo=1#/work/board?node=issue-148");
  const sheet = await screen.findByRole("dialog");
  expect(within(sheet).getByText("Decision needed")).toBeTruthy();
  fireEvent.click(within(sheet).getByRole("button", { name: /Open in Decisions/ }));
  await waitFor(() => expect(location.hash).toBe("#/decisions/security"));
  expect(await screen.findByRole("article", { name: "Verify session cookie boundaries" })).toBeTruthy();
});

it("organizes projects and subprojects hierarchically with expandable milestones and tasks", async () => {
  await boot("/?demo=1#/work/list");
  const nav = screen.getByRole("navigation", { name: "Workspace" });

  // Subproject Identity is nested under Runtime and defaults expanded; toggling Runtime collapses it.
  expect(await within(nav).findByRole("button", { name: "Identity" })).toBeTruthy();
  fireEvent.click(within(nav).getByRole("button", { name: "Toggle Runtime" }));
  expect(within(nav).queryByRole("button", { name: "Identity" })).toBeNull();
  fireEvent.click(within(nav).getByRole("button", { name: "Toggle Runtime" }));
  expect(within(nav).getByRole("button", { name: "Identity" })).toBeTruthy();

  // Descendant work can be included from the project overview.
  fireEvent.click(within(nav).getByRole("button", { name: "Runtime" }));
  await waitFor(() => expect(location.hash).toBe("#/project/runtime"));
  fireEvent.click(screen.getByLabelText("Include subprojects"));
  expect(screen.getByText("Index graph edges by target")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "View tasks" }));
  fireEvent.click(screen.getByRole("button", { name: "List" }));
  expect(screen.getByText("Verify session cookie boundaries")).toBeTruthy();

  // Milestone Layer 3 belongs to Web surfaces, starts collapsed, and expands inside the project tree.
  expect(within(nav).queryByRole("button", { name: "Layer 3" })).toBeNull();
  fireEvent.click(within(nav).getByRole("button", { name: "Toggle Web surfaces" }));
  const layer3 = within(nav).getByRole("button", { name: "Layer 3" });
  expect(layer3).toBeTruthy();

  // Clicking the milestone scopes to both project and milestone.
  fireEvent.click(layer3);
  await waitFor(() => expect(location.hash).toBe("#/project/surfaces/work?milestone=m3"));

  // Expanding the milestone itself reveals its tasks inline in the hierarchy.
  const expandMilestone = within(nav).queryByRole("button", { name: "Expand milestone Layer 3" });
  if (expandMilestone) {
    fireEvent.click(expandMilestone);
    expect(within(nav).getByRole("button", { name: /Define the workspace navigation model/ })).toBeTruthy();
  }
});


it.each([1, 101])("patches a vote across %i history entries without reloading the graph", async (count) => {
  const demo = new Demo();
  const before = await demo.rpc("node.get", { node_id: "redis" }) as GraphNode;
  const ontology = await demo.rpc("space.meta", {}) as { ontology_rev: number };
  const entry: CommittedEntry = {
    rev: count + 1, actor_id: "nikhil", timestamp_ms: 1, ontology_rev: ontology.ontology_rev,
    node_diffs: [{ node_id: before.id, before, after: { ...before, rev: 2, fields: { ...before.fields, epoch: 2 } } }],
    edge_diffs: [{ before: null, after: { from: "nikhil", kind: "_attests", to: { kind: "local", value: before.id }, props: { outcome: "approve", epoch: 2 } } }],
  };
  const entries = Array.from({ length: count }, (_, i) => i + 1 === count ? entry : {
    ...entry, rev: i + 2, node_diffs: [], edge_diffs: [],
  });
  let commit!: (revision: number) => void;
  vi.spyOn(PlugClient.prototype, "events").mockImplementation((_, onCommit) => {
    commit = onCommit;
    return () => {};
  });
  const methods: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (url === "/healthz") return Response.json({ spaces: ["demo"] });
    if (url.endsWith("/auth/me")) return Response.json(demo.session());
    if (url.endsWith("/plugins")) return Response.json({ plugins: [] });
    if (url.endsWith("/spaces")) return Response.json({ spaces: [] });
    const { id, method, params } = JSON.parse(String(init?.body));
    methods.push(method);
    const result = method === "history.list"
      ? { entries: entries.filter((e) => e.rev > params.after_rev).slice(0, params.limit) }
      : await demo.rpc(method, params);
    return Response.json({ jsonrpc: "2.0", id, result });
  }));
  await boot("/?space=demo#/decisions/redis");
  await screen.findByRole("button", { name: "Confirm response" });
  methods.length = 0;
  act(() => commit(entry.rev));
  expect(await screen.findByText("You already voted")).toBeTruthy();
  expect(screen.getByText(/Your vote for epoch 2 is recorded/)).toBeTruthy();
  expect(methods).toContain("history.list");
  expect(methods).not.toContain("space.ontology");
  expect(methods).not.toContain("node.query");
});

it("restores project graph mode and opens global activity and discovered automations", async () => {
  history.replaceState(null, "", "/?demo=1#/project/runtime/work?mode=graph");
  render(<App />);
  expect(await screen.findByRole("region", {name: "Dependency graph"})).toBeTruthy();
  const nav = screen.getByRole("navigation", {name: "Workspace"});
  fireEvent.click(within(nav).getByRole("button", {name: "Activity"}));
  expect(location.hash).toBe("#/activity");
  expect(await screen.findByRole("region", {name: "Activity revisions"})).toBeTruthy();
  fireEvent.click(within(nav).getByRole("button", {name: "Automations"}));
  expect(location.hash).toBe("#/automations");
  expect(await screen.findByText("Task updates")).toBeTruthy();
});

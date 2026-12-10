import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Edge, Fields, GraphNode, Op } from "../api/types";
import { graphOf } from "../model";
import { compareProjects, DeleteProjectDialog, dropProject, handleProjectShortcut, initializeSiblingRanks, MoveProjectDialog,
  projectDepth, projectDropZone, projectMoveChangeset, ProjectMenu, rankBetween, reorderProject, subtreeHeight, validMoveDestinations } from "../projects";
import { deleteProject, readProjectContents } from "../projects/deletion";
import Detail from "../surfaces/Detail";
import { demoWork, renderWork } from "./harness";

const node = (id: string, node_type = "project", fields: Fields = {}): GraphNode =>
  ({ id, node_type, fields: { name: id, ...fields }, rev: 7 });
const edge = (from: string, kind: string, value: string): Edge => ({ from, kind, to: { kind: "local", value }, props: {} });
const parent = (child: string, id: string) => edge(child, "parent_project", id);
const human = node("person", "human", { active: true, role: "member" });
const graphOfNodes = (nodes: GraphNode[], edges: Edge[] = []) =>
  graphOf(nodes, edges, [], { format: "", version: 6, node_types: {} });
type WireOp = Op | { op: "delete_node"; target: string };
type Tx = { ops: WireOp[]; expect: { target: string; rev: number }[] };

// Exercise the actual PlugClient RPC boundary. Keep lazy discussion nodes out
// of the shell snapshot, and reject deleting a project in its archive commit.
async function fixture(nodes: GraphNode[], edges: Edge[] = []) {
  const work = await demoWork();
  work.graph = graphOfNodes(nodes.filter(n => !["thread", "comment"].includes(n.node_type)), edges.filter(e => !["in_thread", "discusses"].includes(e.kind)));
  work.session = { principal_node: human };
  const live = new Map(structuredClone(nodes).map(n => [n.id, n]));
  let links = structuredClone(edges), revision = 20;
  const commits: Tx[] = [];
  let afterCommit: (() => void) | undefined;
  const rpc = vi.spyOn(work.client.demo!, "rpc").mockImplementation(async (method, params) => {
    if (method === "node.get") return structuredClone(live.get(String(params.node_id)));
    if (method === "edge.list" || method === "edge.list_batch") {
      const ids = new Set((params.node_ids ?? [params.node_id]) as string[]);
      return { edges: structuredClone(links.filter(e => (!params.kind || e.kind === params.kind)
        && ids.has(params.direction === "out" ? e.from : e.to.value))) };
    }
    if (method !== "tx.apply") throw Error("Unexpected RPC " + method);
    const tx = params.changeset as Tx;
    for (const { target, rev } of tx.expect) if (live.get(target)?.rev !== rev) throw Error("Revision conflict");
    if (tx.ops.some(o => o.op === "delete_node" && live.get(o.target)?.fields.archived !== true)) throw Error("Archive before delete");
    revision++;
    for (const op of tx.ops) {
      if (op.op === "patch_node") {
        const n = live.get(op.target)!;
        Object.assign(n.fields, op.fields);
        n.rev = revision;
      } else if (op.op === "delete_node") {
        if (links.some(e => e.to.value === op.target && ["in_project", "parent_project", "surface_scope"].includes(e.kind))) throw Error("Project still contains work");
        live.delete(op.target);
      } else if (op.op === "unlink_edge") {
        if (!links.some(e => e.from === op.from && e.kind === op.kind && e.to.value === op.to.value)) throw Error("Missing observed edge");
        links = links.filter(e => e.from !== op.from || e.kind !== op.kind || e.to.value !== op.to.value);
      } else if (op.op === "link_edge") {
        links.push(edge(op.from, op.kind, op.to.value));
      }
    }
    commits.push(tx);
    afterCommit?.();
    return { revision, results: [] };
  });
  return { work, commits, live, links: () => links, rpc, addEdge: (e: Edge) => links.push(e), afterCommit: (fn: () => void) => { afterCommit = fn; } };
}

describe("fractional project order", () => {
  it("orders ASCII ranks, unranked names case-insensitively, and identical names by ID", () => {
    const nodes = [node("z", "project", { name: "Beta" }), node("q", "project", { name: "alpha" }), node("a", "project", { name: "ALPHA" }),
      node("lower", "project", { rank: "a" }), node("upper", "project", { rank: "Z" })];
    expect(nodes.sort(compareProjects).map(n => n.id)).toEqual(["upper", "lower", "a", "q", "z"]);
  });

  it("places short printable keys strictly between bounds, including prefixes and punctuation", () => {
    for (const [left, right] of [[null, null], [null, "!!"], ["0", "00"], ["a", "a!!"], ["A~", "B"], ["~", null],
      ["f".repeat(63) + "a", "f".repeat(63) + "c"], ["x".repeat(64), "y"]] as const) {
      const key = rankBetween(left, right);
      expect(key).toMatch(/^[!-~]{1,64}$/);
      expect(left === null || left < key).toBe(true);
      expect(right === null || key < right).toBe(true);
    }
    for (const [a, b] of [["", null], [null, "!"], ["A", "A!"], ["~".repeat(64), null], ["X", "X"], ["z", "a"], [" ", "é"]] as const) {
      expect(() => rankBetween(a, b)).toThrow(RangeError);
    }
  });

  it("initializes an unsorted legacy sibling set in one evenly spaced revision-guarded changeset", () => {
    const nodes = ["d", "a", "c", "b"].map(id => node(id));
    const tx = initializeSiblingRanks(nodes);
    const patches = tx.ops.filter(o => o.op === "patch_node");
    expect(patches.map(p => p.target)).toEqual(["a", "b", "c", "d"]);
    const values = patches.map(p => [...String(p.fields.rank)].reduce((v, ch) => v * 94 + ch.charCodeAt(0) - 33, 0));
    const gaps = values.slice(1).map((v, i) => v - values[i]);
    expect(Math.min(...gaps)).toBeGreaterThan(1);
    expect(Math.max(...gaps) - Math.min(...gaps)).toBeLessThanOrEqual(1);
    expect(tx.expect).toEqual(nodes.map(n => ({ target: n.id, rev: n.rev })));
  });

  it("reorders unranked siblings atomically and restores all original keys with a guarded Undo", async () => {
    const nodes = ["a", "b", "c"].map(id => node(id));
    const { work, commits, live } = await fixture(nodes);
    const undo = await reorderProject(work.client, work.graph, nodes[2], "up");
    expect(commits).toHaveLength(1);
    expect([...live.values()].sort(compareProjects).map(n => n.id)).toEqual(["a", "c", "b"]);
    await undo!();
    expect(commits[1].expect.every(pre => pre.rev === 21)).toBe(true);
    expect([...live.values()].sort(compareProjects).map(n => n.id)).toEqual(["a", "b", "c"]);
  });

  it("writes only one rank for a ranked reorder and recovers a tie or an exhausted interval", () => {
    const nodes = ["a", "b", "c"].map((id, i) => node(id, "project", { rank: ["!", "B", "z"][i] }));
    const graph = graphOfNodes(nodes);
    expect(projectMoveChangeset(graph, nodes[2], null, "b").ops).toHaveLength(1);
    for (const rank of ["!", "!!"]) {
      nodes[1].fields.rank = rank;
      const patches = projectMoveChangeset(graph, nodes[2], null, "b").ops;
      expect(patches.filter(op => op.op === "patch_node").map(op => op.target)).toEqual(["a", "c", "b"]);
    }
  });
});

describe("project placement", () => {
  it("counts parent edges, includes the moving subtree and annotates invalid destinations", () => {
    const chain = Array.from({ length: 9 }, (_, i) => node("p" + i));
    const moving = node("move");
    const graph = graphOfNodes([...chain, moving, node("child"), node("archived", "project", { archived: true })],
      [...chain.slice(1).map((n, i) => parent(n.id, chain[i].id)), parent("child", "move")]);
    expect(projectDepth(graph, "p0")).toBe(0);
    expect(projectDepth(graph, "p8")).toBe(8);
    expect(subtreeHeight(graph, "move")).toBe(1);
    const choices = validMoveDestinations(graph, moving);
    const reason = (id: string) => choices.find(c => c.project?.id === id)!.disabledReason;
    expect(choices[0].project).toBeNull();
    expect(reason("move")).toBe("This project");
    expect(reason("child")).toBe("Descendant project");
    expect(reason("archived")).toBe("Archived project");
    expect(reason("p6")).toBeUndefined();
    expect(reason("p7")).toBe("Max nesting depth (8)");
    expect(() => projectMoveChangeset(graph, moving, "p8")).toThrow("Max nesting");
  });

  it("previews path and inherited manager, submits one reparent, then undoes the observed edges", async () => {
    const project = node("Product", "project", { rank: "A" });
    const { work, commits, links } = await fixture([project, node("Old"), node("New"), node("Ada", "agent"), node("Jo", "agent")],
      [parent("Product", "Old"), edge("Old", "agent_manager", "Ada"), edge("New", "agent_manager", "Jo")]);
    const moved = vi.fn(), close = vi.fn();
    renderWork(work, <MoveProjectDialog project={project} onMoved={moved} onClose={close} />);

    expect(screen.getByRole("radio", { name: "Top-level (no parent)" })).toBe(screen.getAllByRole("radio")[0]);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "new" } });
    fireEvent.click(screen.getByRole("radio", { name: "New" }));
    expect(screen.getByText("Old / Product → New / Product")).toBeTruthy();
    const managers = screen.getByText("Managing agent:", { exact: false }).closest("p")!;
    expect(within(managers).getByText("Ada")).toBeTruthy();
    expect(within(managers).getByText("Jo")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Move project" }));
    await waitFor(() => expect(moved).toHaveBeenCalledOnce());
    expect(commits[0].ops).toEqual([
      { op: "unlink_edge", from: "Product", kind: "parent_project", to: { kind: "local", value: "Old" } },
      { op: "link_edge", from: "Product", kind: "parent_project", to: { kind: "local", value: "New" } },
      { op: "patch_node", target: "Product", fields: { rank: expect.any(String) } },
    ]);
    expect(commits[0].expect.map(p => p.target).sort()).toEqual(["New", "Old", "Product"]);
    await moved.mock.calls[0][0]();
    expect(links()).toContainEqual(parent("Product", "Old"));
    expect(commits[1].ops).toContainEqual({ op: "patch_node", target: "Product", fields: { rank: "A" } });
    expect(close).toHaveBeenCalledOnce();
  });

  it("uses the row quarters, supports promotion to root, and respects shortcut modifiers", async () => {
    expect([100, 124, 125, 174, 175, 200].map(y => projectDropZone(y, { top: 100, height: 100 })))
      .toEqual(["above", "above", "inside", "inside", "below", "below"]);
    const move = vi.fn();
    const { work, links } = await fixture([node("p"), node("c")], [parent("c", "p")]);
    renderWork(work, <button onKeyDown={e => handleProjectShortcut(e, move)}>Row</button>);
    const row = screen.getByRole("button");
    fireEvent.keyDown(row, { key: "ArrowDown" });
    fireEvent.keyDown(row, { key: "ArrowUp", altKey: true, shiftKey: true });
    fireEvent.keyDown(row, { key: "ArrowUp", altKey: true });
    fireEvent.keyDown(row, { key: "ArrowDown", altKey: true });
    expect(move.mock.calls).toEqual([["up"], ["down"]]);
    await dropProject(work.client, work.graph, node("c"), null);
    expect(links()).not.toContainEqual(parent("c", "p"));
  });

  it("offers restore for an archived project in the keyboard-accessible menu", async () => {
    const p = node("p", "project", { archived: true });
    const { work, live } = await fixture([p]);
    renderWork(work, <ProjectMenu project={p} />);
    fireEvent.keyDown(screen.getByRole("button", { name: "Project actions for p" }), { key: "ArrowDown" });
    fireEvent.click(await screen.findByRole("menuitem", { name: "Restore project" }));
    await waitFor(() => expect(live.get("p")!.fields.archived).toBe(false));
  });
});

describe("archive-before-delete", () => {
  const contents = () => fixture([node("p"), node("dest"), node("child"), node("t", "task"), node("indirect", "task"),
    node("m", "milestone"), node("s", "_surface"), node("th", "thread"), node("c", "comment")],
    [parent("p", "dest"), parent("child", "p"), edge("t", "in_project", "p"), edge("t", "in_milestone", "m"),
      edge("indirect", "in_milestone", "m"), edge("m", "in_project", "p"), edge("s", "surface_scope", "p"),
      edge("th", "discusses", "p"), edge("c", "in_thread", "th")]);

  it("counts lazy discussion and milestone-only tasks, preserves placements together and navigates after commit", async () => {
    const { work, commits, links } = await contents();
    const done = vi.fn();
    renderWork(work, <DeleteProjectDialog project={work.graph.byId.get("p")!} onClose={vi.fn()} onDeleted={done} />);
    await screen.findByText("Deleting this project permanently removes 1 discussion thread and 1 comment. This cannot be undone.");
    expect(screen.getByText("1 subproject · 1 milestone · 2 work items · 1 scoped surface · 0 obligations")).toBeTruthy();
    const picker = screen.getByRole("combobox") as HTMLSelectElement;
    const deletion = screen.getByRole("region", { name: "Permanent deletion" });
    expect(deletion.contains(picker)).toBe(true);
    expect(deletion.contains(screen.getByRole("button", { name: "Archive project" }))).toBe(false);
    expect(picker.value).toBe("dest");
    expect((within(picker).getByRole("option", { name: /Top-level/ }) as HTMLOptionElement).disabled).toBe(true);
    expect(within(picker).queryByRole("option", { name: /child/ })).toBeNull();
    const confirm = screen.getByRole("button", { name: "Move contents, then delete" }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    expect((screen.getByRole("button", {name: "Archive project"}) as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByRole("checkbox", {name: /permanently deletes 1 discussion thread and 1 comment/}));
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);
    await waitFor(() => expect(done).toHaveBeenCalledWith("#/project/dest"));
    expect(commits).toHaveLength(2);
    expect(commits[0].ops).toEqual([{ op: "patch_node", target: "p", fields: { archived: true } }]);
    expect(commits[1].ops).toHaveLength(9);
    expect(commits[1].ops.at(-1)).toEqual({ op: "delete_node", target: "p" });
    expect(commits[1].expect).toContainEqual({ target: "p", rev: 21 });
    for (const [from, kind] of [["child", "parent_project"], ["t", "in_project"], ["m", "in_project"], ["s", "surface_scope"]]) {
      expect(links()).toContainEqual(edge(from, kind, "dest"));
    }
    expect(links()).toContainEqual(edge("indirect", "in_milestone", "m"));
  });

  it.each([true, false])("deletes an empty project with one confirmation (previously archived = %s)", async archived => {
    const p = node("p", "project", { archived });
    const { work, commits } = await fixture([p]);
    const done = vi.fn();
    renderWork(work, <DeleteProjectDialog project={p} onDeleted={done} onClose={vi.fn()} />);
    const button = await screen.findByRole("button", { name: "Delete project" });
    expect(screen.queryByRole("checkbox")).toBeNull();
    fireEvent.click(button);
    await waitFor(() => expect(done).toHaveBeenCalledWith("#/work/board"));
    expect(commits).toHaveLength(archived ? 1 : 2);
    expect(commits.at(-1)!.ops).toEqual([{ op: "delete_node", target: "p" }]);
  });

  it("offers archive without deleting a project protected by an obligation", async () => {
    const p = node("p");
    const { work, commits } = await fixture([p], [edge("p", "_requires", "gate")]);
    renderWork(work, <DeleteProjectDialog project={p} onClose={vi.fn()} />);
    await screen.findByText(/contains decision history/);
    expect(screen.queryByRole("button", { name: "Delete project" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Archive project" }));
    await waitFor(() => expect(commits).toHaveLength(1));
    expect(commits[0].ops[0]).toMatchObject({ op: "patch_node", fields: { archived: true } });
  });

  it("archives nonempty contents in place even when there is no destination", async () => {
    const p = node("only-project");
    const api = await fixture([p, node("t", "task")], [edge("t", "in_project", p.id)]);
    renderWork(api.work, <DeleteProjectDialog project={p} onClose={vi.fn()} />);
    await screen.findByText(/Create or restore a destination project/);
    fireEvent.click(screen.getByRole("button", { name: "Archive project" }));
    await waitFor(() => expect(api.commits).toHaveLength(1));
    expect(api.commits[0].ops).toEqual([{ op: "patch_node", target: p.id, fields: { archived: true } }]);
    expect(api.links()).toContainEqual(edge("t", "in_project", p.id));
  });

  it.each([node("a", "agent", { role: "coordinator", active: true }), node("p", "human", { role: "observer", active: true }),
    node("q", "human", { role: "admin", active: false })])("refuses permanent deletion for $id", async actor => {
    const p = node("project");
    const { work, commits } = await fixture([p]);
    work.session = { principal_node: actor };
    renderWork(work, <DeleteProjectDialog project={p} onClose={vi.fn()} />);
    await screen.findByText(/Only an active human/);
    expect(screen.queryByRole("button", { name: "Delete project" })).toBeNull();
    expect(commits).toHaveLength(0);
  });

  it("promotes subprojects to root and refuses to orphan a task or milestone", async () => {
    const { work, commits } = await contents();
    const reviewed = await readProjectContents(work.client, work.graph, "p");
    await expect(deleteProject(work.client, work.graph, work.session, reviewed, null)).rejects.toThrow("need a project");
    expect(commits).toHaveLength(0);
    const tree = await fixture([node("p"), node("child")], [parent("child", "p")]);
    await deleteProject(tree.work.client, tree.work.graph, tree.work.session, await readProjectContents(tree.work.client, tree.work.graph, "p"), null);
    expect(tree.live.has("child")).toBe(true);
    expect(tree.links()).toHaveLength(0);
  });

  it("offers archive in the built-in demo, whose transport lacks delete_node", async () => {
    const work = await demoWork();
    const rpc = vi.spyOn(work.client, "rpc");
    renderWork(work, <DeleteProjectDialog project={work.graph.byId.get("surfaces")!} onClose={vi.fn()} />);
    await screen.findByText(/available in a connected workspace/);
    expect(screen.queryByRole("button", { name: "Move contents, then delete" })).toBeNull();
    expect(screen.getByRole("button", { name: "Archive project" })).toBeTruthy();
    expect(rpc.mock.calls.some(([method]) => method === "tx.apply")).toBe(false);
  });

  it("stops after archive if a new comment appeared since confirmation, even at the same project revision", async () => {
    const api = await contents();
    const reviewed = await readProjectContents(api.work.client, api.work.graph, "p");
    api.afterCommit(() => api.addEdge(edge("late", "in_thread", "th")));
    await expect(deleteProject(api.work.client, api.work.graph, api.work.session, reviewed, "dest")).rejects.toThrow("contents changed");
    expect(api.commits).toHaveLength(1);
    expect(api.live.get("p")!.fields.archived).toBe(true);
  });

  it("refuses an oversized plan before issuing any write RPC and shows the required count", async () => {
    const tasks = Array.from({ length: 500 }, (_, i) => node("task" + i, "task"));
    const api = await fixture([node("p"), node("other"), ...tasks], tasks.map(t => edge(t.id, "in_project", "p")));
    const reviewed = await readProjectContents(api.work.client, api.work.graph, "p");
    await expect(deleteProject(api.work.client, api.work.graph, api.work.session, reviewed, "other")).rejects.toThrow("1,001 operations");
    renderWork(api.work, <DeleteProjectDialog project={reviewed.project} onClose={vi.fn()} />);
    await screen.findByText(/too many linked items.+Move a subproject or milestone/);
    fireEvent.click(screen.getByText("Change size"));
    expect(screen.getByText(/1,001 operations required/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Move contents, then delete" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Archive project" }) as HTMLButtonElement).disabled).toBe(false);
    expect(api.rpc.mock.calls.filter(([method]) => method === "tx.apply")).toHaveLength(0);
  });

  it("accepts exactly 1,000 effective operations, including the discussion cascade", async () => {
    const tasks = Array.from({ length: 498 }, (_, i) => node("task" + i, "task"));
    const api = await fixture([node("p"), node("other"), node("m", "milestone"), node("th", "thread"), ...tasks],
      [edge("m", "in_project", "p"), edge("th", "discusses", "p"), edge("task0", "in_milestone", "m"),
        ...tasks.map(t => edge(t.id, "in_project", "p"))]);
    await deleteProject(api.work.client, api.work.graph, api.work.session, await readProjectContents(api.work.client, api.work.graph, "p"), "other");
    expect(api.commits).toHaveLength(2);
    expect(api.commits[1].ops).toHaveLength(999);
    expect(api.commits[1].ops.at(-1)?.op).toBe("delete_node");
  });
});

it("renders dismissed history with reason, note, actor and time distinct from approved and vetoed decisions", async () => {
  const task = node("work", "task");
  const gate = (status: string, extra = {}) => node(status, "_obligation", { status, target_node_id: task.id, ...extra });
  const { work } = await fixture([task, node("pat", "human", { name: "Pat", actor_id: "actor-pat" }),
    gate("dismissed", { dismiss_reason: "proceeded_without_answer", dismiss_note: "Already shipped", dismissed_by: "actor-pat", dismissed_at_ms: 1700000000000 }),
    gate("satisfied"), gate("vetoed")]);
  const open = vi.fn();
  renderWork(work, <Detail node={task} onOpenGraph={open} />);
  const row = within(screen.getByText("Dismissed").closest("li")!);
  expect(row.getByText("Proceeded without answer")).toBeTruthy();
  expect(row.getByText("Already shipped")).toBeTruthy();
  expect(row.getByText("Pat").closest("li")!.querySelector("time")?.dateTime).toBe("2023-11-14T22:13:20.000Z");
  expect(screen.getByText("Dismissed").className).not.toBe(screen.getByText("Approved").className);
  expect(screen.getByText("Dismissed").className).not.toBe(screen.getByText("Vetoed").className);
  const jump = screen.getByRole("link", { name: "Open in dependency graph" });
  expect(jump.getAttribute("href")).toBe("#/work/graph?node=work");
  fireEvent.click(jump);
  expect(open).toHaveBeenCalledWith("work");
});

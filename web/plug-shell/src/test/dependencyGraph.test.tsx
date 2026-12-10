import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { CARD_HEIGHT, CARD_WIDTH, computeDependencyLayout, DependencyGraph, type DependencyLink } from "../dependencies";
import { graphOf } from "../model";
import type { Edge, GraphNode, Ontology } from "../api/types";

const link = (from: string, to: string, kind = "blocks"): DependencyLink => ({ from, kind, to });
const asEdge = (e: DependencyLink): Edge => ({ ...e, to: { kind: "local", value: e.to }, props: {} });
const node = (id: string, node_type = "item", state = "open"): GraphNode =>
  ({ id, node_type, rev: 1, fields: { title: "Item " + id, state } });
const ontology: Ontology = { format: "plug.ontology/2", version: 1, node_types: {}, edge_types: { blocks: {}, feeds: {} } };

describe("deterministic dependency layout", () => {
  it("is invariant to input permutations, filters kinds and orders weak components by size then ID", () => {
    const ids = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    const edges = [link("a", "b"), link("b", "a"), link("b", "c"), link("a", "c", "feeds"), link("a", "g"),
      link("g", "c"), link("e", "f"), link("h", "i"), link("d", "a", "placement")];
    const layout = computeDependencyLayout(ids, edges, { dependencyEdgeKinds: ["feeds", "blocks"] });
    expect(layout.components.map(c => c[0])).toEqual(["a", "e", "h", "d"]);
    for (let i = 0; i < ids.length; i++) {
      const rotated = edges.slice(i).concat(edges.slice(0, i)).reverse();
      expect(computeDependencyLayout(ids.slice(i).concat(ids.slice(0, i)), rotated,
        { dependencyEdgeKinds: ["blocks", "feeds"] })).toEqual(layout);
    }
  });
  it("condenses self-loops and cycles feeding another cycle before ranking", () => {
    const links = [link("a", "b"), link("b", "a"), link("a", "a"), link("b", "c"), link("c", "d"),
      link("d", "c"), link("a", "e"), link("e", "f"), link("f", "d"), link("d", "g")];
    const result = computeDependencyLayout([..."abcdefg"], links);
    const rank = Object.fromEntries(result.nodes.map(n => [n.id, n.rank]));
    expect(rank).toEqual({ a: 0, b: 0, c: 3, d: 3, e: 1, f: 2, g: 4 });
    expect(result.nodes.map(n => n.scc)).toEqual(["a", "a", "e", "f", "c", "c", "g"]);
    expect(result.edges).toHaveLength(links.length);
    const self = result.edges.find(e => e.from === e.to)!;
    const card = result.nodes.find(n => n.id === "a")!;
    expect(self.d.startsWith("M " + (card.x + CARD_WIDTH) + " ")).toBe(true);
    expect(self.d.endsWith("H " + card.x)).toBe(true);
  });
  it("separates parallel lanes and selects the longest non-terminal blocker chain", () => {
    const layout = computeDependencyLayout([..."abcdefg"], [
      link("a", "b"), link("a", "b", "feeds"), link("b", "c"), link("c", "d"), link("d", "e"),
      link("a", "f"), link("f", "g"),
    ], { terminalIds: new Set(["c"]), dependencyEdgeKinds: ["blocks", "feeds"] });
    expect(layout.criticalPath).toEqual(["a", "f", "g"]);
    expect(new Set(layout.edges.map(e => e.d)).size).toBe(layout.edges.length);
    expect(computeDependencyLayout(["a"], [link("a", "a")], { terminalIds: new Set(["a"]) }).criticalPath).toEqual([]);
  });
  it("handles a deep cycle without using the JS call stack", () => {
    const ids = Array.from({ length: 12000 }, (_, i) => String(i));
    const layout = computeDependencyLayout(ids, ids.map((id, i) => link(id, ids[(i + 1) % ids.length])));
    expect(new Set(layout.nodes.map(n => n.scc))).toEqual(new Set(["0"]));
  });
});

function fixture() {
  const nodes = [node("A"), node("B"), node("C"), node("D"), node("finished", "item", "done"),
    node("outside"), { ...node("p", "project"), fields: { name: "Mineral lab" } }];
  const graph = graphOf(nodes, [link("A", "B", "feeds"), link("A", "C", "feeds"), link("C", "outside", "feeds"),
    link("B", "finished", "feeds"), link("outside", "p", "in_project"), link("A", "secret-endpoint", "feeds"),
    link("A", "D", "unrelated")].map(asEdge), [], ontology);
  return { graph, scopeNodes: nodes.slice(0, 5), dependencyEdgeKinds: ["feeds"],
    onSelectNode: vi.fn(), onInspectNode: vi.fn(), onJumpToProject: vi.fn() };
}

describe("DependencyGraph", () => {
  it("mounts linked items immediately and exposes only authorized cross-scope neighbors", () => {
    const props = fixture();
    const { container } = render(<DependencyGraph {...props} />);
    expect(screen.getByRole("status").textContent).toContain("Showing 4 linked items (1 chain) · 1 unlinked hidden");
    expect(screen.queryByRole("button", { name: "Item finished (finished)" })).toBeNull();
    const outside = screen.getByRole("button", { name: "Item outside (outside)" }).parentElement!;
    expect(outside.dataset.boundary).toBe("true");
    expect(outside.style.width).toBe(CARD_WIDTH + "px");
    expect(outside.style.height).toBe(CARD_HEIGHT + "px");
    fireEvent.click(within(outside).getByRole("button", { name: "Expand into Mineral lab" }));
    expect(props.onJumpToProject).toHaveBeenCalledWith("p");
    expect(container.innerHTML).not.toContain("secret-endpoint");
    fireEvent.click(screen.getByRole("button", { name: "Show done" }));
    expect(screen.getByRole("button", { name: "Item finished (finished)" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Show unlinked" }));
    expect(screen.getByRole("button", { name: "Item D (D)" })).toBeTruthy();
  });
  it("follows arrows and siblings with the keyboard, highlights ancestors, and preserves the detail viewport", () => {
    const props = fixture();
    const { container, rerender } = render(<DependencyGraph {...props} />);
    const find = (id: string) => screen.getByRole("button", { name: "Item " + id + " (" + id + ")" });
    fireEvent.click(screen.getByRole("button", { name: "Zoom in" }));
    const world = container.querySelector<HTMLElement>(".dep-world")!;
    const camera = world.style.transform;
    fireEvent.keyDown(find("A"), { key: "ArrowRight" });
    expect(document.activeElement).toBe(find("B"));
    fireEvent.keyDown(find("B"), { key: "ArrowDown" });
    expect(document.activeElement).toBe(find("C"));
    expect(find("A").parentElement?.dataset.tone).toBe("upstream");
    expect(find("outside").parentElement?.dataset.tone).toBe("downstream");
    expect(find("B").parentElement?.dataset.tone).toBe("dim");
    fireEvent.keyDown(find("C"), { key: "ArrowUp" });
    fireEvent.keyDown(find("B"), { key: "ArrowLeft" });
    expect(document.activeElement).toBe(find("A"));
    fireEvent.keyDown(find("A"), { key: "Enter" });
    expect(props.onInspectNode).toHaveBeenCalledWith(props.graph.byId.get("A"));
    rerender(<DependencyGraph {...props} selectedNodeId="A" />);
    expect(world.style.transform).toBe(camera);
  });
  it("provides an accessible relation list, scoped search, and inspection for each endpoint", () => {
    const props = fixture();
    render(<DependencyGraph {...props} />);
    fireEvent.click(screen.getByRole("button", { name: "List view (A blocks B)" }));
    const list = screen.getByRole("list", { name: "Dependency list" });
    expect(within(list).getAllByRole("listitem").map(li => li.textContent)).toContain("Item A (A) feeds Item B (B)");
    fireEvent.click(within(list).getByRole("button", { name: "Item B (B)" }));
    expect(props.onInspectNode).toHaveBeenCalledWith(props.graph.byId.get("B"));
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "Item D" } });
    expect(list.textContent).toContain("Unlinked");
    expect(list.textContent).not.toContain("Item B");
  });
  it("pans the canvas, clamps wheel zoom and resets the viewport", () => {
    const { container } = render(<DependencyGraph {...fixture()} />);
    const canvas = screen.getByLabelText("Dependency canvas"), world = container.querySelector<HTMLElement>(".dep-world")!;
    fireEvent.pointerDown(canvas, { button: 0, clientX: 30, clientY: 45, pointerId: 1 });
    fireEvent.pointerMove(canvas, { clientX: 42, clientY: 50, pointerId: 1 });
    fireEvent.pointerUp(canvas, { pointerId: 1 });
    expect(world.style.transform).toContain("translate(12px, 5px)");
    fireEvent.wheel(canvas, { ctrlKey: true, deltaY: -5000 });
    expect(screen.getByRole("button", { name: "Reset zoom" }).textContent).toBe("175%");
    fireEvent.wheel(canvas, { ctrlKey: true, deltaY: 5000 });
    expect(screen.getByRole("button", { name: "Reset zoom" }).textContent).toBe("25%");
    fireEvent.click(screen.getByRole("button", { name: "Reset zoom" }));
    expect(world.style.transform).toBe("translate(0px, 0px) scale(1)");
  });
  it("switches components and isolates the full non-terminal critical path", () => {
    const nodes = [..."ABCDEFG"].map(id => node(id));
    const graph = graphOf(nodes, [link("A", "B"), link("B", "C"), link("C", "D"), link("E", "F"), link("A", "G")].map(asEdge), [], ontology);
    const { container } = render(<DependencyGraph graph={graph} scopeNodes={nodes} onInspectNode={vi.fn()} onSelectNode={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "Chain 2 (2)" }));
    expect(container.querySelectorAll(".dep-card")).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Critical path" }));
    expect(container.querySelectorAll(".dep-card")).toHaveLength(4);
    expect(screen.queryByRole("button", { name: "Item G (G)" })).toBeNull();
  });
  it("caps canvas cards and connectors, and finds a node outside the first window", () => {
    const nodes = Array.from({ length: 180 }, (_, i) => node("item-" + i.toString().padStart(3, "0")));
    const links = nodes.flatMap((n, i) => nodes.slice(i + 1, i + 5).map(next => link(n.id, next.id)));
    const graph = graphOf(nodes, links.map(asEdge), [], ontology);
    const { container } = render(<DependencyGraph graph={graph} scopeNodes={nodes} onInspectNode={vi.fn()} onSelectNode={vi.fn()} />);
    expect(container.querySelectorAll(".dep-card")).toHaveLength(150);
    expect(container.querySelectorAll(".dep-edge")).toHaveLength(300);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "item-179" } });
    expect(screen.getByRole("button", { name: "Item item-179 (item-179)" })).toBeTruthy();
  });
});

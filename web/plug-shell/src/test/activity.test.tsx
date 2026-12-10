import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PlugClient } from "../api/plugClient";
import type { Fields, GraphNode, Ontology } from "../api/types";
import { graphOf } from "../model";
import { ActivityView, NodeHistoryPanel, describeActivityChange, type ActivityChange, type ActivityEntry } from "../activity";

function schema(version: number): Ontology {
  const spectral = { type: "string", title: version === 1 ? "Old hue" : "Spectrum" };
  const quiet = { type: "number", title: "Shelf position", "x-plug-activity": "quiet" };
  return { format: "plug.ontology/2", version,
    node_types: {
      crystal: { display_name: version === 1 ? "Gem" : "Crystal", compose: [{ trait: "minerology", config: {} }],
        fields_schema: { properties: { inscription: { type: "string" }, shelf_slot: quiet }, required: ["inscription"] } },
      collection: { display_name: "Collection", fields_schema: { properties: { caption: { type: "string" } }, required: ["caption"] } },
      curator: { display_name: "Curator", compose: [{ trait: "std.principal", config: { human_presence_capable: true } }], fields_schema: {} },
      automaton: { display_name: "Indexer", compose: [{ trait: "std.principal", config: { human_presence_capable: false } }], fields_schema: {} },
    },
    traits: { minerology: { fields_schema: { allOf: [{ properties: { hue: spectral } }] } } },
    edge_types: { nested: { display_label: "Filed with", props_schema: { properties: { aisle: { title: "Gallery aisle" } } } } } };
}
const nodes: GraphNode[] = [
  { id: "amethyst", node_type: "crystal", fields: { inscription: "Violet stone" }, rev: 1 },
  { id: "cabinet", node_type: "collection", fields: { caption: "Museum" }, rev: 1 },
  { id: "collector", node_type: "curator", fields: {}, rev: 1 },
  { id: "indexer", node_type: "automaton", fields: {}, rev: 1 },
];
const graph = graphOf(nodes, [{ from: "amethyst", kind: "nested", to: { kind: "local", value: "cabinet" }, props: {} }], [], schema(2));
const change = (field: string): ActivityChange => ({ kind: "node:crystal:field:" + field, node_id: "amethyst",
  op: "updated", node_type: "crystal", changed_fields: [field] });
const entry = (rev: number, field = "hue", version = 2): ActivityEntry => ({ rev, ontology_rev: version,
  actor_id: "node:collector", timestamp_ms: 1730000000000 + rev, changes: [change(field)], changes_truncated: 0 });
const page = (entries: ActivityEntry[], cursor: number | null = null, limited = false, head = 12) =>
  ({ entries, next_before_rev: cursor, scan_limit_reached: limited, incarnation: "test-space", head_rev: head });
function setup(query: (params: Fields) => unknown, detail?: (params: Fields) => unknown, ontology = schema) {
  const rpc = vi.fn(async (method: string, params: Fields) => {
    if (method === "history.query") return query(params);
    if (method === "space.ontology") return ontology(Number(params.version));
    if (method === "history.list" && detail) return detail(params);
    throw new Error("Unexpected RPC " + method);
  });
  const client = new PlugClient("museum", {
    rpc, session: () => ({}), logout: () => {}, subscribe: () => () => {}, previewLogin: () => ({}), download: vi.fn(), upload: vi.fn(),
  });
  return { rpc, client, props: { graph, client, onInspectNode: vi.fn() } };
}

describe("ontology-driven activity", () => {
  it("uses schema labels for every operation, including unknown fields, types and edge props", () => {
    const describe = (kind: string) => describeActivityChange(kind, schema(2));
    expect(describe("node:crystal:created").chip).toBe("Crystal created");
    expect(describe("node:crystal:deleted").summary).toBe("deleted Crystal");
    expect(describe("edge:nested:linked").summary).toBe("linked Filed with");
    expect(describe("edge:nested:unlinked").summary).toBe("removed Filed with");
    expect(describe("edge:nested:prop:aisle").chip).toBe("Filed with · Gallery aisle");
    expect(describe("node:lost_mineral:field:unit_cell").summary).toBe("updated Unit cell on Lost mineral");
    expect(describe("node:crystal:updated").summary).toBe("updated Crystal");
    expect(describe("edge:nested:updated").summary).toBe("updated Filed with");
  });
  it("caches each entry's ontology version and keeps quiet changes selectable", async () => {
    const { props, rpc } = setup(() => page([entry(12), entry(11, "shelf_slot"), entry(10, "hue", 1)]));
    render(<ActivityView {...props} />);
    await screen.findByText("updated Old hue on Gem");
    expect(screen.getByText("updated Spectrum on Crystal")).toBeTruthy();
    expect(screen.queryByText("updated Shelf position on Crystal")).toBeNull();
    fireEvent.click(screen.getByLabelText("Show quiet updates"));
    expect(screen.getByText("updated Shelf position on Crystal")).toBeTruthy();
    expect(rpc.mock.calls.filter(([m]) => m === "space.ontology").map(([, p]) => p.version).sort()).toEqual([1, 2]);
    fireEvent.click(screen.getByText("Update kind"));
    expect(screen.getByText("Observed in loaded range")).toBeTruthy();
    expect(screen.getByLabelText("Filed with · Gallery aisle")).toBeTruthy();
    expect(screen.getByLabelText("Crystal · Spectrum (2)")).toBeTruthy();
    fireEvent.click(screen.getByLabelText("Crystal · Spectrum (2)"));
    await waitFor(() => expect(rpc).toHaveBeenCalledWith("history.query", { limit: 50, kinds: ["node:crystal:field:hue"] }));
    expect(rpc.mock.calls.filter(([m]) => m === "space.ontology")).toHaveLength(2);
  });
  it("falls back to raw historical keys if the corresponding schema was retired", async () => {
    const { props } = setup(() => page([entry(10, "unit_cell", 1)]), undefined, () => { throw new Error("unknown ontology version"); });
    render(<ActivityView {...props} />);
    expect(await screen.findByText("updated Unit cell on Crystal")).toBeTruthy();
  });
  it("follows sparse descending cursors verbatim with a bounded scan per gesture", async () => {
    const cursors = [undefined, 1004, 817, 525, 420];
    const { props, rpc } = setup(p => {
      const i = cursors.indexOf(p.before_rev as number | undefined);
      if (i < 0) throw new Error("Unexpected cursor");
      return i === 4 ? page([entry(400)]) : page([], cursors[i + 1], true);
    });
    render(<ActivityView {...props} />);
    const older = await screen.findByRole("button", { name: "Search older" });
    expect(rpc.mock.calls.map(([, p]) => p.before_rev)).toEqual(cursors.slice(0, 3));
    fireEvent.click(older);
    expect(await screen.findByText("updated Spectrum on Crystal")).toBeTruthy();
    expect(rpc.mock.calls.filter(([m]) => m === "history.query").map(([, p]) => p.before_rev)).toEqual(cursors);
    expect(screen.queryByRole("button", { name: "Search older" })).toBeNull();
  });
  it("sends placement edges for scoped history and switches between node-only and contained items", async () => {
    const { props, rpc } = setup(() => page([]));
    render(<ActivityView {...props} scopeNodeId="cabinet" scopeLabel="Museum" placementEdges={["nested"]} />);
    await waitFor(() => expect(rpc).toHaveBeenCalledWith("history.query", { limit: 50, within: { root: "cabinet", edges: ["nested"], max_depth: 16 } }));
    fireEvent.change(screen.getByLabelText("Activity scope"), { target: { value: "only" } });
    await waitFor(() => expect(rpc).toHaveBeenCalledWith("history.query", { limit: 50, node_ids: ["cabinet"] }));
    fireEvent.focus(screen.getByRole("searchbox", { name: "Node" }));
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "Violet" } });
    fireEvent.click(screen.getByRole("button", { name: "Violet stone · amethyst" }));
    await waitFor(() => expect(rpc).toHaveBeenCalledWith("history.query", { limit: 50, node_ids: ["amethyst"], within: { root: "cabinet", edges: ["nested"], max_depth: 16 } }));
  });
  it("uses principal trait metadata for Humans, Agents and a specific actor", async () => {
    const { props, rpc } = setup(() => page([]));
    render(<ActivityView {...props} />);
    for (const [filter, id] of [["humans", "collector"], ["agents", "indexer"], ["principal:collector", "collector"]]) {
      fireEvent.keyDown(screen.getByRole("button", { name: /^Actor / }), { key: "ArrowDown" });
      fireEvent.click(await screen.findByRole("menuitemradio", { name: filter === "humans" ? "Humans" : filter === "agents" ? "Agents" : /· collector$/ }));
      await waitFor(() => expect(rpc.mock.calls.at(-1)).toEqual(["history.query", { limit: 50, actor_ids: ["node:" + id] }]));
    }
  });
  it("mounts compact history on disclosure and fetches one exact authorized diff only on expansion", async () => {
    const { props, rpc } = setup(() => page([entry(12)]), () => ({ entries: [{
      ...entry(12), node_diffs: [{ node_id: "amethyst", before: { ...nodes[0], fields: { hue: "white" } },
        after: { ...nodes[0], fields: { hue: "violet" } } }], edge_diffs: [],
    }] }));
    render(<NodeHistoryPanel {...props} nodeId="amethyst" />);
    expect(rpc).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("History"));
    const row = await screen.findByRole("button", { name: /updated Spectrum on Crystal/ });
    expect(rpc).toHaveBeenCalledWith("history.query", { limit: 50, node_ids: ["amethyst"] });
    expect(rpc.mock.calls.some(([m]) => m === "history.list")).toBe(false);
    fireEvent.click(row);
    expect(await screen.findByText("Before")).toBeTruthy();
    expect(screen.getByText(/"violet"/)).toBeTruthy();
    expect(rpc).toHaveBeenCalledWith("history.list", { after_rev: 11, limit: 1 });
    fireEvent.click(screen.getByRole("button", { name: "amethyst" }));
    expect(props.onInspectNode).toHaveBeenCalledWith(nodes[0]);
  });
  it("rejects a later revision returned by the replay API", async () => {
    const { props } = setup(() => page([entry(12)]), () => ({ entries: [{ ...entry(13), node_diffs: [{ after: "Wrong revision" }], edge_diffs: [] }] }));
    render(<ActivityView {...props} />);
    fireEvent.click(await screen.findByRole("button", { name: /updated Spectrum on Crystal/ }));
    expect(await screen.findByText(/details of this revision are unavailable/)).toBeTruthy();
    expect(screen.queryByText(/Wrong revision/)).toBeNull();
  });
  it("discards pending pages and labels across clients in the same named space", async () => {
    let finish!: (value: ReturnType<typeof page>) => void;
    const previous = setup(() => new Promise(resolve => { finish = resolve; }));
    const current = setup(() => page([entry(12, "shelf_slot")]));
    const { rerender } = render(<ActivityView {...previous.props} />);
    await waitFor(() => expect(previous.rpc).toHaveBeenCalledTimes(1));
    rerender(<ActivityView {...current.props} />);
    await screen.findByText("No matching updates in this history.");
    finish(page([entry(8, "hue", 1)]));
    fireEvent.click(screen.getByLabelText("Show quiet updates"));
    expect(await screen.findByText("updated Shelf position on Crystal")).toBeTruthy();
    expect(previous.rpc).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("updated Old hue on Gem")).toBeNull();
  });
  it("keeps the older-page cursor through an overlapping response and suppresses duplicates", async () => {
    const { props, rpc } = setup(p => p.before_rev === 11 ? page([entry(11), entry(8)], null) : page([entry(12), entry(11)], 11));
    render(<ActivityView {...props} />);
    fireEvent.click(await screen.findByRole("button", { name: "Search older" }));
    expect(await screen.findByText("Rev 8")).toBeTruthy();
    expect(screen.getAllByText("Rev 11")).toHaveLength(1);
    expect(rpc).toHaveBeenCalledWith("history.query", { before_rev: 11, limit: 50 });
  });
  it("reports an older server without issuing an unbounded forward replay", async () => {
    const { props, rpc } = setup(() => { throw new Error("unknown RPC method"); });
    render(<ActivityView {...props} />);
    expect(await screen.findByText(/Activity search is unavailable/)).toBeTruthy();
    expect(rpc).toHaveBeenCalledTimes(1);
  });
  it("holds new matching entries behind a banner while scrolled and preserves older rows on jump", async () => {
    const { props } = setup(p => p.before_rev === 16 ? page([entry(15), entry(12)], null, false, 15) : page([entry(12)]));
    const { rerender } = render(<ActivityView {...props} headRev={12} />);
    await screen.findByText("Rev 12");
    const scroller = screen.getByRole("region", { name: "Activity revisions" });
    scroller.scrollTop = 80;
    rerender(<ActivityView {...props} headRev={15} />);
    const jump = await screen.findByRole("button", { name: "1 new update · Jump to top" });
    expect(scroller.scrollTop).toBe(80);
    expect(within(scroller).queryByText("Rev 15")).toBeNull();
    fireEvent.click(jump);
    expect(within(scroller).getByText("Rev 15")).toBeTruthy();
    expect(within(scroller).getByText("Rev 12")).toBeTruthy();
    expect(scroller.scrollTop).toBe(0);
  });
});

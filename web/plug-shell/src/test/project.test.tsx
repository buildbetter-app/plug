import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import App from "../App";
import { Markdown } from "../components/ui/markdown";
import { fetchDiscussion, invalidateDiscussions } from "../hooks/useDiscussion";
import { graphOf, milestoneProgress } from "../model";
import IssueViews from "../surfaces/IssueViews";
import Detail from "../surfaces/Detail";
import SchemaForm from "../surfaces/SchemaForm";
import ProjectOverview from "../surfaces/ProjectOverview";
import { demoWork, renderWork } from "./harness";

it("orders alphabetical ontology keys by stateful.order and quick-creates in machine.initial", async () => {
  const w = await demoWork();
  const order = ["deferred", "open", "blocked", "in_progress", "in_review", "done", "cancelled"];
  const config = w.graph.ontology.node_types.task.compose![0].config;
  config.states = Object.fromEntries([...order].sort().map((k) => [k, {}]));
  config.order = order;
  config.initial = "open";
  renderWork(w, <IssueViews spec={{ kind: "board", node_type: "task" }} />);
  expect(screen.getAllByRole("region").map((el) => el.getAttribute("aria-label"))).toEqual([
    "Deferred",
    "Open",
    "Blocked",
    "In Progress",
    "In Review",
  ]);
  fireEvent.click(
    within(screen.getByRole("region", { name: "Open" })).getByRole("button", { name: /Quick create/ }),
  );
  expect(w.create).toHaveBeenCalledWith("task");
});

it("counts milestone segments by state, including deferred and excluding cancelled", async () => {
  const w = await demoWork();
  const m = w.graph.byId.get("m3")!;
  const tasks = ["done", "done", "in_review", "in_progress", "open", "blocked", "deferred", "cancelled"].map(
    (state, i) => ({
      id: String(i),
      node_type: "task",
      rev: 1,
      fields: { state },
    }),
  );
  const graph = graphOf(
    [m, ...tasks],
    tasks.map((t) => ({ from: t.id, kind: "in_milestone", to: { kind: "local", value: m.id }, props: {} })),
    [],
    w.graph.ontology,
  );
  expect(milestoneProgress(graph, m)).toEqual({
    done: 2,
    total: 7,
    segments: ["done", "in_review", "in_progress", "open", "blocked", "deferred"].map((state) => ({
      state,
      count: state === "done" ? 2 : 1,
    })),
  });
});

it("restores, clamps, adjusts and resets the sidebar width", async () => {
  localStorage.setItem("plug.sidebar.width", "999");
  history.replaceState(null, "", "/?demo=1#/project/runtime");
  const view = render(<App />);
  const separator = await screen.findByRole("separator", { name: "Resize sidebar" });
  expect(separator.getAttribute("aria-valuenow")).toBe("480");
  fireEvent.keyDown(separator, { key: "ArrowLeft" });
  expect(localStorage.getItem("plug.sidebar.width")).toBe("472");
  view.unmount();
  render(<App />);
  const restored = await screen.findByRole("separator", { name: "Resize sidebar" });
  expect(restored.getAttribute("aria-valuenow")).toBe("472");
  fireEvent.doubleClick(restored);
  expect(restored.getAttribute("aria-valuenow")).toBe("268");
});

it("expands manager chat and restores its custom width without losing the draft", async () => {
  vi.spyOn(Element.prototype, "clientWidth", "get").mockReturnValue(1000);
  localStorage.setItem("plug.managerChat.width", "350");
  const w = await demoWork({ project: "runtime" });
  renderWork(w, <ProjectOverview node={w.graph.byId.get("runtime")!} tab="overview" openProject={vi.fn()} />);
  const rail = within(screen.getByRole("complementary", { name: "Manager chat" }));
  const handle = rail.getByRole("separator", { name: "Resize manager chat" });
  const draft = rail.getByRole("textbox", { name: "Project message" });
  fireEvent.change(draft, { target: { value: "A draft for the manager" } });
  fireEvent.keyDown(handle, { key: "ArrowLeft" });
  expect(handle.getAttribute("aria-valuenow")).toBe("366");
  fireEvent.click(rail.getByRole("button", { name: "Expand manager chat" }));
  expect(handle.getAttribute("aria-valuenow")).toBe(handle.getAttribute("aria-valuemax"));
  fireEvent.click(rail.getByRole("button", { name: "Restore manager chat width" }));
  expect(handle.getAttribute("aria-valuenow")).toBe("366");
  expect((draft as HTMLTextAreaElement).value).toBe("A draft for the manager");
  localStorage.removeItem("plug.managerChat.width");
});

it("opens naturally sorted milestones and shows inherited manager and status fallback", async () => {
  const w = await demoWork({ project: "identity" });
  const project = w.graph.byId.get("identity")!;
  const milestones = ["M10 Migration", "M2 Review"].map((name, i) => ({
    id: "m-" + i,
    node_type: "milestone",
    rev: 1,
    fields: { name, state: "active" },
  }));
  w.graph = graphOf(
    [...w.graph.nodes, ...milestones],
    [
      ...w.graph.edges.filter((e) => !(e.from === project.id && e.kind === "agent_manager")),
      ...milestones.map((m) => ({
        from: m.id,
        kind: "in_project",
        to: { kind: "local" as const, value: project.id },
        props: {},
      })),
    ],
    [],
    w.graph.ontology,
  );
  const open = vi.fn();
  renderWork(w, <ProjectOverview node={project} tab="overview" openProject={open} />);
  expect(screen.getByRole("heading", { name: "Identity" })).toBeTruthy();
  expect(screen.getAllByText(/Inherited from Runtime/).length).toBeGreaterThan(0);
  expect(screen.getByText("Authentication, principals, and permissions")).toBeTruthy();
  const rows = screen.getAllByRole("button", { name: /View work for M/ });
  expect(rows.map((e) => e.getAttribute("aria-label"))).toEqual([
    "View work for M2 Review",
    "View work for M10 Migration",
  ]);
  fireEvent.click(rows[0]);
  expect(open).toHaveBeenCalledWith("identity", "work", "m-1");
  expect(screen.queryByRole("button", { name: /^Message target/ })).toBeNull();
});

it.each([true, false])(
  "attaches files without duplicating a committed comment on retry (comment support %s)",
  async (supports) => {
    const w = await demoWork();
    if (!supports) delete w.graph.ontology.node_types.comment.compose;
    const node = w.graph.byId.get("issue-148")!;
    vi.spyOn(w.client, "upload").mockResolvedValue({ digest: "a".repeat(64), size_bytes: 2 });
    const attach = vi.spyOn(w.client, "attachFile").mockRejectedValueOnce(new Error("Temporary failure"));
    const command = vi.spyOn(w.client, "command");
    renderWork(w, <Detail node={node} />);
    const area = screen.getByRole("textbox", { name: "Comment" });
    fireEvent.drop(area, { dataTransfer: { files: [new File(["ok"], "notes.txt")], types: ["Files"] } });
    fireEvent.change(area, { target: { value: "Here are the notes" } });
    await waitFor(() =>
      expect((screen.getByRole("button", { name: "Send" }) as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.keyDown(area, { key: "Enter", metaKey: true });
    const retry = await screen.findByRole("button", { name: "Retry notes.txt" });
    const comments = await fetchDiscussion(w.client, node.id);
    const id = comments.latest.find(({ comment }) => comment.fields.body === "Here are the notes")!.comment
      .id;
    expect(attach.mock.calls[0][0]).toBe(supports ? id : node.id);
    fireEvent.click(retry);
    await waitFor(() => expect(attach).toHaveBeenCalledTimes(2));
    expect(attach.mock.calls[0][3]).toBe(attach.mock.calls[1][3]);
    expect(command.mock.calls.filter((c) => c[1] === "thread.open" || c[1] === "thread.reply")).toHaveLength(
      1,
    );
    if (supports) {
      const rpc = vi.spyOn(w.client, "rpc");
      const result = await fetchDiscussion(w.client, node.id);
      expect(result.attachments.get(id)?.map((f) => f.fields.summary)).toEqual(["notes.txt"]);
      expect(
        rpc.mock.calls.filter(
          ([method, p]) => method === "edge.list_batch" && (p as { direction?: string; kind?: string }).direction === "in" && !(p as { kind?: string }).kind,
        ),
      ).toHaveLength(1);
    }
  },
);

it("refreshes a visible discussion on a lazy edge diff without a target revision change", async () => {
  const w = await demoWork();
  const node = w.graph.byId.get("issue-148")!;
  renderWork(w, <Detail node={node} />);
  await screen.findByText("No messages yet.");
  const result = await w.client.command("std.threads", "thread.open", {
    target_id: node.id,
    initial_body: "Remote update",
  });
  const thread = result.results.find((r) => r.temp_key === "$thread")!.node_id!;
  act(() =>
    invalidateDiscussions(w.client, [
      {
        rev: 9,
        actor_id: "mira",
        ontology_rev: 1,
        timestamp_ms: 1,
        node_diffs: [],
        edge_diffs: [
          {
            before: null,
            after: { from: thread, kind: "discusses", to: { kind: "local", value: node.id }, props: {} },
          },
        ],
      },
    ]),
  );
  expect(await screen.findByText("Remote update")).toBeTruthy();
});

it("renders authenticated blob images and blocks remote and malformed images", async () => {
  const w = await demoWork();
  const download = vi.spyOn(w.client, "download").mockResolvedValue(new Blob(["image"]));
  const digest = "e".repeat(64);
  vi.stubGlobal(
    "URL",
    class extends URL {
      static createObjectURL = () => "blob:valid";
      static revokeObjectURL = vi.fn();
    },
  );
  renderWork(
    w,
    <Markdown>
      {"![ok](plug:blob/" + digest + ") ![remote](https://invalid.example/i.png) ![bad](plug:blob/../text)"}
    </Markdown>,
  );
  expect((await screen.findByRole("img", { name: "ok" })).getAttribute("src")).toBe("blob:valid");
  expect(screen.getAllByRole("img")).toHaveLength(1);
  expect(download.mock.calls).toEqual([[digest]]);
});

it("addresses a manager-chat comment through std.threads and reads its subscription delivery", async () => {
  const w = await demoWork({ plugins: ["plug.agents", "plug.subscriptions"], project: "surfaces" });
  const command = vi.spyOn(w.client, "command");
  const node = w.graph.byId.get("surfaces")!;
  renderWork(w, <ProjectOverview node={node} tab="overview" openProject={vi.fn()} />);
  const target = await screen.findByRole("button", {name: /^Message target/});
  fireEvent.keyDown(target, {key: "ArrowDown"});
  fireEvent.click(await screen.findByRole("menuitemradio", {name: /To: Cody/}));
  fireEvent.change(screen.getByRole("textbox", {name: "Project message"}), {target: {value: "Review this"}});
  fireEvent.click(screen.getByRole("button", {name: "Send"}));
  await screen.findByText("Queued");
  expect(command).toHaveBeenCalledWith("std.threads", "thread.open", expect.objectContaining({
    anchor: {role: "manager_chat"}, initial_body: "Review this", to: ["cody"],
  }), undefined, expect.any(String));
  const {latest} = await fetchDiscussion(w.client, node.id);
  expect(latest[0].comment.fields.addressed_to).toEqual(["cody"]);
});

it("hides deprecated create choices and preserves existing kind labels", async () => {
  const w = await demoWork();
  const type = w.graph.ontology.node_types.task;
  type.display_name = "Work item";
  type.fields_schema.properties!.kind = {
    default: "legacy",
    oneOf: [
      { const: "legacy", title: "Legacy issue", deprecated: true },
      { const: "work", title: "Work" },
    ],
  };
  const view = renderWork(w, <SchemaForm type="task" />);
  expect(screen.queryByRole("option", { name: "Legacy issue" })).toBeNull();
  expect((screen.getByLabelText("Kind") as HTMLSelectElement).value).toBe("work");
  expect(screen.getByRole("button", { name: "Create work item" })).toBeTruthy();
  view.unmount();
  const node = { ...w.graph.byId.get("issue-142")!, fields: { kind: "legacy", title: "Old" } };
  renderWork(w, <SchemaForm type="task" node={node} />);
  expect(screen.getByRole("option", { name: "Legacy issue" })).toBeTruthy();
});

it.each([
  { type: "project", label: "Name", edges: ["parent_project"] },
  { type: "milestone", label: "Name", edges: ["in_project"] },
  { type: "task", label: "Title", edges: ["in_project", "in_milestone"] },
])("creates a scoped $type and its placement in one transaction", async ({ type, label, edges }) => {
  const work = await demoWork({ project: "runtime" });
  const rpc = vi.spyOn(work.client, "rpc");
  const done = vi.fn();
  renderWork(work, <SchemaForm type={type} scope={{ project: "surfaces", milestone: "m3" }} done={done} />);
  fireEvent.change(screen.getByLabelText(label), { target: { value: "Scoped item" } });
  fireEvent.click(screen.getByRole("button", { name: /Create / }));
  await waitFor(() => expect(done).toHaveBeenCalledTimes(1));
  const writes = rpc.mock.calls.filter(([method]) => method === "tx.apply");
  expect(writes).toHaveLength(1);
  expect(writes[0][1]).toMatchObject({
    changeset: {
      ops: [
        { op: "create_node", node_type: type, temp_key: "$new" },
        ...edges.map((kind) => ({
          op: "link_edge",
          kind,
          from: "$new",
          to: { kind: "local", value: kind === "in_milestone" ? "m3" : "surfaces" },
        })),
      ],
    },
  });
});

it("offers bound principals and preserves the composer when agent discovery disappears", async () => {
  const w = await demoWork({ plugins: ["plug.agents", "plug.subscriptions"] });
  const view = renderWork(w, <Detail node={w.graph.byId.get("issue-148")!} />);
  const select = await screen.findByRole("button", {name: /^Message target/});
  fireEvent.keyDown(select, {key: "ArrowDown"});
  expect(await screen.findByRole("menuitemradio", {name: /To: Cody/})).toBeTruthy();
  fireEvent.click(screen.getByRole("menuitemradio", {name: "Plug discussion only"}));
  const command = vi.spyOn(w.client, "command");
  fireEvent.change(screen.getByRole("textbox", {name: "Comment"}), {target: {value: "Discussion only"}});
  fireEvent.click(screen.getByRole("button", {name: "Send"}));
  await waitFor(() => expect(command).toHaveBeenCalledWith("std.threads", expect.stringMatching(/^thread\./),
    expect.objectContaining({to: []}), undefined, expect.any(String)));
  view.rerenderWork({ ...w, plugins: [] });
  expect(screen.queryByRole("button", { name: /^Message target/ })).toBeNull();
  expect(screen.getByRole("textbox", { name: "Comment" })).toBeTruthy();
});

it("creates a decision task with its placement, then opens its human decision gate", async () => {
  const w = await demoWork();
  const rpc = vi.spyOn(w.client, "rpc");
  const done = vi.fn();
  renderWork(w, <SchemaForm type="task" scope={{ project: "surfaces", milestone: "m3" }} decision done={done} />);
  fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Release timing" } });
  fireEvent.change(screen.getByLabelText("Decision prompt"), { target: { value: "Ship today?" } });
  const schema = screen.getByLabelText("Response schema (optional)");
  fireEvent.change(schema, { target: { value: "[]" } });
  fireEvent.click(screen.getByRole("button", { name: "Create decision" }));
  expect(screen.getByRole("status").textContent).toContain("Enter a JSON object");
  expect(rpc).not.toHaveBeenCalled();

  const response = { type: "object", properties: { ship: { type: "boolean" } } };
  fireEvent.change(schema, { target: { value: JSON.stringify(response) } });
  fireEvent.click(screen.getByRole("button", { name: "Create decision" }));
  await waitFor(() => expect(done).toHaveBeenCalledTimes(1));
  const commit = await rpc.mock.results[0].value;
  const task = commit.results.find((r: { temp_key?: string }) => r.temp_key === "$new").node_id;
  expect(rpc.mock.calls).toMatchObject([
    ["tx.apply", { changeset: { ops: [
      { op: "create_node", temp_key: "$new", node_type: "task", fields: { kind: "decision", title: "Release timing" } },
      { op: "link_edge", from: "$new", kind: "in_project", to: { kind: "local", value: "surfaces" } },
      { op: "link_edge", from: "$new", kind: "in_milestone", to: { kind: "local", value: "m3" } },
    ] } }],
    ["plugin.command", {
      plugin_id: "std.obligations", name: "obligation.open", idempotency_key: expect.any(String),
      params: { policy_key: "human_decision", target_id: task, prompt: "Ship today?", response_schema: response },
    }, undefined],
  ]);
});

it("retries a pending decision gate with the original task and key after a lost response", async () => {
  const w = await demoWork();
  const command = w.client.command.bind(w.client);
  const open = vi.spyOn(w.client, "command").mockImplementationOnce(async (...args) => {
    await command(...args);
    throw new Error("Connection interrupted");
  });
  const rpc = vi.spyOn(w.client, "rpc");
  const done = vi.fn();
  renderWork(w, <SchemaForm type="task" scope={{ project: "surfaces" }} done={done} />);
  fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "decision" } });
  fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Release timing" } });
  fireEvent.change(screen.getByLabelText("Decision prompt"), { target: { value: "Ship today?" } });
  fireEvent.click(screen.getByRole("button", { name: "Create decision" }));

  const retry = await screen.findByRole("button", { name: "Retry opening decision gate" });
  const [plugin, name, params, , key] = open.mock.calls[0];
  const { target_id } = params as { target_id: string };
  expect(params).toEqual({ target_id, policy_key: "human_decision", prompt: "Ship today?" });
  expect([plugin, name, key]).toEqual(["std.obligations", "obligation.open", expect.any(String)]);
  expect(screen.getByRole("status").textContent).toContain(target_id);
  expect(screen.getByRole("alert").textContent).toContain("Connection interrupted");
  expect(done).not.toHaveBeenCalled();
  fireEvent.click(retry);
  await waitFor(() => expect(done).toHaveBeenCalledTimes(1));
  expect(open.mock.calls).toEqual([open.mock.calls[0], open.mock.calls[0]]);
  expect(rpc.mock.calls.filter(([method]) => method === "tx.apply")).toHaveLength(1);
  const { edges } = await w.client.rpc("edge.list", { node_id: target_id, direction: "out", kind: "_requires" });
  expect(edges).toHaveLength(1);
  const gate = await w.client.rpc("node.get", { node_id: edges[0].to.value });
  expect(gate.fields).toMatchObject({ status: "pending", epoch: 1, target_node_id: target_id });
});

import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import type { Fields } from "../api/types";
import { postComment } from "../hooks/useDiscussion";
import { deliveryLabel, type DeliveryReceipt } from "../plugins/agents";
import { AutomationsView, ProjectRulesPanel } from "../plugins/subscriptions";
import ProjectOverview from "../surfaces/ProjectOverview";
import { demoWork, renderWork } from "./harness";
import type { Work } from "../workspace";

function queries(work: Work, query: (name: string, args: Fields) => unknown) {
  const rpc = work.client.rpc.bind(work.client);
  return vi.spyOn(work.client, "rpc").mockImplementation((method, params, ...rest) => {
    if (method !== "plugin.query") return rpc(method, params, ...rest);
    const { name, params: args } = params as { name: string; params: Fields };
    return Promise.resolve(query(name, args)) as ReturnType<typeof rpc>;
  });
}
const provider = { id: "test-provider", display_name: "Test provider" };
const receipt: DeliveryReceipt = {
  delivery_id: "r",
  subscriber_id: "astra",
  subscription_id: "rule",
  node_ids: [],
  status: "acked",
  at: Date.now(),
  reason: "acknowledged",
};

it("sends to graph principals, supports Plug-only replies, and reloads asynchronous delivery receipts", async () => {
  const w = await demoWork({ plugins: ["plug.agents", "plug.subscriptions"] });
  const cmd = vi.spyOn(w.client, "command");
  const external = vi.spyOn(globalThis, "fetch");
  let receipts: DeliveryReceipt[] = [];
  const rpc = queries(w, (name, args) => {
    if (name === "providers") return { providers: [provider] };
    if (name === "directory")
      return {
        agents: [
          { principal_id: "cody", provider: provider.id },
          { principal_id: null, name: "Host only", provider: provider.id },
        ],
      };
    if (name === "presence")
      return {
        presence: [
          {
            principal_id: (args.principal_ids as string[])[0],
            provider: provider.id,
            presence: (args.principal_ids as string[])[0] === "astra" ? "idle" : "working",
          },
        ],
      };
    return { deliveries: receipts };
  });
  const project = w.graph.byId.get("surfaces")!;
  const ui = <ProjectOverview node={project} tab="overview" openProject={vi.fn()} />;
  const view = renderWork(w, ui);
  expect(await screen.findByText("Replies appear here in Plug · Wakes Astra via Test provider")).toBeTruthy();
  const to = await screen.findByRole("button", { name: /^Message target/ });
  fireEvent.keyDown(to, { key: "ArrowDown" });
  expect(screen.queryByRole("menuitemradio", { name: /Host only/ })).toBeNull();
  fireEvent.click(await screen.findByRole("menuitemradio", { name: /To: Cody/i }));
  expect(await screen.findByText(/Currently working/)).toBeTruthy();
  const send = async (message: string) => {
    fireEvent.change(screen.getByRole("textbox", { name: "Project message" }), { target: { value: message } });
    const button = screen.getByRole("button", { name: "Send" }) as HTMLButtonElement;
    await waitFor(() => expect(button.disabled).toBe(false));
    fireEvent.click(button);
    await screen.findByText(message);
  };
  await send("First question");
  expect(cmd.mock.calls[0][2]).toMatchObject({ anchor: { role: "manager_chat" }, to: ["cody"] });
  const commit = await cmd.mock.results[0].value;
  const thread = commit.results.find((r: { temp_key: string }) => r.temp_key === "$thread").node_id;
  const comment = commit.results.find((r: { temp_key: string }) => r.temp_key === "$comment").node_id;
  receipts = [{ ...receipt, thread_id: thread, node_ids: [comment] }];
  view.rerenderWork({ ...w, graph: { ...w.graph, nodes: [...w.graph.nodes] } });
  expect(await screen.findByText("Read")).toBeTruthy();
  fireEvent.keyDown(to, { key: "ArrowDown" });
  fireEvent.click(await screen.findByRole("menuitemradio", { name: "Plug discussion only" }));
  expect(screen.getByText("Saved in Plug only · No agent will be woken")).toBeTruthy();
  await send("Keep this here");
  expect(cmd.mock.calls[1][2]).toMatchObject({ thread_id: thread, to: [] });
  expect(external).not.toHaveBeenCalled();
  view.unmount();
  renderWork(w, ui);
  expect(await screen.findByText("Read")).toBeTruthy();
  expect(rpc.mock.calls.some(([m, p]) => m === "plugin.query" && (p as Fields).name === "deliveries")).toBe(true);
});

it("keeps thread defaults omitted and preserves explicit empty and principal routes", async () => {
  const w = await demoWork();
  const command = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 2, results: [] });
  for (const to of [undefined, [], ["cody"]]) await postComment(w.client, "surfaces", "Question", [], "Discussion", to);
  const existing = { ...w.graph.byId.get("surfaces")!, fields: { status: "open" } };
  await postComment(w.client, "surfaces", "Reply", [existing], "Discussion", []);
  expect(command.mock.calls.map((c) => c[1])).toEqual(["thread.open", "thread.open", "thread.open", "thread.reply"]);
  expect(command.mock.calls[0][2]).not.toHaveProperty("to");
  expect(command.mock.calls.slice(1).map((c) => (c[2] as Fields).to)).toEqual([[], ["cody"], []]);
});

it("reads the public statuses and only reports a reply when it is recorded", () => {
  const at = 1000;
  const label = (status: DeliveryReceipt["status"], age = 1) => deliveryLabel({ ...receipt, status, at }, at + age);
  expect(label("waiting")).toBe("Queued");
  expect(label("queued_in_sink", 120001)).toBe("Waiting >2m");
  expect(label("acked", 120001)).toBe("Read");
  expect(label("responded")).toBe("Replied");
  for (const s of ["unroutable", "suppressed", "failed"] as const) expect(label(s)).toBe("Not delivered");
});

it("keeps Plug usable with no providers and hides rule controls without subscriptions", async () => {
  const w = await demoWork({ plugins: ["plug.agents", "plug.subscriptions"] });
  queries(w, () => ({ providers: [], deliveries: [] }));
  const node = w.graph.byId.get("surfaces")!;
  const v = renderWork(w, <ProjectOverview node={node} tab="overview" openProject={vi.fn()} />);
  expect(await screen.findByText("Saved in Plug only · No agent will be woken")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /^Message target/ })).toBeNull();
  v.rerenderWork({ ...w, plugins: [] }, <ProjectRulesPanel project={node} />);
  expect(screen.queryByRole("button", { name: "New rule" })).toBeNull();
});

it("includes paused runtime rules, previews the draft separately, and writes the configured route", async () => {
  const w = await demoWork({ plugins: ["plug.subscriptions", "plug.agents"] });
  w.graph.ontology.plugins = {
    ...w.graph.ontology.plugins,
    "plug.subscriptions": { anchor_edges: ["in_project", "parent_project"] },
  };
  const rule = {
    id: "review",
    label: "Review tasks",
    watch: { events: ["patch_node"], node_types: ["task"] },
    paused: true,
    subscriber_id: "nikhil",
    sink: "pull",
    coalesce_ms: 30000,
    max_per_hour: 20,
  };
  const expected = vi.fn();
  queries(w, (name, args) => {
    expected(name, args);
    switch (name) {
      case "providers":
        return { providers: [provider] };
      case "directory":
        return { agents: [] };
      case "rules":
        return { rules: [] };
      case "list":
        return { subscriptions: [rule] };
      case "test":
        return { results: [{ rev: 2, matched: true, targets: [] }] };
      case "explain":
        return { rules: [{ label: "Existing", matched: true, recipients: [] }] };
      default:
        return {
          deliveries: [
            {
              ...receipt,
              node_ids: ["issue-153"],
              rule_label: "Task updates",
              reason: "provider_missing",
              status: "unroutable",
            },
          ],
        };
    }
  });
  const cmd = vi.spyOn(w.client, "command").mockResolvedValue({ revision: 5, results: [] });
  renderWork(w, <AutomationsView />);
  await screen.findByText("Paused");
  expect(expected).toHaveBeenCalledWith("list", { include_paused: true });
  fireEvent.click(screen.getByRole("button", { name: "Resume" }));
  expect(cmd).toHaveBeenCalledWith("plug.subscriptions", "resume", { id: "review", subscriber_id: "nikhil" });
  fireEvent.click(screen.getByRole("button", { name: "New rule" }));
  fireEvent.change(screen.getByLabelText("Rule name"), { target: { value: "My rule" } });
  fireEvent.change(screen.getByLabelText("Scope"), { target: { value: "project" } });
  fireEvent.change(screen.getByRole("combobox", { name: /^Project$/ }), { target: { value: "surfaces" } });
  fireEvent.click(screen.getByText("Node types · Any"));
  fireEvent.click(within(screen.getByRole("group", { name: "Node types" })).getByRole("checkbox", { name: "Task" }));
  fireEvent.click(screen.getByText("Events · Any"));
  fireEvent.click(within(screen.getByRole("group", { name: "Events" })).getByRole("checkbox", { name: "Created" }));
  fireEvent.change(screen.getByLabelText("Condition"), { target: { value: "agent" } });
  fireEvent.click(screen.getByRole("button", { name: "{reply}" }));
  fireEvent.click(screen.getByRole("button", { name: "Test & Explain" }));
  expect(await screen.findByText("Draft matched 1 recent commit")).toBeTruthy();
  expect(screen.getByText(/Missing recipient/)).toBeTruthy();
  expect(expected).toHaveBeenCalledWith("explain", { target_id: "surfaces" });
  fireEvent.click(screen.getByRole("button", { name: "Create rule" }));
  await waitFor(() =>
    expect(cmd).toHaveBeenCalledWith(
      "plug.subscriptions",
      "subscribe",
      expect.objectContaining({
        anchor_id: "surfaces",
        sink: "pull",
        instruction: "{reply}",
        watch: { events: ["create_node"], node_types: ["task"] },
        route: {
          from: "parents",
          along: ["in_project", "parent_project"],
          recipient_edges: ["agent_manager"],
          levels: 1,
        },
      }),
      undefined,
      expect.any(String),
    ),
  );
  fireEvent.click(screen.getByRole("button", { name: "Delivery Audit Log" }));
  expect(await screen.findByText("Not delivered")).toBeTruthy();
  expect(screen.getByRole("link").getAttribute("href")).toContain("issue-153");
});

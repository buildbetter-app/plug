import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PlugError } from "../api/plugClient";
import type { Edge } from "../api/types";
import {
  decisionItems,
  filterDecisions,
  initialDraft,
  responseSchema,
  splitQueue,
  sortDecisions,
} from "../decisions";
import { graphOf } from "../model";
import Decisions from "../surfaces/Decisions";
import Detail from "../surfaces/Detail";
import type { Work } from "../workspace";
import { demoWork, renderWork } from "./harness";

const ids = (items: { obligation: { id: string } }[]) => items.map((i) => i.obligation.id);
const reader = (name: string) => screen.findByRole("article", { name });
const REDIS = "Choose Redis stream mitigation";
const COOKIES = "Verify session cookie boundaries";
const NAV = "Ship navigation v2 now or wait for the beta?";

describe("queue model", () => {
  it("splits pending decisions on closed targets out of the headline queue", async () => {
    const w = await demoWork();
    const { needsYou, closed } = splitQueue(decisionItems(w.graph, w.session));
    expect(ids(needsYou)).not.toContain("wire-gate");
    expect(ids(closed)).toEqual(["wire-gate"]);
    expect(closed[0].terminal).toBe(true);
  });
  it("sorts by urgency (P0 → P4), with unprioritized requests last", async () => {
    const w = await demoWork();
    const { needsYou } = splitQueue(decisionItems(w.graph, w.session));
    expect(ids(needsYou)).toEqual(["redis", "security", "nav-ship", "go"]);
    const redis = needsYou[0];
    expect(redis.blocking).toBe(2);
    expect(redis.gate).toBe(true);
    expect(redis.subject).toBe(REDIS);
  });
  it("orders each priority by when the obligation opened, independent of target activity", async () => {
    const w = await demoWork();
    const [base] = decisionItems(w.graph, w.session);
    const item = (id: string, priority: number | undefined, created_at_ms?: number) => ({
      ...base, priority, obligation: { ...base.obligation, id, created_at_ms },
    });
    const requests = [
      item("unprioritized", undefined, 1),
      item("new", 1, 300),
      item("urgent", 0, 500),
      item("undated", 1),
      item("zero-date", 1, 0),
      { ...item("old", 1, 100), updatedAt: 800 },
      item("same-age", 1, 100),
    ];
    expect(ids(sortDecisions(requests))).toEqual([
      "urgent", "old", "same-age", "new", "undated", "zero-date", "unprioritized",
    ]);
  });
  it("filters by project, priority bucket and search", async () => {
    const w = await demoWork();
    const { needsYou } = splitQueue(decisionItems(w.graph, w.session));
    expect(ids(filterDecisions(needsYou, { project: "identity" }))).toEqual(["security"]);
    expect(ids(filterDecisions(needsYou, { priority: "urgent" }))).toEqual([
      "redis",
      "security",
      "nav-ship",
    ]);
    expect(ids(filterDecisions(needsYou, { priority: "0" }))).toEqual(["redis", "security"]);
    expect(ids(filterDecisions(needsYou, { priority: "1" }))).toEqual(["nav-ship"]);
    expect(ids(filterDecisions(needsYou, { priority: "none" }))).toEqual(["go"]);
    expect(ids(filterDecisions(needsYou, { query: "redis" }))).toEqual(["redis"]);
    expect(ids(filterDecisions(needsYou, { query: "issue-154" }))).toEqual(["nav-ship"]);
  });
  it("never seeds a draft from schema.default", async () => {
    const w = await demoWork();
    const schema = responseSchema(w.graph.byId.get("redis")!)!;
    expect(schema.properties!.action.default).toBe("xtrim");
    expect(initialDraft(schema)).toEqual({ notify: [] });
  });
});

describe("Decisions view", () => {
  it.each([
    { layout: "mobile", desktop: false, reduced: false, behavior: "smooth" },
    { layout: "desktop", desktop: true, reduced: true, behavior: "auto" },
  ])("scrolls the $layout reader to the next decision only after the vote succeeds", async ({ desktop, reduced, behavior }) => {
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: query === "(prefers-reduced-motion: reduce)" && reduced,
    }));
    const w = await demoWork({ desktop });
    vi.spyOn(w.client, "command").mockRejectedValueOnce(new TypeError("Failed to fetch"));
    renderWork(w, <Decisions />);
    const first = await reader(REDIS);
    const pane = screen.getByRole("region", { name: "Decision" });
    pane.scrollTop = 300;
    pane.scrollTo = vi.fn(() => {
      expect(within(pane).getByRole("article", { name: COOKIES })).toBeTruthy();
    });
    fireEvent.click(within(first).getByRole("radio", { name: /Scale cluster/ }));
    fireEvent.click(within(first).getByRole("button", { name: "Confirm: Scale cluster" }));
    const retry = await within(first).findByRole("button", { name: "Retry" });
    expect(pane.scrollTo).not.toHaveBeenCalled();
    fireEvent.click(retry);
    await reader(COOKIES);
    expect(pane.scrollTo).toHaveBeenCalledExactlyOnceWith({ top: 0, behavior });
  });

  it("preuploads dropped files, removes a queued file, and links the remaining blob on confirm", async () => {
    const w = await demoWork();
    const upload = vi.spyOn(w.client, "upload");
    let finish!: () => void;
    upload.mockImplementation((file) => new Promise((resolve) => {
      finish = () => resolve({ digest: "a".repeat(64), size_bytes: file.size });
    }));
    const command = vi.spyOn(w.client, "command");
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    fireEvent.click(within(r).getByRole("radio", { name: /Scale cluster/ }));
    const files = [new File(["old"], "old.log"), new File(["data"], "graph.png", { type: "image/png" })];
    const zone = within(r).getByLabelText("Attach files").closest("label")!;
    const transfer = { files, types: ["Files"] };
    fireEvent.dragOver(zone, { dataTransfer: transfer });
    expect(zone.className).toContain("border-primary");
    fireEvent.drop(zone, { dataTransfer: transfer });
    expect(zone.className).not.toContain("border-primary");
    expect(upload.mock.calls.map(([file]) => file)).toEqual(files);
    expect(within(r).getByText("4 B")).toBeTruthy();
    expect(command).not.toHaveBeenCalled();
    const confirm = within(r).getByRole("button", { name: "Confirm: Scale cluster" }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.click(within(r).getByRole("button", { name: "Remove old.log" }));
    await act(async () => finish());
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);
    await reader(COOKIES);
    expect(command.mock.calls.map((call) => call[1])).toEqual(["artifact.attach", "obligation.attest"]);
    expect(command.mock.calls[0][2]).toEqual({
      target_id: "issue-153", kind: "file", summary: "graph.png",
      media_type: "image/png", blob_digest: "a".repeat(64), size_bytes: 4,
    });
  });

  it("pastes a screenshot into Ask agent without consuming files selected for the decision", async () => {
    const w = await demoWork();
    vi.spyOn(w.client, "upload").mockImplementation(async (f) => ({ digest: "b".repeat(64), size_bytes: f.size }));
    const command = vi.spyOn(w.client, "command");
    renderWork(w, <Decisions />);
    await reader(REDIS);
    fireEvent.click(screen.getByRole("button", { name: /Ship navigation v2/ }));
    const r = await reader(NAV);
    fireEvent.change(within(r).getByLabelText("Attach files"), { target: { files: [new File(["d"], "decision.bin")] } });
    fireEvent.click(within(r).getByRole("button", { name: "Ask agent" }));
    const ask = within(r).getByRole("region", { name: "Ask agent" });
    const question = within(ask).getByRole("textbox");
    const png = new File(["img"], "question.png", { type: "image/png" });
    fireEvent.paste(question, { clipboardData: { items: [{ kind: "file", getAsFile: () => png }] } });
    fireEvent.change(question, { target: { value: "Does this look right?" } });
    const post = within(ask).getByRole("button", { name: "Post question" }) as HTMLButtonElement;
    await waitFor(() => expect(post.disabled).toBe(false));
    fireEvent.click(post);
    await screen.findByText("Question posted to issue-154");
    expect(command.mock.calls.filter((c) => c[1] === "artifact.attach").map((c) => c[2])).toEqual([
      expect.objectContaining({ target_id: "issue-154", summary: "question.png" }),
    ]);
    expect(within(r).getByText("decision.bin")).toBeTruthy();
    fireEvent.click(within(r).getByRole("button", { name: "Deny" }));
    await screen.findByText("Recorded: Deny");
    expect(command.mock.calls.filter((c) => c[1] === "artifact.attach")[1][2]).toEqual(
      expect.objectContaining({ target_id: "issue-154", summary: "decision.bin", media_type: "application/octet-stream" }),
    );
  });

  it("retries an incomplete attachment batch with the same key before casting a vote", async () => {
    const w = await demoWork();
    vi.spyOn(w.client, "upload").mockResolvedValue({ digest: "f".repeat(64), size_bytes: 1 });
    const attach = vi.spyOn(w.client, "attachFile")
      .mockResolvedValueOnce({ revision: 2, results: [] })
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce({ revision: 3, results: [] });
    const command = vi.spyOn(w.client, "command");
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    fireEvent.click(within(r).getByRole("radio", { name: /Scale cluster/ }));
    fireEvent.change(within(r).getByLabelText("Attach files"), { target: { files: [new File(["a"], "a.txt"), new File(["b"], "b.txt")] } });
    const confirm = within(r).getByRole("button", { name: "Confirm: Scale cluster" }) as HTMLButtonElement;
    await waitFor(() => expect(confirm.disabled).toBe(false));
    fireEvent.click(confirm);
    expect(await within(r).findByText(/Couldn’t attach b.txt/)).toBeTruthy();
    expect(command).not.toHaveBeenCalled();
    fireEvent.click(within(r).getByRole("button", { name: "Retry" }));
    await reader(COOKIES);
    expect(attach.mock.calls.map(([, file]) => file.name)).toEqual(["a.txt", "b.txt", "b.txt"]);
    expect(attach.mock.calls[2][3]).toBe(attach.mock.calls[1][3]);
    expect(command).toHaveBeenCalledTimes(1);
  });

  it("advances after the vote commits and retries only the original workspace delivery", async () => {
    const w = await demoWork({ plugins: ["paseo.bridge"] });
    const agent = { id: "db", shortId: "db", workspaceTitle: "DB Optimization", cwd: "~/db", name: "coordinator", provider: "gemini", status: "idle" };
    vi.spyOn(w.client, "paseoRoute").mockResolvedValue({
      available: true, resolution: { status: "live", source: "task_owner", paseo_agent_id: agent.id, workspace_title: agent.workspaceTitle, fallback_used: false, reason: "" },
      deliveries: [], live_agents: [{ ...agent, id: "ui-2", shortId: "ui-2", workspaceTitle: "Web Shell" }, agent, { ...agent, id: "ui-1", shortId: "ui-1", workspaceTitle: "Web Shell" }],
    });
    vi.spyOn(w.client, "upload").mockResolvedValue({ digest: "a".repeat(64), size_bytes: 1 });
    const delivery = vi.spyOn(w.client, "paseoDeliver");
    let failSend!: (e: Error) => void;
    delivery.mockImplementationOnce(() => new Promise((_, reject) => { failSend = reject; }))
      .mockResolvedValueOnce({ receipt: { id: "receipt", space_id: "demo", target_node_id: "issue-153", paseo_agent_id: "db", agent_name: "coordinator", event_kind: "decision_attested", status: "sent", delivered_at_ms: 0, message_preview: "" } });
    const real = w.client.command.bind(w.client);
    let finishVote!: () => void;
    const command = vi.spyOn(w.client, "command").mockImplementation(async (...args) => {
      if (args[1] === "obligation.attest") await new Promise<void>((resolve) => { finishVote = resolve; });
      return real(...args);
    });
    const view = renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    expect(await within(r).findByText("Will notify coordinator · DB Optimization")).toBeTruthy();
    const recipientPicker = within(r).getByRole("button", { name: /^Notify on action: / });
    fireEvent.keyDown(recipientPicker, { key: "ArrowDown" });
    const recipientOptions = await screen.findAllByRole("menuitemradio");
    expect(recipientOptions.slice(1).map(o => o.getAttribute("aria-label"))).toEqual([
      "DB Optimization · coordinator · idle (gemini)",
      "Web Shell · coordinator [ui-1] · idle (gemini)",
      "Web Shell · coordinator [ui-2] · idle (gemini)",
    ]);
    fireEvent.keyDown(recipientOptions[1], { key: "Escape" });
    fireEvent.click(within(r).getByRole("radio", { name: /Scale cluster/ }));
    fireEvent.click(within(r).getByRole("button", { name: "Add note" }));
    fireEvent.paste(within(r).getByLabelText("Note (optional)"), { clipboardData: { files: [new File(["f"], "trace.txt")] } });
    const confirm = within(r).getByRole("button", { name: "Confirm: Scale cluster" }) as HTMLButtonElement;
    await waitFor(() => expect(confirm.disabled).toBe(false));
    fireEvent.click(confirm);
    expect(within(r).getByRole("button", { name: "Saving…" })).toBeTruthy();
    await waitFor(() => expect(finishVote).toBeTypeOf("function"));
    expect(delivery).not.toHaveBeenCalled();
    await act(async () => finishVote());
    await reader(COOKIES);
    expect(within(screen.getByRole("list", { name: "Needs you" })).queryByText(REDIS)).toBeNull();
    expect(screen.getByText(/Recorded: Scale cluster · Notifying coordinator \(DB Optimization\)/)).toBeTruthy();
    expect(delivery).toHaveBeenCalledWith(expect.objectContaining({ obligation_id: "redis", paseo_agent_id: "db", note: "Attachments: trace.txt" }));
    await act(async () => failSend(new Error("offline")));
    fireEvent.click(await screen.findByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/Delivered to coordinator \(DB Optimization\)/)).toBeTruthy();
    expect(delivery.mock.calls[1]).toEqual(delivery.mock.calls[0]);
    expect(command.mock.calls.map((c) => c[1])).toEqual(["artifact.attach", "obligation.attest"]);

    const reopened = w.graph.nodes.map((n) => n.id === "redis" ? { ...n, fields: { ...n.fields, epoch: 2 } } : n);
    view.rerenderWork({ ...w, graph: graphOf(reopened, w.graph.edges, [], w.graph.ontology) });
    expect(within(screen.getByRole("list", { name: "Needs you" })).getByText(REDIS)).toBeTruthy();
  });

  it("shows extension controls only after discovery and quietly handles a missing mount", async () => {
    const w = await demoWork();
    const missing = new PlugError("plugin not registered", "not_found", 404);
    const route = vi.spyOn(w.client, "paseoRoute").mockResolvedValue({
      available: true, resolution: { status: "unbound", source: "none", fallback_used: false, reason: "Unbound" },
      deliveries: [], live_agents: [],
    });
    const explain = vi.spyOn(w.client, "explainDecision").mockRejectedValue(missing);
    const { rerenderWork } = renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    expect(route).not.toHaveBeenCalled();
    expect(within(r).queryByLabelText("Paseo agent routing")).toBeNull();
    expect(within(r).queryByRole("button", { name: /Explain for me/ })).toBeNull();

    rerenderWork({ ...w, plugins: ["paseo.bridge", "editorial.guard"] });
    expect(await within(r).findByLabelText("Paseo agent routing")).toBeTruthy();
    route.mockRejectedValueOnce(missing);
    fireEvent.click(within(r).getByRole("button", { name: "Refresh Paseo agents" }));
    fireEvent.click(within(r).getByRole("button", { name: /Explain for me/ }));
    await waitFor(() => {
      expect(within(r).queryByLabelText("Paseo agent routing")).toBeNull();
      expect(within(r).queryByRole("button", { name: /Explain for me/ })).toBeNull();
    });
    expect(explain).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("plugin not registered")).toBeNull();
  });

  it("lands on the most urgent decision and shows its context without a drawer", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    expect(within(r).getByText("Gate")).toBeTruthy();
    expect(within(r).getByText("Blocks 2 tasks")).toBeTruthy();
    expect(within(r).getAllByText("issue-153").length).toBeGreaterThan(0);
    expect(within(r).getByText(/Which mitigation should I run/)).toBeTruthy();
    // Target description is rendered Markdown, not raw text.
    expect(within(r).getByRole("heading", { name: "What's happening" })).toBeTruthy();
    expect(within(r).queryByText(/### What's happening/)).toBeNull();
    expect(w.inspect).not.toHaveBeenCalled();
  });

  it("never preselects schema.default and labels the confirm button with the exact outcome", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    const radios = within(r).getAllByRole("radio");
    expect(radios.map((x) => x.getAttribute("aria-checked"))).toEqual(["false", "false", "false"]);
    expect(within(r).getByText("Recommended")).toBeTruthy();
    const idle = within(r).getByRole("button", { name: "Confirm response" });
    expect((idle as HTMLButtonElement).disabled).toBe(true);
    const command = vi.spyOn(w.client, "command");
    fireEvent.click(within(r).getByRole("radio", { name: /One-time XTRIM/ }));
    expect(within(r).getByRole("radio", { name: /One-time XTRIM/ }).getAttribute("aria-checked")).toBe(
      "true",
    );
    fireEvent.click(within(r).getByRole("button", { name: "Confirm: One-time XTRIM" }));
    await waitFor(() =>
      expect(command).toHaveBeenCalledWith(
        "std.obligations",
        "obligation.attest",
        {
          obligation_id: "redis",
          expected_epoch: 1,
          outcome: "approve",
          response: { action: "xtrim" },
        },
        undefined,
      ),
    );
    expect(await screen.findByText("Recorded: One-time XTRIM")).toBeTruthy();
    // Auto-advances to the next actionable decision.
    expect(await reader(COOKIES)).toBeTruthy();
  });

  it("includes multi-select choices in the outcome label and payload", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    const command = vi.spyOn(w.client, "command");
    fireEvent.click(within(r).getByRole("radio", { name: /Scale cluster/ }));
    fireEvent.click(within(r).getByRole("button", { name: "Ops" }));
    fireEvent.click(within(r).getByRole("button", { name: "Eng" }));
    fireEvent.click(within(r).getByRole("button", { name: "Confirm: Scale cluster · Ops, Eng" }));
    await waitFor(() =>
      expect(command).toHaveBeenCalledWith(
        "std.obligations",
        "obligation.attest",
        expect.objectContaining({ response: { action: "scale", notify: ["ops", "eng"] } }),
        undefined,
      ),
    );
  });

  it("reviews the full response, files, note and selected recipient before confirming a long choice", async () => {
    const w = await demoWork({ plugins: ["paseo.bridge"] });
    const choice = "Retire idle Production & Staging caches after the final snapshot";
    const schema = responseSchema(w.graph.byId.get("redis")!)!;
    schema.properties!.action["x-options"]![0].label = choice;
    const prefix = "Coordinator ".repeat(12);
    const agents = ["east", "west"].map((id) => ({
      id, shortId: id, workspaceTitle: "Cache", name: prefix + id, status: "idle", cwd: "/cache", provider: "gemini",
    }));
    vi.spyOn(w.client, "paseoRoute").mockResolvedValue({
      available: true, live_agents: agents, deliveries: [],
      resolution: { status: "unbound", source: "none", fallback_used: false, reason: "" },
    });
    vi.spyOn(w.client, "upload").mockResolvedValue({ digest: "a".repeat(64), size_bytes: 1 });
    const command = vi.spyOn(w.client, "command");
    const send = vi.spyOn(w.client, "paseoDeliver");
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    const select = await within(r).findByRole("button", { name: /^Notify on action: / });
    fireEvent.keyDown(select, { key: "ArrowDown" });
    const choices = await screen.findAllByRole("menuitemradio");
    expect(choices.slice(1).map(o => o.getAttribute("aria-label"))).toEqual(agents.map(a => `Cache · ${prefix.slice(0, 59)}… [${a.id}] · idle (gemini)`));
    fireEvent.click(choices.find(o => o.getAttribute("aria-label")?.includes("[west]"))!);
    fireEvent.click(within(r).getByRole("radio", { name: new RegExp(choice) }));
    fireEvent.click(within(r).getByRole("button", { name: "Ops" }));
    fireEvent.click(within(r).getByRole("button", { name: "Add note" }));
    const note = within(r).getByLabelText("Note (optional)");
    fireEvent.change(note, { target: { value: "Snapshot verified" } });
    fireEvent.paste(note, { clipboardData: { files: [new File(["x"], "cache.log")] } });
    const review = within(r).getByRole("button", { name: "Review & confirm" }) as HTMLButtonElement;
    await waitFor(() => expect(review.disabled).toBe(false));
    fireEvent.click(review);
    const dialog = within(await screen.findByRole("dialog", { name: "Review your decision" }));
    expect(dialog.getByText(`Mitigation: ${choice} · Notify: Ops`)).toBeTruthy();
    expect(dialog.getByText("Snapshot verified")).toBeTruthy();
    expect(dialog.getByText("cache.log")).toBeTruthy();
    expect(dialog.getByText(agents[1].name + " [west] (Cache)")).toBeTruthy();
    fireEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(command).not.toHaveBeenCalled();
    fireEvent.click(review);
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Confirm" }));
    await reader(COOKIES);
    expect(command.mock.calls.map(c => c[1])).toEqual(["artifact.attach", "obligation.attest"]);
    expect(command.mock.calls[1][2]).toMatchObject({ response: { action: "xtrim", notify: ["ops"] }, note: "Snapshot verified" });
    expect(send).toHaveBeenCalledWith(expect.objectContaining({ paseo_agent_id: "west" }));
  });

  it("keeps recent decision notices newest first and dismisses them individually", async () => {
    renderWork(await demoWork(), <Decisions />);
    const r = await reader(REDIS);
    fireEvent.click(within(r).getByRole("radio", { name: /One-time XTRIM/ }));
    fireEvent.click(within(r).getByRole("button", { name: "Confirm: One-time XTRIM" }));
    await reader(COOKIES);
    fireEvent.click(within(screen.getByRole("list", { name: "Needs you" })).getByRole("button", { name: /Ship navigation v2/ }));
    fireEvent.click(within(await reader(NAV)).getByRole("button", { name: "Approve" }));
    const list = within(await screen.findByRole("list", { name: "Notifications" }));
    await waitFor(() => expect(list.getAllByRole("status").map(t => t.textContent)).toEqual([
      "Recorded: Approve", "Recorded: One-time XTRIM",
    ]));
    fireEvent.click(list.getAllByRole("button", { name: "Dismiss notification" })[0]);
    expect(list.getAllByRole("status")).toHaveLength(1);
    expect(list.getByText("Recorded: One-time XTRIM")).toBeTruthy();
  });

  it("splits closed-target decisions into a collapsed, read-only bucket", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    await reader(REDIS);
    const queue = screen.getByRole("list", { name: "Needs you" });
    expect(within(queue).getAllByRole("button")).toHaveLength(4);
    expect(within(queue).queryByText("Land the space wire contract")).toBeNull();
    const bucket = screen.getByRole("button", { name: /Closed without your decision/ });
    expect(bucket.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(bucket);
    fireEvent.click(
      within(screen.getByRole("list", { name: "Closed without your decision" })).getByRole(
        "button",
        { name: /Land the space wire contract/ },
      ),
    );
    const r = await reader("Land the space wire contract");
    expect(within(r).getByText("Closed without your decision")).toBeTruthy();
    expect(within(r).queryByRole("button", { name: /^(Approve|Deny|Confirm)/ })).toBeNull();
    fireEvent.click(within(r).getByRole("button", { name: /Inspect issue-151/ }));
    expect(w.inspect).toHaveBeenCalledWith(expect.objectContaining({ id: "issue-151" }));
  });

  it("searches and filters the queue by project", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    await reader(REDIS);
    const queue = () => screen.getByRole("list", { name: "Needs you" });
    const pills = screen.getByRole("group", { name: "Project filter" });
    expect(within(pills).getByRole("button", { name: /Web surfaces\s*1/ })).toBeTruthy();
    fireEvent.click(within(pills).getByRole("button", { name: /Identity/ }));
    expect(within(queue()).getAllByRole("button")).toHaveLength(1);
    expect(within(queue()).getByText(COOKIES)).toBeTruthy();
    fireEvent.click(within(pills).getByRole("button", { name: /Identity/ }));
    fireEvent.change(screen.getByRole("searchbox", { name: "Search decisions" }), {
      target: { value: "navigation" },
    });
    expect(within(queue()).getAllByRole("button")).toHaveLength(1);
    const priority = screen.getByRole("combobox", { name: "Filter by priority" });
    fireEvent.change(priority, { target: { value: "1" } });
    expect(within(queue()).getAllByRole("button")).toHaveLength(1);
    fireEvent.change(priority, { target: { value: "0" } });
    expect(screen.getByText("No decisions match these filters.")).toBeTruthy();
    expect(screen.queryByRole("article")).toBeNull();
    fireEvent.click(within(screen.getByRole("region", { name: "Decision" })).getByRole("button", { name: "Clear filters" }));
    await reader(REDIS);
  });

  it("respects the workspace project scope (including sub-projects) instead of clearing it", async () => {
    const w = await demoWork({ project: "surfaces" });
    const view = renderWork(w, <Decisions />);
    await reader(NAV);
    expect(within(screen.getByRole("list", { name: "Needs you" })).getAllByRole("button")).toHaveLength(1);
    // Identity is a sub-project of Runtime, so Runtime scope includes its gates.
    view.rerenderWork({ ...w, project: "runtime" });
    const queue = screen.getByRole("list", { name: "Needs you" });
    expect(within(queue).getAllByRole("button").map((b) => b.dataset.decision)).toEqual([
      "redis",
      "security",
    ]);
  });

  it("moves with j/k and focuses search with /, but not while typing", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    await reader(REDIS);
    fireEvent.keyDown(window, { key: "j" });
    expect(await reader(COOKIES)).toBeTruthy();
    fireEvent.keyDown(window, { key: "k" });
    expect(await reader(REDIS)).toBeTruthy();
    fireEvent.keyDown(window, { key: "/" });
    const search = screen.getByRole("searchbox", { name: "Search decisions" });
    expect(document.activeElement).toBe(search);
    fireEvent.keyDown(search, { key: "j" });
    expect(screen.getByRole("article", { name: REDIS })).toBeTruthy();
  });

  it("Ask agent posts a thread comment and never casts a vote", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    // Latest two comments, newest first, with resolved author names.
    await within(r).findByText(/Holding the deploy/);
    const discussion = within(r).getByRole("region", { name: "Latest discussion" });
    const items = within(discussion).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(items[0].textContent).toContain("Astra");
    expect(items[0].textContent).toContain("Holding the deploy");
    expect(items[1].textContent).toContain("Mira");
    expect(within(r).queryByText(/Memory graph attached/)).toBeNull();
    fireEvent.click(within(r).getByRole("button", { name: "View all 3 comments" }));
    expect(within(r).getByText(/Memory graph attached/)).toBeTruthy();

    const command = vi.spyOn(w.client, "command");
    fireEvent.click(within(r).getByRole("button", { name: "Ask agent" }));
    fireEvent.change(within(r).getByLabelText("Ask Astra"), {
      target: { value: "What is the rollback plan?" },
    });
    fireEvent.click(within(r).getByRole("button", { name: "Post question" }));
    await waitFor(() =>
      expect(command).toHaveBeenCalledWith("std.threads", "thread.reply", {
        thread_id: "thread-2",
        body: "What is the rollback plan?",
      }),
    );
    expect(command.mock.calls.some((c) => c[1] === "obligation.attest")).toBe(false);
    expect(await screen.findByText("Question posted to issue-153")).toBeTruthy();
    expect(await within(r).findByText("What is the rollback plan?")).toBeTruthy();
    expect(screen.getByRole("article", { name: REDIS })).toBeTruthy();
  });

  it("opens a new thread when the target has no open discussion", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    await reader(REDIS);
    fireEvent.keyDown(window, { key: "j" });
    const r = await reader(COOKIES);
    await within(r).findByText(/No comments yet/);
    const command = vi.spyOn(w.client, "command");
    fireEvent.click(within(r).getByRole("button", { name: "Ask agent" }));
    fireEvent.change(within(r).getByLabelText("Ask the agent"), { target: { value: "Which cookies?" } });
    fireEvent.click(within(r).getByRole("button", { name: "Post question" }));
    await waitFor(() =>
      expect(command).toHaveBeenCalledWith("std.threads", "thread.open", {
        target_id: "issue-148",
        title: "Question for the agent",
        initial_body: "Which cookies?",
      }),
    );
  });

  it("keeps Audit & provenance collapsed by default", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    const trigger = within(r).getByRole("button", { name: /Audit & provenance/ });
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
    expect(within(r).queryByText("7".repeat(64))).toBeNull();
    expect(within(r).queryByText("human_decision")).toBeNull();
    fireEvent.click(trigger);
    expect(within(r).getByText("7".repeat(64))).toBeTruthy();
    expect(within(r).getByText("human_decision")).toBeTruthy();
    expect(within(r).getByText("Epoch 1")).toBeTruthy();
  });

  it("auto-opens Audit & provenance when prior votes conflict", async () => {
    const w = await demoWork();
    const vote = (from: string, outcome: string): Edge => ({
      from,
      kind: "_attests",
      to: { kind: "local", value: "nav-ship" },
      props: { outcome, epoch: 1 },
    });
    const graph = graphOf(
      w.graph.nodes,
      [...w.graph.edges, vote("mira", "approve"), vote("cody", "veto")],
      [...w.graph.leases.values()],
      w.graph.ontology,
    );
    renderWork({ ...w, graph }, <Decisions />);
    await reader(REDIS);
    fireEvent.click(screen.getByRole("button", { name: /Ship navigation v2/ }));
    const r = await reader(NAV);
    expect(within(r).getByRole("button", { name: /Audit & provenance/ }).getAttribute("aria-expanded")).toBe(
      "true",
    );
    expect(within(r).getAllByText("Conflicting votes").length).toBeGreaterThan(0);
  });

  it("clears an unsent selection and warns when the decision changes underneath", async () => {
    const w = await demoWork();
    const view = renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    fireEvent.click(within(r).getByRole("radio", { name: /One-time XTRIM/ }));
    const redis = w.graph.byId.get("redis")!;
    const bumped = { ...redis, rev: redis.rev + 1, fields: { ...redis.fields, epoch: 2 } };
    const graph = graphOf(
      w.graph.nodes.map((n) => (n.id === "redis" ? bumped : n)),
      w.graph.edges,
      [...w.graph.leases.values()],
      w.graph.ontology,
    );
    view.rerenderWork({ ...w, graph });
    const again = await reader(REDIS);
    expect(await within(again).findByText("Updated since you opened — please review")).toBeTruthy();
    expect(within(again).getAllByRole("radio").every((x) => x.getAttribute("aria-checked") === "false")).toBe(
      true,
    );
    expect((within(again).getByRole("button", { name: "Confirm response" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
  });

  it("legacy gates offer Approve / Deny with a visible note and a multi-option hint", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    await reader(REDIS);
    fireEvent.click(screen.getByRole("button", { name: /Ship navigation v2/ }));
    const r = await reader(NAV);
    expect(within(r).getByText("This reads like a multiple-choice question")).toBeTruthy();
    expect(within(r).getByLabelText("Note (optional)")).toBeTruthy();
    fireEvent.click(within(r).getByRole("button", { name: "Needs more context" }));
    const command = vi.spyOn(w.client, "command");
    fireEvent.click(within(r).getByRole("button", { name: "Deny" }));
    await waitFor(() =>
      expect(command).toHaveBeenCalledWith(
        "std.obligations",
        "obligation.attest",
        { obligation_id: "nav-ship", expected_epoch: 1, outcome: "veto", note: "Needs more context" },
        undefined,
      ),
    );
    expect(await screen.findByText("Recorded: Deny")).toBeTruthy();
  });

  it("offers Deny directly for structured responses and requires a reason before recording it", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    fireEvent.click(within(r).getByRole("button", { name: "Deny" }));
    const confirm = within(r).getByRole("button", { name: "Confirm denial" });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(within(r).getByLabelText("Reason for denial"), {
      target: { value: "Scale instead" },
    });
    const command = vi.spyOn(w.client, "command");
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(command).toHaveBeenCalledWith(
        "std.obligations",
        "obligation.attest",
        { obligation_id: "redis", expected_epoch: 1, outcome: "veto", note: "Scale instead" },
        undefined,
      ),
    );
  });

  it("passkey policies confirm via the step-up dialog with the exact outcome and digest", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    await reader(REDIS);
    fireEvent.click(screen.getByRole("button", { name: /v2\.0\.0/ }));
    const r = await reader("v2.0.0");
    fireEvent.click(within(r).getByRole("button", { name: "Approve" }));
    const req = vi.mocked(w.stepUp).mock.calls[0][0];
    expect(req.target).toEqual({
      obligation_attest: { obligation_id: "go", expected_epoch: 1, outcome: "approve" },
    });
    expect(req.outcome).toBe("Approve");
    expect(req.digest).toBe("c".repeat(64));
    await act(() => req.perform());
    expect((await w.client.rpc("node.get", { node_id: "go" })).fields.status).toBe("satisfied");
    expect(await screen.findByText("Recorded: Approve")).toBeTruthy();
  });

  it("re-reads the obligation after an uncertain failure before offering retry", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    const command = vi
      .spyOn(w.client, "command")
      .mockRejectedValueOnce(new TypeError("Failed to fetch"));
    const get = vi.spyOn(w.client, "rpc");
    fireEvent.click(within(r).getByRole("radio", { name: /One-time XTRIM/ }));
    fireEvent.click(within(r).getByRole("button", { name: "Confirm: One-time XTRIM" }));
    const alert = await within(r).findByText(/Not recorded — the connection dropped/);
    expect(get).toHaveBeenCalledWith("node.get", { node_id: "redis" });
    expect(alert.closest("[role=alert]")).toBeTruthy();
    fireEvent.click(within(r).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Recorded: One-time XTRIM")).toBeTruthy();
    expect(command).toHaveBeenCalledTimes(2);
  });

  it("treats a vote that landed before the connection dropped as recorded", async () => {
    const w = await demoWork();
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    const real = w.client.command.bind(w.client);
    vi.spyOn(w.client, "command").mockImplementationOnce(async (...args) => {
      await real(...args);
      throw new TypeError("Failed to fetch");
    });
    fireEvent.click(within(r).getByRole("radio", { name: /One-time XTRIM/ }));
    fireEvent.click(within(r).getByRole("button", { name: "Confirm: One-time XTRIM" }));
    expect(await screen.findByText("Recorded: One-time XTRIM")).toBeTruthy();
  });

  it("reports the stored vote if another tab answered during an uncertain submission", async () => {
    const w = await demoWork({ plugins: ["paseo.bridge"] });
    const agent = { id: "db", shortId: "db", name: "coordinator", workspaceTitle: "DB Optimization", cwd: "~/db", status: "idle", provider: "gemini" };
    vi.spyOn(w.client, "paseoRoute").mockResolvedValue({
      available: true, live_agents: [agent], deliveries: [],
      resolution: { status: "live", source: "task_owner", paseo_agent_id: agent.id, fallback_used: false, reason: "" },
    });
    const send = vi.spyOn(w.client, "paseoDeliver");
    const real = w.client.command.bind(w.client);
    vi.spyOn(w.client, "command").mockImplementationOnce(async (plugin, op, params) => {
      await real(plugin, op, { ...params, response: { action: "scale" } });
      throw new TypeError("Failed to fetch");
    });
    renderWork(w, <Decisions />);
    const r = await reader(REDIS);
    await within(r).findByText("Will notify coordinator · DB Optimization");
    fireEvent.click(within(r).getByRole("radio", { name: /One-time XTRIM/ }));
    fireEvent.click(within(r).getByRole("button", { name: "Confirm: One-time XTRIM" }));
    expect(await screen.findByText("Recorded: Scale cluster")).toBeTruthy();
    await reader(COOKIES);
    expect(send).not.toHaveBeenCalled();
  });

  it("mobile focus mode shows one decision with progress, prev/next and a list drawer", async () => {
    const w = await demoWork({ desktop: false });
    renderWork(w, <Decisions />);
    await reader(REDIS);
    expect(screen.queryByRole("list", { name: "Needs you" })).toBeNull();
    expect(screen.getByText("1 of 4")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Previous decision" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Next decision" }));
    expect(await reader(COOKIES)).toBeTruthy();
    expect(screen.getByText("2 of 4")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "List" }));
    const sheet = await screen.findByRole("dialog", { name: "Decisions" });
    fireEvent.click(within(sheet).getByRole("button", { name: /Ship navigation v2/ }));
    expect(await reader(NAV)).toBeTruthy();
  });
});

describe("Detail", () => {
  it("leads with a Decision needed banner that opens the decision", async () => {
    const w: Work = await demoWork();
    renderWork(w, <Detail node={w.graph.byId.get("issue-153")!} />);
    expect(screen.getByText("Decision needed")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Open in Decisions/ }));
    expect(w.openDecision).toHaveBeenCalledWith("redis");
  });
  it("posts an inline reply to the selected comment and renders it in its original thread", async () => {
    const w = await demoWork();
    const command = vi.spyOn(w.client, "command");
    renderWork(w, <Detail node={w.graph.byId.get("issue-153")!} />);
    const reply = await screen.findByRole("button", { name: "Reply to Mira" });
    fireEvent.change(screen.getByRole("textbox", { name: "Comment" }), { target: { value: "Separate draft" } });
    fireEvent.click(reply);
    const parent = reply.closest("li")!;
    const input = within(parent).getByRole("textbox", { name: "Comment" });
    expect((input as HTMLTextAreaElement).value).toBe("");
    fireEvent.change(input, { target: { value: "Ready for review" } });
    fireEvent.keyDown(input, { key: "Enter", ctrlKey: true });
    const replies = await within(parent).findByRole("list", { name: "Replies" });
    expect(within(replies).getByText("Ready for review")).toBeTruthy();
    expect((screen.getByRole("textbox", { name: "Comment" }) as HTMLTextAreaElement).value).toBe("Separate draft");
    const call = command.mock.calls.find(([, op]) => op === "thread.reply");
    expect(call?.[2]).toEqual(expect.objectContaining({ thread_id: expect.any(String), reply_to_comment_id: expect.any(String) }));
  });
  it("renders the description as Markdown and the discussion oldest-first with authors", async () => {
    const w = await demoWork();
    renderWork(w, <Detail node={w.graph.byId.get("issue-153")!} />);
    expect(screen.getByRole("heading", { name: "What's happening" })).toBeTruthy();
    expect(screen.getByText("81%").tagName).toBe("STRONG");
    const list = await screen.findByRole("list", { name: "Comments, oldest first" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(3);
    expect(items[2].textContent).toContain("Astra");
    expect(items[2].textContent).toContain("Holding the deploy");
    expect(items[1].textContent).toContain("Mira");
    expect(items[1].textContent).toContain("XTRIM is safe");
    expect(items[0].textContent).toContain("Memory graph attached");
  });
});

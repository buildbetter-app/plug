import { describe, expect, it, vi } from "vitest";
import { PlugClient, base64url } from "../api/plugClient";
import { Demo } from "../api/demo";
import { loadGraph } from "../model";
const client = () => new PlugClient("my space");
const success = (result: unknown, id = 1) =>
  Response.json({ jsonrpc: "2.0", id, result });
describe("same-origin Plug transport", () => {
  it("sends the CSRF header and JSON-RPC envelope", async () => {
    const post = vi.fn().mockResolvedValue(success({ nodes: [] }));
    vi.stubGlobal("fetch", post);
    expect(await client().rpc("node.query", { node_type: "task" })).toEqual({
      nodes: [],
    });
    expect(post).toHaveBeenCalledWith(
      "/v1/spaces/my%20space/rpc",
      expect.objectContaining({
        method: "POST",
        credentials: "same-origin",
        headers: { "Plug-RPC": "1", "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "node.query",
          params: { node_type: "task" },
        }),
      }),
    );
  });
  it("uses the discovered plugin mounts and encodes each route parameter", async () => {
    const fetch = vi.fn().mockImplementation(() => Promise.resolve(Response.json({})));
    vi.stubGlobal("fetch", fetch);
    const c = client();
    await c.plugins();
    await c.paseoAgents();
    await c.paseoRoute("ticket #1");
    await c.paseoDeliver({ paseo_agent_id: "agent", event_kind: "ask_agent", target_node_id: "task" });
    await c.explainDecision("ticket #1");
    await c.policyGuide();
    expect(fetch.mock.calls.map(([url, options]) => [options.method, url.slice(c.base.length)])).toEqual([
      ["GET", "/plugins"],
      ["GET", "/plugins/paseo.bridge/agents"],
      ["GET", "/plugins/paseo.bridge/route/ticket%20%231"],
      ["POST", "/plugins/paseo.bridge/deliver"],
      ["POST", "/plugins/editorial.guard/explain/ticket%20%231"],
      ["GET", "/plugins/editorial.guard/guide"],
    ]);
  });

  it("preserves RPC errors and structured data on HTTP 200", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          Response.json({
            jsonrpc: "2.0",
            id: 1,
            error: {
              code: -32000,
              message: "Forbidden",
              data: { code: "forbidden" },
            },
          }),
        ),
    );
    await expect(client().rpc("space.meta", {})).rejects.toMatchObject({
      message: "Forbidden",
      code: -32000,
      data: { code: "forbidden" },
    });
  });
  it("reports concurrent HTTP 401s once and ignores stale responses after sign-in", async () => {
    const c = client();
    const expired = vi.fn(), signedInAgain = vi.fn();
    c.setUnauthorizedHandler(expired);
    const unauthorized = () => new Response(null, { status: 401 });
    let finishOldRequest!: (response: Response) => void;
    vi.stubGlobal("fetch", vi.fn()
      .mockImplementationOnce(() => new Promise<Response>(resolve => { finishOldRequest = resolve; }))
      .mockImplementation(async () => unauthorized()));
    const oldDownload = c.download("abc");
    await Promise.all([
      expect(c.rpc("space.meta", {})).rejects.toMatchObject({ status: 401 }),
      expect(c.plugins()).rejects.toMatchObject({ status: 401 }),
    ]);
    expect(expired).toHaveBeenCalledTimes(1);
    c.setUnauthorizedHandler(signedInAgain);
    finishOldRequest(unauthorized());
    await expect(oldDownload).rejects.toMatchObject({ status: 401 });
    expect(signedInAgain).not.toHaveBeenCalled();
    await expect(c.upload(new Blob())).rejects.toMatchObject({ status: 401 });
    expect(signedInAgain).toHaveBeenCalledTimes(1);
  });
  it("preserves inline token and passkey errors without consuming the expiry handler", async () => {
    const c = client(), expired = vi.fn();
    c.setUnauthorizedHandler(expired);
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ message: "Invalid credential" }, { status: 401 })));
    await expect(c.login("invalid")).rejects.toThrow("Invalid credential");
    await expect(c.verify({} as Parameters<PlugClient["verify"]>[0])).rejects.toThrow("Invalid credential");
    expect(expired).not.toHaveBeenCalled();
    await expect(c.rpc("space.meta", {})).rejects.toMatchObject({ status: 401 });
    expect(expired).toHaveBeenCalledTimes(1);
  });
  it("rejects a mismatched response ID", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(success({}, 42)));
    await expect(client().rpc("space.meta", {})).rejects.toMatchObject({
      code: "invalid_response",
    });
  });
  it("keeps failed HTTP and malformed response errors visible", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response("offline", { status: 503 })),
    );
    await expect(client().rpc("space.meta", {})).rejects.toMatchObject({
      code: "invalid_response",
      status: 503,
    });
  });
  it("sends binary blob bytes and downloads the chosen digest", async () => {
    const blob = new Blob(["abc"]);
    const post = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ digest: "abc", size_bytes: 3 }))
      .mockResolvedValueOnce(new Response("abc"));
    vi.stubGlobal("fetch", post);
    expect(await client().upload(blob)).toMatchObject({ size_bytes: 3 });
    expect(post.mock.calls[0][1]).toMatchObject({
      body: blob,
      headers: { "Content-Type": "application/octet-stream" },
    });
    expect((await client().download("abc")).size).toBe(3);
    expect(post.mock.calls[1][0]).toMatch(/blobs\/abc$/);
  });
  it("uses space-scoped session endpoints and never stores the token", async () => {
    const post = vi
      .fn()
      .mockImplementation(() => Promise.resolve(Response.json({})));
    vi.stubGlobal("fetch", post);
    const c = client();
    await c.me();
    await c.login("opaque");
    await c.logout();
    expect(post.mock.calls.map(([url]) => url.split("/auth/")[1])).toEqual([
      "me",
      "login/token",
      "logout",
    ]);
    expect(post.mock.calls[1][1].body).toBe('{"token":"opaque"}');
    expect(localStorage.length).toBe(0);
  });
  it("reconnects SSE from the last delivered commit and closes on teardown", () => {
    vi.useFakeTimers();
    const streams: Stream[] = [];
    class Stream extends EventTarget {
      onopen?: () => void;
      onerror?: () => void;
      close = vi.fn();
      constructor(public url: string) {
        super();
        streams.push(this);
      }
    }
    vi.stubGlobal("EventSource", Stream);
    const onCommit = vi.fn(),
      status = vi.fn();
    const close = client().events(10, onCommit, status);
    expect(streams[0].url).toBe("/v1/spaces/my%20space/events?after_rev=10");
    streams[0].onopen?.();
    streams[0].dispatchEvent(
      new MessageEvent("commit", { data: '{"rev":11}' }),
    );
    streams[0].dispatchEvent(
      new MessageEvent("commit", { data: '{"rev":11}' }),
    );
    expect(onCommit).toHaveBeenCalledTimes(1);
    expect(onCommit).toHaveBeenCalledWith(11);
    streams[0].onerror?.();
    vi.advanceTimersByTime(1500);
    expect(streams[1].url).toMatch(/after_rev=11$/);
    expect(status).toHaveBeenCalledWith("Reconnecting");
    close();
    expect(streams[1].close).toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  });
  it("keeps preview data isolated per transport", async () => {
    const post = vi.fn();
    vi.stubGlobal("fetch", post);
    const a = new PlugClient("demo", new Demo()),
      b = new PlugClient("demo", new Demo());
    await a.command("std.state_machine", "transition", {
      node_id: "issue-142",
      action: "start",
    });
    expect(
      (await a.rpc("node.get", { node_id: "issue-142" })).fields.state,
    ).toBe("in_progress");
    expect(
      (await b.rpc("node.get", { node_id: "issue-142" })).fields.state,
    ).toBe("open");
    expect(post).not.toHaveBeenCalled();
  });
  it("reads all query pages and keeps local edge endpoint direction", async () => {
    const n = (id: string) => ({ id, fields: {}, node_type: "task", rev: 1 });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (_url: string, init: RequestInit) => {
        const p = JSON.parse(String(init.body));
        const result =
          p.method === "space.ontology"
            ? { node_types: {} }
            : p.method === "lease.list"
              ? { leases: [] }
              : p.method === "node.query"
                ? p.params.cursor
                  ? { nodes: [n("b")] }
                  : { nodes: [n("a")], next_cursor: "next" }
                : p.method === "edge.list_batch"
                  ? {
                      edges: (p.params.node_ids as string[]).includes("a")
                        ? [
                            {
                              from: "a",
                              to: { kind: "local", value: "b" },
                              kind: "blocks",
                              props: {},
                            },
                          ]
                        : [],
                    }
                  : {
                      edges:
                        p.params.node_id === "a"
                          ? [
                              {
                                from: "a",
                                to: { kind: "local", value: "b" },
                                kind: "blocks",
                                props: {},
                              },
                            ]
                          : [],
                    };
        return success(result, p.id);
      }),
    );
    const graph = await loadGraph(client());
    expect(graph.nodes).toHaveLength(2);
    expect(graph.incoming.get("b")?.[0].from).toBe("a");
  });
  it("encodes assertion bytes without padding", () => {
    expect(base64url(Uint8Array.of(255, 239))).toBe("_-8");
  });
});

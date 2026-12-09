import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { expect, it, vi } from "vitest";
import BundleHost from "../surfaces/BundleHost";
import { PlugClient } from "../api/plugClient";
const surface = {
  id: "s1",
  node_type: "_surface",
  rev: 1,
  fields: { bridge_methods: ["node.query"] },
};
function host() {
  const client = new PlugClient("engineering");
  const rpc = vi.spyOn(client, "rpc").mockResolvedValue({ nodes: [] });
  const view = render(
    <BundleHost
      client={client}
      actor={{ id: "ada", authentication_plugin: "token" }}
      theme="dark"
      surface={surface}
      target="prj"
    />,
  );
  const frame = screen.getByTitle("Custom bundle surface") as HTMLIFrameElement;
  const post = vi
    .spyOn(frame.contentWindow!, "postMessage")
    .mockImplementation(() => {});
  const send = (
    method: string,
    origin = "null",
    source: Window = frame.contentWindow!,
    params: unknown = {},
  ) =>
    act(() =>
      window.dispatchEvent(
        new MessageEvent("message", {
          origin,
          source,
          data: { plugBridge: 1, id: "req", method, params },
        }),
      ),
    );
  return { frame, post, rpc, send, view };
}
it("loads only the configured opaque-origin sandbox and sends the init contract", () => {
  const { frame, post } = host();
  expect(frame.getAttribute("sandbox")).toBe("allow-scripts");
  expect(frame.getAttribute("src")).toBe(
    "/v1/spaces/engineering/surfaces/s1/bundle",
  );
  fireEvent.load(frame);
  expect(post).toHaveBeenCalledWith(
    {
      plugBridge: 1,
      event: "init",
      space_id: "engineering",
      surface_id: "s1",
      target_id: "prj",
      actor: { id: "ada", authentication_plugin: "token" },
      theme: "dark",
    },
    "*",
  );
});
it("forwards the allowlisted request and returns its result", async () => {
  const { post, rpc, send } = host();
  send("node.query", "null", undefined, { node_type: "task" });
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith(
      { plugBridge: 1, id: "req", result: { nodes: [] } },
      "*",
    ),
  );
  expect(rpc).toHaveBeenCalledWith("node.query", { node_type: "task" });
});
it("rejects a disallowed method before RPC", () => {
  const { post, rpc, send } = host();
  send("rail.apply");
  expect(rpc).not.toHaveBeenCalled();
  expect(post).toHaveBeenCalledWith(
    expect.objectContaining({
      id: "req",
      error: expect.objectContaining({ code: "forbidden" }),
    }),
    "*",
  );
});
it("ignores other windows and non-opaque senders", () => {
  const { rpc, send, post } = host();
  send("node.query", "null", window);
  send("node.query", "https://example.org");
  expect(rpc).not.toHaveBeenCalled();
  expect(post).not.toHaveBeenCalled();
});
it("returns malformed parameter and upstream errors", async () => {
  const { post, rpc, send } = host();
  send("node.query", "null", undefined, []);
  expect(post).toHaveBeenCalledWith(
    expect.objectContaining({
      error: expect.objectContaining({ code: "invalid_request" }),
    }),
    "*",
  );
  rpc.mockRejectedValue(new Error("Denied"));
  send("node.query");
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith(
      expect.objectContaining({
        error: { code: "rpc_error", message: "Denied" },
      }),
      "*",
    ),
  );
});
it("discards responses from unmounted surfaces", async () => {
  const { post, rpc, send, view } = host();
  let complete!: (v: unknown) => void;
  rpc.mockReturnValue(
    new Promise((resolve) => {
      complete = resolve;
    }),
  );
  send("node.query");
  view.unmount();
  await act(async () => complete({}));
  expect(post).not.toHaveBeenCalled();
});

import { describe, expect, it, vi } from "vitest";
import { waitFor } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
const html = readFileSync(
  resolve(import.meta.dirname, "../../../surfaces/linear-board/index.html"),
  "utf8",
);

describe("uploadable Linear bundle", () => {
  it("locks lane widths on desktop and small screens and wraps long card content", () => {
    const css = new DOMParser().parseFromString(html, "text/html").querySelector("style")!.textContent!;
    const desktop = css.match(/\.lane\s*\{([^}]+)\}/)![1];
    const mobile = css.match(/@media\s*\(max-width: 640px\)\s*\{\s*\.lane\s*\{([^}]+)\}/)![1];
    for (const [rules, width] of [[desktop, "296px"], [mobile, "min(296px, 85vw)"]]) {
      const declarations = rules.split(";").map(rule => rule.trim());
      for (const prop of ["width", "min-width", "max-width"]) expect(declarations).toContain(prop + ": " + width);
      expect(declarations).toContain("flex: 0 0 " + width);
    }
    expect(desktop).toContain("min-inline-size: 0;");
    expect(desktop).toContain("overflow: hidden;");
    expect(css).toMatch(/article\s*\{[^}]*overflow-wrap: anywhere;/);
  });

  it("contains only hashable inline blocks and no external resources", () => {
    const doc = new DOMParser().parseFromString(html, "text/html");
    expect(doc.querySelectorAll("script")).toHaveLength(1);
    expect(doc.querySelectorAll("style")).toHaveLength(1);
    expect(doc.querySelector("[src],[href],[style]")).toBeNull();
    for (const element of doc.querySelectorAll("*"))
      expect(
        element.getAttributeNames().some((name) => name.startsWith("on")),
      ).toBe(false);
  });

  it("uses the parent bridge to page issues, read edges, and transition a task", async () => {
    const doc = new DOMParser().parseFromString(html, "text/html");
    const listeners = new EventTarget();
    const init = {
      plugBridge: 1,
      event: "init",
      space_id: "qa",
      surface_id: "bundle",
      target_id: null,
      theme: "light",
    };
    const owner = { id: "h1", node_type: "human", fields: { name: "Alice" } };
    const task = {
      id: "t1",
      node_type: "task",
      fields: {
        title: "Review the change",
        state: "open",
        priority: 2,
        kind: "task",
      },
    };
    const order = ["deferred", "open", "blocked", "in_progress", "in_review", "done", "cancelled"];
    const parent = {
      postMessage: vi.fn((request, origin) => {
        expect(origin).toBe("https://host.test");
        const { id, method, params } = request;
        let result;
        if (method === "space.ontology")
          result = { node_types: { task: { compose: [{ trait: "std.stateful", config: {
            order, states: Object.fromEntries([...order].sort().map(state => [state, {}])),
          } }] } } };
        else if (method === "node.query")
          result = params.cursor
            ? { nodes: [owner] }
            : { nodes: [task], next_cursor: "next" };
        else if (method === "edge.list")
          result = {
            edges: [
              {
                from: "t1",
                kind: "owned_by",
                to: { kind: "local", value: "h1" },
              },
            ],
          };
        else if (method === "plugin.command") {
          task.fields.state = "in_progress";
          result = { revision: 2 };
        } else throw new Error("Unexpected method");
        queueMicrotask(() => message({ plugBridge: 1, id, result }));
      }),
    };
    function message(data: unknown) {
      listeners.dispatchEvent(
        Object.assign(new Event("message"), {
          data,
          source: parent,
          origin: "https://host.test",
        }),
      );
    }
    const windowPort = {
      parent,
      addEventListener: listeners.addEventListener.bind(listeners),
    };
    // Execute the shipped script with a fresh document and an in-memory bridge.
    new Function(
      "window",
      "document",
      "Option",
      doc.querySelector("script")!.textContent!,
    )(windowPort, doc, Option);
    message(init);
    await waitFor(() =>
      expect(doc.querySelector("article")?.textContent).toContain("Alice"),
    );
    expect(doc.documentElement.classList.contains("light")).toBe(true);
    expect(Array.from(doc.querySelectorAll(".lane h2"), el => el.childNodes[1].textContent))
      .toEqual(["Deferred", "Open", "Blocked", "In Progress", "In Review", "Done", "Cancelled"]);
    doc.getElementById("list")!.click();
    const select = doc.querySelector("article select") as HTMLSelectElement;
    select.value = "start";
    select.dispatchEvent(new Event("change"));
    await waitFor(() =>
      expect(doc.querySelector("article option")?.textContent).toBe(
        "In Progress",
      ),
    );
    expect(parent.postMessage).toHaveBeenCalledWith(
      expect.objectContaining({
        method: "plugin.command",
        params: {
          plugin_id: "std.state_machine",
          name: "transition",
          params: { node_id: "t1", action: "start" },
        },
      }),
      "https://host.test",
    );
  });
});

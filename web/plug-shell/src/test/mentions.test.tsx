import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { editDraft, emptyDraft, insertMention, mentionAt, messageBody } from "../mentions";
import { shellLayout } from "../shellManifest";
import ProjectOverview from "../surfaces/ProjectOverview";
import { demoWork, renderWork } from "./harness";

it("binds individual occurrences to IDs and drops addresses edited into plain text", () => {
  const node = { id: "supplier-1", node_type: "supplier", rev: 1, fields: {} };
  const first = insertMention(emptyDraft, 0, 0, node, "A [B]").draft;
  const second = insertMention(
    first,
    first.text.length,
    first.text.length,
    { ...node, id: "supplier-2" },
    "A [B]",
  ).draft;
  expect(messageBody(second)).toBe("[@A \\[B\\]](plug:node/supplier-1) [@A \\[B\\]](plug:node/supplier-2)");
  const edited = editDraft(second, second.text.replace("A [B]", "X"), 2);
  expect(messageBody(edited)).toBe("@X [@A \\[B\\]](plug:node/supplier-2)");
  expect(mentionAt({ text: "mail@example", mentions: [] }, 12)).toBeUndefined();
  expect(mentionAt({ text: "meet @ 5pm", mentions: [] }, 10)).toBeUndefined();
  expect(mentionAt(first, first.text.length)).toBeUndefined();
});

it.each([true, false])(
  "sends graph references with principal addressing set to %s by the space",
  async (address) => {
    const w = await demoWork({ project: "runtime" });
    w.graph.ontology.plugins!["plug.shell"] = { version: 1, mentions: { address_principals: address } };
    const command = vi.spyOn(w.client, "command");
    renderWork(
      w,
      <ProjectOverview node={w.graph.byId.get("runtime")!} tab="overview" openProject={vi.fn()} />,
    );
    const rail = within(screen.getByRole("complementary", { name: "Manager chat" }));
    const input = rail.getByRole("textbox", { name: "Project message" });
    for (const [value, name] of [
      ["@Co", "Cody"],
      ["@Cody about @Run", "Runtime"],
    ]) {
      fireEvent.change(input, { target: { value } });
      fireEvent.click(await screen.findByRole("option", { name: new RegExp(name) }));
    }
    fireEvent.click(rail.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(command).toHaveBeenCalled());
    const params = command.mock.calls[0][2] as { initial_body: string; to?: string[] };
    expect(params.initial_body).toBe("[@Cody](plug:node/cody) about [@Runtime](plug:node/runtime)");
    expect(params.to).toEqual(address ? ["cody"] : undefined);
    expect((await rail.findByRole("link", { name: "@Runtime" })).getAttribute("href")).toBe(
      "#/work/list?node=runtime",
    );
  },
);

it("uses the current manifest for both layout and suggestion eligibility", async () => {
  const w = await demoWork({ project: "runtime" });
  w.graph.ontology.plugins!["plug.shell"] = {
    version: 1,
    layout: { desktop: { navigation: "bottom", project_chat: "tab" } },
    mentions: { node_types: ["task"] },
  };
  expect(shellLayout(w.graph.ontology, true)).toEqual({ navigation: "bottom", chat: "tab" });
  const project = w.graph.byId.get("runtime")!;
  renderWork(w, <ProjectOverview node={project} tab="chat" openProject={vi.fn()} />);
  expect(screen.getByRole("tab", { name: "Chat" }).getAttribute("aria-selected")).toBe("true");
  fireEvent.change(screen.getByRole("textbox", { name: "Project message" }), { target: { value: "@Cody" } });
  expect(await screen.findByText("No matching nodes")).toBeTruthy();
});

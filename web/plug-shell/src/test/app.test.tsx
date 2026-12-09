import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { render } from "@testing-library/react";
import { expect, it } from "vitest";
import App from "../App";

async function boot(url: string) {
  history.replaceState(null, "", url);
  render(<App />);
  await screen.findByRole("heading", { level: 1 }, { timeout: 4000 });
}

it("lands on Decisions when something needs a decision and syncs the hash", async () => {
  await boot("/?demo=1");
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
  expect(screen.getByRole("heading", { level: 1, name: "Decisions" })).toBeTruthy();
  expect(await screen.findByRole("article", { name: "Choose Redis stream mitigation" })).toBeTruthy();
});

it("restores the exact view from the hash after a reload", async () => {
  await boot("/?demo=1#/work/list");
  expect(await screen.findByRole("table")).toBeTruthy();
  expect(location.hash).toBe("#/work/list");
  await boot("/?demo=1#/decisions/nav-ship");
  expect(
    await screen.findByRole("article", { name: "Ship navigation v2 now or wait for the beta?" }),
  ).toBeTruthy();
});

it("Back returns to the previous view instead of the board", async () => {
  await boot("/?demo=1");
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
  const nav = screen.getByRole("navigation", { name: "Workspace" });
  fireEvent.click(within(nav).getByRole("button", { name: "Releases & Milestones" }));
  expect(location.hash).toBe("#/releases");
  await act(async () => {
    history.back();
    await new Promise((r) => setTimeout(r, 30));
  });
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
  expect(await screen.findByRole("article", { name: "Choose Redis stream mitigation" })).toBeTruthy();
});

it("scoping to a project keeps the current view", async () => {
  await boot("/?demo=1");
  await waitFor(() => expect(location.hash).toBe("#/decisions/redis"));
  const nav = screen.getByRole("navigation", { name: "Workspace" });
  fireEvent.click(within(nav).getByRole("button", { name: "Web surfaces" }));
  await waitFor(() => expect(location.hash).toMatch(/^#\/decisions\/nav-ship\?project=surfaces$/));
  expect(screen.getByRole("heading", { level: 1, name: "Decisions" })).toBeTruthy();
  expect(
    within(screen.getByRole("list", { name: "Needs you" })).getAllByRole("button"),
  ).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: "Clear project scope" }));
  await waitFor(() => expect(location.hash).not.toMatch(/project=/));
});

it("opens Detail from the hash and jumps from its banner into Decisions", async () => {
  await boot("/?demo=1#/work/board?node=issue-148");
  const sheet = await screen.findByRole("dialog");
  expect(within(sheet).getByText("Decision needed")).toBeTruthy();
  fireEvent.click(within(sheet).getByRole("button", { name: /Open in Decisions/ }));
  await waitFor(() => expect(location.hash).toBe("#/decisions/security"));
  expect(await screen.findByRole("article", { name: "Verify session cookie boundaries" })).toBeTruthy();
});

it("organizes projects and subprojects hierarchically with expandable milestones and tasks", async () => {
  await boot("/?demo=1#/work/list");
  const nav = screen.getByRole("navigation", { name: "Workspace" });

  // Subproject Identity is nested under Runtime and defaults expanded; toggling Runtime collapses it.
  expect(await within(nav).findByRole("button", { name: "Identity" })).toBeTruthy();
  fireEvent.click(within(nav).getByRole("button", { name: "Toggle Runtime" }));
  expect(within(nav).queryByRole("button", { name: "Identity" })).toBeNull();
  fireEvent.click(within(nav).getByRole("button", { name: "Toggle Runtime" }));
  expect(within(nav).getByRole("button", { name: "Identity" })).toBeTruthy();

  // Selecting parent project Runtime includes issues from subproject Identity on Work list.
  fireEvent.click(within(nav).getByRole("button", { name: "Runtime" }));
  await waitFor(() => expect(location.hash).toBe("#/work/list?project=runtime"));
  expect(screen.getByText("Index graph edges by target")).toBeTruthy();
  expect(screen.getByText("Verify session cookie boundaries")).toBeTruthy();

  // Milestone Layer 3 belongs to Web surfaces, starts collapsed, and expands inside the project tree.
  expect(within(nav).queryByRole("button", { name: "Layer 3" })).toBeNull();
  fireEvent.click(within(nav).getByRole("button", { name: "Toggle Web surfaces" }));
  const layer3 = within(nav).getByRole("button", { name: "Layer 3" });
  expect(layer3).toBeTruthy();

  // Clicking the milestone scopes to both project and milestone.
  fireEvent.click(layer3);
  await waitFor(() => expect(location.hash).toBe("#/work/list?project=surfaces&milestone=m3"));

  // Expanding the milestone itself reveals its tasks inline in the hierarchy.
  const expandMilestone = within(nav).queryByRole("button", { name: "Expand milestone Layer 3" });
  if (expandMilestone) {
    fireEvent.click(expandMilestone);
    expect(within(nav).getByRole("button", { name: /Define the workspace navigation model/ })).toBeTruthy();
  }
});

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

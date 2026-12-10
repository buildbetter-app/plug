import { render } from "@testing-library/react";
import type { ReactNode } from "react";
import { vi } from "vitest";
import { PlugClient } from "../api/plugClient";
import { Demo } from "../api/demo";
import { loadGraph } from "../model";
import { Workspace, type Work } from "../workspace";

/** A workspace backed by the in-memory demo transport. */
export async function demoWork(overrides: Partial<Work> = {}): Promise<Work> {
  const client = new PlugClient("demo", new Demo()),
    graph = await loadGraph(client);
  return {
    client,
    graph,
    plugins: [],
    session: await client.me(),
    project: "",
    milestone: "",
    inspect: vi.fn(),
    create: vi.fn(),
    stepUp: vi.fn(),
    openDecision: vi.fn(),
    refresh: vi.fn(),
    desktop: true,
    run: async (action) => {
      await action();
      return true;
    },
    ...overrides,
  };
}

export function renderWork(work: Work, ui: ReactNode) {
  const view = render(<Workspace.Provider value={work}>{ui}</Workspace.Provider>);
  return {
    ...view,
    rerenderWork: (next: Work, nextUi: ReactNode = ui) =>
      view.rerender(<Workspace.Provider value={next}>{nextUi}</Workspace.Provider>),
  };
}

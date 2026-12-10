import { createContext, useContext } from "react";
import type { PlugClient } from "./api/plugClient";
import type { GraphNode, Session } from "./api/types";
import type { Graph } from "./model";
import type { StepRequest } from "./components/AuthGate";
export interface Work {
  client: PlugClient;
  graph: Graph;
  plugins: readonly string[];
  session: Session;
  /** Active workspace scope (project / milestone IDs, or ""). */
  project: string;
  milestone: string;
  /** Run a write; on failure the shell shows its error banner. */
  run: (action: () => Promise<unknown>) => Promise<boolean>;
  /** Open the detail drawer for a node. */
  inspect: (node: GraphNode) => void;
  create: (type?: string, scope?: { project: string; milestone?: string }) => void;
  stepUp: (r: StepRequest) => void;
  /** Jump to an obligation in Decisions. */
  openDecision?: (obligationId: string) => void;
  /** Re-sync the graph now (after a write handled outside `run`). */
  refresh?: () => void;
  /** Layout hint: true at >= 900px. */
  desktop?: boolean;
  headRev?: number;
  graphSelection?: string;
  selectGraphNode?: (id: string) => void;
  jumpToProjectGraph?: (id: string) => void;
}
export const Workspace = createContext<Work | null>(null);
export function useWork() {
  const work = useContext(Workspace);
  if (!work) throw new Error("Workspace context missing");
  return work;
}
/** Event the header's search button dispatches to the active view. */
export const SEARCH_EVENT = "plug:search";

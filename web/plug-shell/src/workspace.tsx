import { createContext, useContext } from "react";
import type { PlugClient } from "./api/plugClient";
import type { GraphNode, Session } from "./api/types";
import type { Graph } from "./model";
import type { StepRequest } from "./components/AuthGate";
export interface Work {
  client: PlugClient;
  graph: Graph;
  session: Session;
  project: string;
  milestone: string;
  run: (action: () => Promise<unknown>) => Promise<boolean>;
  inspect: (node: GraphNode) => void;
  create: (type?: string) => void;
  stepUp: (r: StepRequest) => void;
}
export const Workspace = createContext<Work | null>(null);
export function useWork() {
  const work = useContext(Workspace);
  if (!work) throw new Error("Workspace context missing");
  return work;
}

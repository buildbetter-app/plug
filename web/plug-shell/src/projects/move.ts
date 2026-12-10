import { randomId, type PlugClient } from "../api/plugClient";
import type { ChangeSet, GraphNode, Op } from "../api/types";
import { apply, linkOp, type Graph } from "../model";
import { compareProjects, expectations, parentOf, rankBetween, rankOf, spacedRankOps, validMoveDestinations } from "./rank";

export type UndoProjectMove = () => Promise<unknown>;
export type MoveDirection = "up" | "down";
export type DropZone = "above" | "inside" | "below";

export function projectSiblings(graph: Graph, parentId: string | null, archived = false) {
  return graph.nodes.filter(n => n.node_type === "project" && (n.fields.archived === true) === archived
    && (parentOf(graph, n)?.id ?? null) === parentId).sort(compareProjects);
}

/** beforeId is the next sibling in the requested order; null appends. */
export function projectMoveChangeset(graph: Graph, project: GraphNode, parentId: string | null, beforeId: string | null = null): ChangeSet {
  const destination = validMoveDestinations(graph, project).find(d => (d.project?.id ?? null) === parentId);
  if (!destination || destination.disabledReason) throw new Error(destination?.disabledReason ?? "Destination unavailable");
  const oldParent = parentOf(graph, project);
  const siblings = projectSiblings(graph, parentId, project.fields.archived === true).filter(n => n.id !== project.id);
  const at = beforeId === null ? siblings.length : siblings.findIndex(n => n.id === beforeId);
  if (at < 0) throw new Error("The destination row changed. Choose its position again.");
  const left = siblings[at - 1], right = siblings[at];
  const ops: Op[] = [];
  if ((oldParent?.id ?? null) !== parentId) {
    if (oldParent) ops.push(linkOp(project.id, "parent_project", oldParent.id, true));
    if (parentId) ops.push(linkOp(project.id, "parent_project", parentId));
  }
  // Equal, exhausted and legacy unranked neighbors need fresh spacing. Keep
  // initialization and the user's intended order in the same transaction.
  let rank: string | undefined;
  if ((!left || rankOf(left) !== null) && (!right || rankOf(right) !== null)) {
    try { rank = rankBetween(left ? rankOf(left) : null, right ? rankOf(right) : null); }
    catch (error) { if (!(error instanceof RangeError)) throw error; }
  }
  if (rank === undefined) {
    const ordered = [...siblings];
    ordered.splice(at, 0, project);
    ops.push(...spacedRankOps(ordered));
    // Even a move that coincidentally preserves the key needs a new revision for Undo.
    if (!ops.some(op => op.op === "patch_node" && op.target === project.id)) {
      ops.push({ op: "patch_node", target: project.id, fields: { rank: rankOf(project) } });
    }
  } else {
    ops.push({ op: "patch_node", target: project.id, fields: { rank } });
  }
  const observed = [project, ...siblings];
  if (oldParent) observed.push(oldParent);
  if (destination.project) observed.push(destination.project);
  return { ops, expect: expectations(observed) };
}

export async function moveProject(client: PlugClient, graph: Graph, project: GraphNode, parentId: string | null, beforeId: string | null = null): Promise<UndoProjectMove> {
  const changeset = projectMoveChangeset(graph, project, parentId, beforeId);
  const { revision } = await client.rpc("tx.apply", { changeset, idempotency_key: randomId() });
  const patched = new Set<string>();
  const ops: Op[] = [];
  for (const op of [...changeset.ops].reverse()) {
    if (op.op === "link_edge" || op.op === "unlink_edge") {
      ops.push({ ...op, op: op.op === "link_edge" ? "unlink_edge" : "link_edge" });
    } else if (op.op === "patch_node") {
      patched.add(op.target);
      ops.push({ ...op, fields: { rank: rankOf(graph.byId.get(op.target)!) } });
    }
  }
  const expect = changeset.expect!.map(pre => patched.has(pre.target) ? { ...pre, rev: revision } : pre);
  const key = randomId();
  return () => client.rpc("tx.apply", { changeset: { ops, expect }, idempotency_key: key });
}

export function reorderProject(client: PlugClient, graph: Graph, project: GraphNode, direction: MoveDirection) {
  const parentId = parentOf(graph, project)?.id ?? null;
  const siblings = projectSiblings(graph, parentId, project.fields.archived === true);
  const index = siblings.findIndex(n => n.id === project.id);
  if (index < 0 || (direction === "up" ? index === 0 : index === siblings.length - 1)) return;
  return moveProject(client, graph, project, parentId, siblings[index + (direction === "up" ? -1 : 2)]?.id ?? null);
}

export function dropProject(client: PlugClient, graph: Graph, project: GraphNode, target: GraphNode | null, zone: DropZone = "inside") {
  if (target?.id === project.id) throw new Error("Choose another project");
  if (!target || zone === "inside") return moveProject(client, graph, project, target?.id ?? null);
  const parentId = parentOf(graph, target)?.id ?? null;
  const siblings = projectSiblings(graph, parentId, project.fields.archived === true).filter(n => n.id !== project.id);
  const index = siblings.findIndex(n => n.id === target.id);
  if (index < 0) throw new Error("Choose a row in the same archive section");
  return moveProject(client, graph, project, parentId, siblings[index + (zone === "below" ? 1 : 0)]?.id ?? null);
}

export function setProjectArchived(client: PlugClient, project: GraphNode, archived: boolean) {
  return apply(client, [{ op: "patch_node", target: project.id, fields: { archived } }], project);
}

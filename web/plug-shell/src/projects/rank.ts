import type { ChangeSet, GraphNode, Op } from "../api/types";
import { projectFamily } from "../decisions";
import { nameOf, projectLineage, related, type Graph } from "../model";

const compare = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
export const rankOf = (node: GraphNode) => typeof node.fields.rank === "string" ? node.fields.rank : null;

export function compareProjects(a: GraphNode, b: GraphNode) {
  return compare(rankOf(a) ?? "\uffff", rankOf(b) ?? "\uffff")
    || compare(nameOf(a).toLowerCase(), nameOf(b).toLowerCase())
    || compare(a.id, b.id);
}

// For each width, consecutive base-94 integers map to consecutive printable
// strings of that width. Use the shortest width with a point in the open interval.
const radix = 94n;
function encode(value: bigint, width: number) {
  let key = "";
  for (let i = 0; i < width; i++) {
    key = String.fromCharCode(33 + Number(value % radix)) + key;
    value /= radix;
  }
  return key;
}

export function rankBetween(before: string | null, after: string | null): string {
  for (const bound of [before, after]) {
    if (bound !== null && !/^[!-~]{1,64}$/.test(bound)) throw new RangeError("Invalid project rank");
  }
  if (before !== null && after !== null && before >= after) throw new RangeError("Ranks overlap");

  let capacity = 1n, lowerPrefix = 0n, upperPrefix = 0n;
  for (let width = 1; width <= 64; width++) {
    capacity *= radix;
    lowerPrefix = lowerPrefix * radix + BigInt((before?.charCodeAt(width - 1) || 33) - 33);
    upperPrefix = upperPrefix * radix + BigInt((after?.charCodeAt(width - 1) || 33) - 33);
    const first = lowerPrefix + (before !== null && width <= before.length ? 1n : 0n);
    const last = after === null ? capacity - 1n : upperPrefix - (width >= after.length ? 1n : 0n);
    if (first <= last) return encode((first + last) / 2n, width);
  }
  throw new RangeError("No space between these ranks");
}

export function expectations(nodes: GraphNode[]) {
  return [...new Map(nodes.map(n => [n.id, { target: n.id, rev: n.rev }])).values()];
}

export function spacedRankOps(ordered: GraphNode[]): Op[] {
  let width = 2, capacity = radix ** 2n;
  while (capacity < BigInt(ordered.length + 1) * 4n) {
    width++;
    capacity *= radix;
  }
  return ordered.flatMap((node, index) => {
    const rank = encode(capacity * BigInt(index + 1) / BigInt(ordered.length + 1), width);
    return rankOf(node) === rank ? [] : [{ op: "patch_node", target: node.id, fields: { rank } }];
  });
}

export function initializeSiblingRanks(siblings: GraphNode[]): ChangeSet {
  return { ops: spacedRankOps([...siblings].sort(compareProjects)), expect: expectations(siblings) };
}

export function projectDepth(graph: Graph, projectId: string) {
  return projectLineage(graph, graph.byId.get(projectId)).length - 1;
}

export function subtreeHeight(graph: Graph, projectId: string) {
  let height = 0;
  const stack = [{ id: projectId, depth: 0 }];
  const seen = new Set<string>();
  while (stack.length) {
    const { id, depth } = stack.pop()!;
    if (seen.has(id)) return Infinity;
    seen.add(id);
    height = Math.max(height, depth);
    for (const edge of graph.incoming.get(id) ?? []) {
      if (edge.kind === "parent_project") stack.push({ id: edge.from, depth: depth + 1 });
    }
  }
  return height;
}

export const parentOf = (graph: Graph, node: GraphNode) => related(graph, node, "parent_project")[0];
export const projectPath = (graph: Graph, node: GraphNode) => projectLineage(graph, node).reverse().map(n => nameOf(n)).join(" / ");

export interface MoveDestination {
  project: GraphNode | null;
  path: string;
  disabledReason?: string;
}

export function validMoveDestinations(graph: Graph, project: GraphNode): MoveDestination[] {
  const family = projectFamily(graph, project.id);
  const height = subtreeHeight(graph, project.id);
  const choices = graph.nodes.filter(n => n.node_type === "project").map(node => {
    let disabledReason: string | undefined;
    if (family.has(node.id)) disabledReason = node.id === project.id ? "This project" : "Descendant project";
    else if (node.fields.archived === true) disabledReason = "Archived project";
    else if (projectDepth(graph, node.id) + 1 + height > 8) disabledReason = "Max nesting depth (8)";
    return { project: node, path: projectPath(graph, node), disabledReason };
  }).sort((a, b) => compare(a.path.toLowerCase(), b.path.toLowerCase()) || compare(a.project.id, b.project.id));
  return [{ project: null, path: "Top-level (no parent)", disabledReason: height > 8 ? "Max nesting depth (8)" : undefined }, ...choices];
}

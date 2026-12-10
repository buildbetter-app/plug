import { randomId, type PlugClient } from "../api/plugClient";
import type { Edge, GraphNode, Op, Session } from "../api/types";
import { projectFamily } from "../decisions";
import { linkOp, type Graph } from "../model";
import { setProjectArchived } from "./move";
import { expectations, projectDepth, projectPath, subtreeHeight, type MoveDestination } from "./rank";

export interface ProjectContents {
  project: GraphNode;
  parentId: string | null;
  children: GraphNode[];
  milestones: GraphNode[];
  directTasks: GraphNode[];
  milestoneTasks: Edge[];
  surfaces: GraphNode[];
  threads: string[];
  comments: string[];
  obligations: string[];
}
const ids = (values: string[]) => [...new Set(values)].sort();
const sources = (edges: Edge[], kind: string) => ids(edges.filter(e => e.kind === kind).map(e => e.from));

async function batchEdges(client: PlugClient, nodeIds: string[], direction: "in" | "out", kind: string) {
  const edges: Edge[] = [];
  for (let i = 0; i < nodeIds.length; i += 500) {
    const page = await client.rpc("edge.list_batch", { node_ids: nodeIds.slice(i, i + 500), direction, kind });
    edges.push(...page.edges);
  }
  return edges;
}

export async function readProjectContents(client: PlugClient, graph: Graph, projectId: string): Promise<ProjectContents> {
  const [project, incoming, outgoing] = await Promise.all([
    client.rpc("node.get", { node_id: projectId }),
    client.rpc("edge.list", { node_id: projectId, direction: "in" }),
    client.rpc("edge.list", { node_id: projectId, direction: "out" }),
  ]);
  const members = incoming.edges.filter(e => ["parent_project", "in_project", "surface_scope"].includes(e.kind));
  const nodes = new Map(graph.byId);
  // The active graph may predate an incoming placement. Its node type is immutable.
  const missing = ids(members.map(e => e.from)).filter(id => !nodes.has(id));
  for (let i = 0; i < missing.length; i += 16) {
    const page = await Promise.all(missing.slice(i, i + 16).map(node_id => client.rpc("node.get", { node_id })));
    for (const node of page) nodes.set(node.id, node);
  }
  const ofKind = (kind: string) => sources(members, kind).map(id => nodes.get(id)!);
  const work = ofKind("in_project");
  if (work.some(n => !["milestone", "task"].includes(n.node_type))) throw new Error("This project contains a protected work item. Archive it instead.");
  const milestones = work.filter(n => n.node_type === "milestone");
  const threads = sources(incoming.edges, "discusses");
  const [commentEdges, milestoneTasks] = await Promise.all([
    batchEdges(client, threads, "in", "in_thread"),
    batchEdges(client, milestones.map(n => n.id), "in", "in_milestone"),
  ]);
  const comments = sources(commentEdges, "in_thread");
  const discussionGates = await batchEdges(client, [...threads, ...comments], "out", "_requires");
  const obligations = ids([...outgoing.edges, ...discussionGates].filter(e => e.kind === "_requires").map(e => e.to.value));
  return {
    project, parentId: outgoing.edges.find(e => e.kind === "parent_project")?.to.value ?? null,
    children: ofKind("parent_project"), milestones, directTasks: work.filter(n => n.node_type === "task"),
    surfaces: ofKind("surface_scope"), threads, comments, obligations, milestoneTasks,
  };
}

export function projectContentCounts(c: ProjectContents) {
  return {
    subprojects: c.children.length, milestones: c.milestones.length,
    tasks: ids([...c.directTasks.map(n => n.id), ...c.milestoneTasks.map(e => e.from)]).length,
    surfaces: c.surfaces.length, threads: c.threads.length, comments: c.comments.length, obligations: c.obligations.length,
  };
}

export function deleteBlocker(session: Session, c: ProjectContents, demo: boolean) {
  if (demo && session.actor?.authentication_plugin === "preview") {
    return "Permanent deletion is available in a connected workspace. You can archive this demo project.";
  }
  const actor = session.principal_node;
  if (!actor || actor.node_type !== "human" || actor.fields.active !== true || !["admin", "member"].includes(String(actor.fields.role))) {
    return "Only an active human member or admin can delete a project. You can archive it instead.";
  }
  if (c.obligations.length) return "This project contains decision history. Archive it to keep that history.";
}

export function contentDestinations(graph: Graph, c: ProjectContents): MoveDestination[] {
  const excluded = projectFamily(graph, c.project.id);
  // Newly observed children may not yet be in the workspace snapshot.
  for (const child of c.children) for (const id of projectFamily(graph, child.id)) excluded.add(id);
  const height = Math.max(-1, ...c.children.map(n => subtreeHeight(graph, n.id)));
  const choices = graph.nodes.filter(n => n.node_type === "project" && !excluded.has(n.id) && n.fields.archived !== true)
    .map(node => ({
      project: node, path: projectPath(graph, node),
      disabledReason: height >= 0 && projectDepth(graph, node.id) + 1 + height > 8 ? "Max nesting depth (8)" : undefined,
    })).sort((a, b) => a.path.localeCompare(b.path));
  return [
    { project: null, path: "Top-level (no parent)", disabledReason: c.milestones.length || c.directTasks.length ? "Tasks and milestones need a project" : undefined },
    ...choices,
  ];
}

function signature(c: ProjectContents) {
  return JSON.stringify([
    c.parentId, ...[c.children, c.milestones, c.directTasks, c.surfaces].map(nodes => ids(nodes.map(n => n.id))),
    c.milestoneTasks.map(e => JSON.stringify([e.from, e.to.value])).sort(), c.threads, c.comments, c.obligations,
  ]);
}

type DeleteOp = Op | { op: "delete_node"; target: string };

function placements(c: ProjectContents) {
  return [
    ...c.milestones.map(node => ({ node, kind: "in_project" })),
    ...c.directTasks.map(node => ({ node, kind: "in_project" })),
    ...c.children.map(node => ({ node, kind: "parent_project" })),
    ...c.surfaces.map(node => ({ node, kind: "surface_scope" })),
  ];
}

const MAX_CHANGESET_OPS = 1000;
export function oversizedDelete(c: ProjectContents, destination: string | null) {
  // Each observed placement is unlinked, then relinked for a named destination.
  // The kernel charges one effective op for each cascaded discussion node.
  const members = c.milestones.length + c.directTasks.length + c.children.length + c.surfaces.length;
  const required = members * (destination ? 2 : 1) + 1 + c.threads.length + c.comments.length;
  if (required > MAX_CHANGESET_OPS) {
    return { required, limit: MAX_CHANGESET_OPS, guidance: "This project has too many linked items to move in one step. Move a subproject or milestone first, or archive it instead." };
  }
}

export async function deleteProject(client: PlugClient, graph: Graph, session: Session, reviewed: ProjectContents, to: string | null) {
  const blocker = deleteBlocker(session, reviewed, !!client.demo);
  if (blocker) throw new Error(blocker);
  function checkSize(c: ProjectContents) {
    const size = oversizedDelete(c, to);
    if (size) throw new Error(`${size.guidance} This change requires ${size.required.toLocaleString("en-US")} operations (limit 1,000).`);
  }
  checkSize(reviewed);
  const destination = contentDestinations(graph, reviewed).find(choice => (choice.project?.id ?? null) === to);
  if (!destination || destination.disabledReason) throw new Error(destination?.disabledReason ?? "Choose an available destination");

  const project = reviewed.project;
  const snapshot = signature(reviewed);
  async function checkedContents(rev: number) {
    const current = await readProjectContents(client, graph, project.id);
    const reason = deleteBlocker(session, current, !!client.demo);
    if (reason) throw new Error(reason);
    checkSize(current);
    if (current.project.rev !== rev || signature(current) !== snapshot) {
      throw new Error("Project contents changed. Review the current counts before deleting.");
    }
    return current;
  }
  // Refuse a stale or oversized plan before the first write, then read again
  // once archiving has frozen new incoming placements to the project.
  let current = await checkedContents(project.rev);
  if (current.project.fields.archived !== true) {
    const { revision } = await setProjectArchived(client, current.project, true);
    current = await checkedContents(revision);
  }
  if (current.project.fields.archived !== true) throw new Error("Archive the project before deleting it.");

  const members = placements(current);
  const ops: DeleteOp[] = [];
  for (const { node, kind } of members) {
    ops.push(linkOp(node.id, kind, project.id, true));
    if (to) ops.push(linkOp(node.id, kind, to));
  }
  // Indirect tasks follow their milestone. Every explicit task placement moves
  // alongside its milestone in this same commit, followed by one project delete.
  ops.push({ op: "delete_node", target: project.id });
  const observed = [current.project, ...members.map(m => m.node)];
  if (destination.project) observed.push(destination.project);
  // The shell's shared Op union predates delete_node. Use the RPC's open
  // overload with the locally typed operation list.
  await client.rpc<string>("tx.apply", {
    changeset: { ops, expect: expectations(observed) }, idempotency_key: randomId(),
  });
  return reviewed.parentId ? "#/project/" + encodeURIComponent(reviewed.parentId) : "#/work/board";
}

import type {
  ChangeSet,
  CommittedEntry,
  Edge,
  Fields,
  FieldSchema,
  ObjectSchema,
  GraphNode,
  Lease,
  Ontology,
  Op,
  Spec,
  Transition,
  TypeDef,
  ViewKind,
} from "./api/types";
import { randomId, type PlugClient } from "./api/plugClient";

export const states = ["open", "in_progress", "in_review", "blocked", "done"];
export const viewNames: Record<ViewKind, string> = {
  board: "Board",
  table: "List",
  detail: "Details",
  form: "New item",
  timeline: "Releases & Milestones",
  approval_inbox: "Decisions",
  rail_plan_review: "Ontology review",
};
export const humanize = (s: string) =>
  s.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());
export const typeLabel = (ontology: Ontology | undefined, key: string) =>
  ontology?.node_types[key]?.display_name || humanize(key);
export const field = (node: GraphNode | undefined, key: string) =>
  String(node?.fields[key] ?? "");
export const nameOf = (node?: GraphNode) =>
  node
    ? String(
        node.fields.title ??
          node.fields.name ??
          node.fields.version ??
          node.fields.summary ??
          node.fields.policy_key ??
          node.id,
      )
    : "Unknown";
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/i;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/**
 * The short, human-facing ID for a node. Readable IDs such as `bb-task-94`
 * render in full; only opaque machine IDs (raw ULIDs, UUIDs) are shortened.
 */
export const ticket = (node: GraphNode | string) => {
  const id = typeof node === "string" ? node : node.id;
  return ULID.test(id) || UUID.test(id) ? id.slice(0, 8) : id;
};
/** States that end a task's lifecycle even if the ontology doesn't flag them. */
export const TERMINAL_STATES = new Set(["done", "cancelled", "canceled", "completed"]);
function statefulConfig(type: TypeDef | undefined): Fields | undefined {
  const config = type?.compose?.find((t) => t.trait === "std.stateful")?.config;
  const machines = config?.machines as Record<string, Fields> | undefined;
  return machines
    ? Object.values(machines).find((m) => (m.field ?? "state") === "state")
    : config;
}
/** Ordered states declared by a type's state machine (or the default set). */
export function stateList(type: TypeDef | undefined): string[] {
  const machine = statefulConfig(type);
  const declared = machine?.states;
  if (declared && typeof declared === "object" && !Array.isArray(declared)) {
    const keys = Object.keys(declared);
    if (keys.length) {
      const order = machine?.order ?? type?.compose?.find(t => t.trait === "std.stateful")?.config.order;
      return Array.isArray(order)
        ? [...new Set([...order.filter((key): key is string => keys.includes(key)), ...keys])]
        : keys;
    }
  }
  return states;
}
export function initialState(type: TypeDef | undefined) {
  return String(statefulConfig(type)?.initial ?? stateList(type)[0]);
}

export function flatten(schema: ObjectSchema): ObjectSchema {
  const parts = (schema.allOf ?? []).map(flatten);
  return {
    properties: Object.assign(
      {},
      ...parts.map((p) => p.properties),
      schema.properties,
    ),
    required: [
      ...new Set([
        ...parts.flatMap((p) => p.required ?? []),
        ...(schema.required ?? []),
      ]),
    ],
  };
}

export function fieldOptions(schema?: FieldSchema) {
  if (schema?.oneOf) return schema.oneOf.map(o => ({
    value: o.const ?? o.value, label: o.title ?? String(o.const ?? o.value), deprecated: !!o.deprecated,
  }));
  return schema?.enum?.map(value => ({ value, label: String(value), deprecated: false }));
}

export function kindName(type: TypeDef | undefined, value: string) {
  return fieldOptions(flatten(type?.fields_schema ?? {}).properties?.kind)
    ?.find(o => o.value === value)?.label ?? (value || type?.display_name || "Task");
}

export function isTerminalState(type: TypeDef | undefined, state: string) {
  const declared = statefulConfig(type)?.states as Record<string, { terminal?: boolean }> | undefined;
  return TERMINAL_STATES.has(state) || declared?.[state]?.terminal === true;
}

export function isTerminal(graph: Graph, node: GraphNode | undefined, state = field(node, "state")) {
  return isTerminalState(node && graph.ontology.node_types[node.node_type], state);
}
/** Compact relative time: "just now", "5m ago", "3h ago", "2d ago", or a date. */
export function relTime(ms: number | undefined, now = Date.now()) {
  if (!ms || !Number.isFinite(ms)) return "";
  const s = Math.round((now - ms) / 1000);
  if (s < 45) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return m + "m ago";
  const h = Math.round(m / 60);
  if (h < 24) return h + "h ago";
  const d = Math.round(h / 24);
  if (d < 14) return d + "d ago";
  return new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
/** Last activity on a node, best effort. */
export const touchedAt = (node: GraphNode | undefined) =>
  node?.updated_at_ms ?? node?.created_at_ms ?? 0;
/**
 * Resolve an actor ID (e.g. a comment's created_by) to a principal node, by
 * node ID first, then by handle / actor_id fields on humans and agents.
 */
export function principalFor(graph: Graph, actorId: string | undefined) {
  if (!actorId) return undefined;
  const direct = graph.byId.get(actorId) ?? (actorId.startsWith("node:") ? graph.byId.get(actorId.slice(5)) : undefined);
  if (direct?.node_type === "agent" || direct?.node_type === "human") return direct;
  return graph.nodes.find(
    (n) =>
      (n.node_type === "human" || n.node_type === "agent") &&
      [n.fields.handle, n.fields.actor_id, n.fields.principal_id, n.fields.paseo_agent_id].includes(actorId),
  );
}
export const authorName = (graph: Graph, actorId: string | undefined) => {
  const node = principalFor(graph, actorId);
  return node ? nameOf(node) : actorId || "Unknown";
};
export function indexedAliases(graph: Graph, node: GraphNode): [string, string][] {
  const indexes = graph.ontology.node_types[node.node_type]?.indexes ?? [];
  const out: [string, string][] = [];
  const seen = new Set<string>();
  for (const idx of indexes) {
    if (!idx.unique || idx.keys.length !== 1) continue;
    const key = idx.keys[0];
    if (!key.startsWith("fields.")) continue;
    const fieldName = key.slice("fields.".length);
    if (seen.has(fieldName)) continue;
    seen.add(fieldName);
    const val = node.fields[fieldName];
    if (typeof val === "string" && val.length > 0) {
      out.push([fieldName, val]);
    }
  }
  return out;
}
/** Placement relations traversed when browsing project activity. */
export const projectPlacementEdges = ["in_thread", "discusses", "attached_to", "in_milestone", "in_project", "parent_project"] as const;

export interface Graph {
  nodes: GraphNode[];
  byId: Map<string, GraphNode>;
  edges: Edge[];
  outgoing: Map<string, Edge[]>;
  incoming: Map<string, Edge[]>;
  leases: Map<string, Lease>;
  ontology: Ontology;
}
export function graphOf(
  nodes: GraphNode[],
  edges: Edge[],
  leases: Lease[],
  ontology: Ontology,
): Graph {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const outgoing = new Map<string, Edge[]>(),
    incoming = new Map<string, Edge[]>();
  for (const edge of edges) {
    if (!outgoing.has(edge.from)) outgoing.set(edge.from, []);
    outgoing.get(edge.from)!.push(edge);
    if (edge.to.kind !== "local") continue;
    if (!incoming.has(edge.to.value)) incoming.set(edge.to.value, []);
    incoming.get(edge.to.value)!.push(edge);
  }
  return {
    nodes,
    byId,
    edges,
    outgoing,
    incoming,
    leases: new Map(leases.map((l) => [l.node_id, l])),
    ontology,
  };
}
export function related(
  graph: Graph,
  node: GraphNode,
  kind: string,
  direction: "in" | "out" = "out",
) {
  const edges =
    (direction === "in" ? graph.incoming : graph.outgoing).get(node.id) ?? [];
  return edges
    .filter((e) => e.kind === kind && e.to.kind === "local")
    .map((e) => graph.byId.get(direction === "in" ? e.from : e.to.value))
    .filter((n): n is GraphNode => !!n);
}
/** Work may be placed directly in a project or solely through a milestone. */
export function projectsFor(graph: Graph, node: GraphNode) {
  if (node.node_type === "project") return [node];
  const direct = related(graph, node, "in_project");
  if (direct.length || node.node_type !== "task") return direct;
  return related(graph, node, "in_milestone").flatMap(m => related(graph, m, "in_project"));
}

export function projectLineage(graph: Graph, project?: GraphNode) {
  const chain: GraphNode[] = [];
  const seen = new Set<string>();
  while (project && !seen.has(project.id)) {
    seen.add(project.id);
    chain.push(project);
    project = related(graph, project, "parent_project")[0];
  }
  return chain;
}

export function projectManager(graph: Graph, project?: GraphNode) {
  for (const owner of projectLineage(graph, project)) {
    const agent = related(graph, owner, "agent_manager")[0];
    if (agent) return { agent, owner };
  }
}

export function milestoneProgress(graph: Graph, milestone: GraphNode) {
  const counts = new Map<string, number>();
  let total = 0;
  for (const task of related(graph, milestone, "in_milestone", "in")) {
    const state = field(task, "state") || "open";
    if (task.node_type !== "task" || ["cancelled", "canceled"].includes(state)) continue;
    counts.set(state, (counts.get(state) ?? 0) + 1);
    total++;
  }
  const order = ["done", "in_review", "in_progress", "open", "blocked", "deferred"];
  const segments = [...new Set([...order, ...counts.keys()])]
    .filter(state => counts.has(state)).map(state => ({ state, count: counts.get(state)! }));
  return { total, done: counts.get("done") ?? 0, segments };
}

export function transitions(type: TypeDef | undefined, state: string) {
  const machine = statefulConfig(type);
  return ((machine?.transitions ?? []) as Transition[]).filter((t) =>
    t.from?.length ? t.from.includes(state) : t.to !== state,
  );
}
export function specOf(surface: GraphNode) {
  return surface.fields.spec as Spec | undefined;
}
export function surfaceTitle(surface: GraphNode) {
  const spec = specOf(surface);
  return (
    field(surface, "name") ||
    (spec && viewNames[spec.kind] ? viewNames[spec.kind] : "Bundle") +
      " · " +
      surface.id.slice(-6)
  );
}
export const linkOp = (
  from: string,
  kind: string,
  id: string,
  remove = false,
): Op => ({
  op: remove ? "unlink_edge" : "link_edge",
  from,
  kind,
  to: { kind: "local", value: id },
});
export const apply = (client: PlugClient, ops: Op[], node?: GraphNode) => {
  const changeset: ChangeSet = {
    ops,
    expect: node ? [{ target: node.id, rev: node.rev }] : [],
  };
  return client.rpc("tx.apply", {
    changeset,
    idempotency_key: randomId(),
  });
};
export const LAZY_NODE_TYPES = new Set(["comment", "thread"]);

const edgeKey = (e: Edge) => `${e.from}\0${e.kind}\0${e.to.kind}\0${e.to.value}`;

export function applyCommits(
  graph: Graph,
  entries: CommittedEntry[],
  leases: Lease[],
): Graph {
  if (!entries.length) {
    return { ...graph, leases: new Map(leases.map((lease) => [lease.node_id, lease])) };
  }
  const byId = new Map(graph.byId);
  const byEdge = new Map(graph.edges.map((e) => [edgeKey(e), e]));
  for (const entry of entries) {
    for (const diff of entry.node_diffs) {
      if (diff.after == null) {
        byId.delete(diff.node_id);
      } else if (!LAZY_NODE_TYPES.has(diff.after.node_type)) {
        byId.set(diff.node_id, diff.after);
      }
    }
    for (const diff of entry.edge_diffs) {
      if (diff.before) byEdge.delete(edgeKey(diff.before));
      if (diff.after && byId.has(diff.after.from)) {
        byEdge.set(edgeKey(diff.after), diff.after);
      }
    }
  }
  return graphOf(
    Array.from(byId.values()),
    Array.from(byEdge.values()),
    leases,
    graph.ontology,
  );
}

export async function* nodePages(
  client: PlugClient,
  active: () => boolean,
  nodeType?: string,
  limit = 2000,
): AsyncGenerator<GraphNode[]> {
  let cursor: unknown;
  const seen = new Set<string>();
  do {
    if (!active()) throw new Error("Space closed");
    const page = await client.rpc("node.query", {
      ...(nodeType ? { node_type: nodeType } : {}),
      limit,
      ...(cursor == null ? {} : { cursor }),
    });
    yield page.nodes;
    cursor = page.next_cursor;
    if (cursor != null && seen.has(JSON.stringify(cursor)))
      throw new Error("Server returned a repeated query cursor");
    if (cursor != null) seen.add(JSON.stringify(cursor));
  } while (cursor != null);
}

async function queryTypePages(client: PlugClient, active: () => boolean, nodeType?: string) {
  const nodes: GraphNode[] = [];
  for await (const page of nodePages(client, active, nodeType)) nodes.push(...page);
  return nodes;
}

export async function loadGraph(
  client: PlugClient,
  active: () => boolean = () => true,
) {
  const [ontology, { leases }] = await Promise.all([
    client.rpc("space.ontology", {}),
    client.rpc("lease.list", {}),
  ]);
  const declaredTypes = Object.keys(ontology.node_types ?? {});
  let nodes: GraphNode[];
  if (!client.demo && declaredTypes.length > 0) {
    const eagerTypes = declaredTypes.filter((t) => !LAZY_NODE_TYPES.has(t));
    const batches = await Promise.all(
      eagerTypes.map((ty) => queryTypePages(client, active, ty)),
    );
    nodes = batches.flat();
  } else {
    nodes = await queryTypePages(client, active);
  }
  const edges: Edge[] = [];
  if (nodes.length > 0) {
    const batchSize = 1000;
    const chunks: string[][] = [];
    for (let i = 0; i < nodes.length; i += batchSize) {
      chunks.push(nodes.slice(i, i + batchSize).map((n) => n.id));
    }
    try {
      const results = await Promise.all(
        chunks.map(async (node_ids) => {
          if (!active()) throw new Error("Space closed");
          return (
            await client.rpc("edge.list_batch", {
              node_ids,
              direction: "out",
            })
          ).edges;
        }),
      );
      for (const batch of results) edges.push(...batch);
    } catch (err) {
      const code =
        err && typeof err === "object" && "code" in err
          ? String((err as { code?: unknown }).code)
          : "";
      const message = err instanceof Error ? err.message : String(err);
      if (code !== "not_found" && !message.includes("unknown RPC method")) {
        throw err;
      }
      let index = 0;
      async function readEdges() {
        while (active() && index < nodes.length) {
          const node = nodes[index++];
          edges.push(
            ...(
              await client.rpc("edge.list", {
                node_id: node.id,
                direction: "out",
              })
            ).edges,
          );
        }
      }
      await Promise.all(
        Array.from({ length: Math.min(8, nodes.length) }, readEdges),
      );
    }
  }
  return graphOf(nodes, edges, leases, ontology);
}

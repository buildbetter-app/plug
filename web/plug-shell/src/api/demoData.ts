import type { Edge, Fields, GraphNode, Ontology, TypeDef } from "./types";
import { states } from "../model";
const text = { type: "string" };
const type = (
  name: string,
  properties: TypeDef["fields_schema"]["properties"],
  required: string[] = [],
): TypeDef => ({ display_name: name, fields_schema: { properties, required } });
export function seed() {
  const nodes: GraphNode[] = [],
    edges: Edge[] = [];
  const add = (id: string, node_type: string, fields: Fields) => {
    nodes.push({
      id,
      node_type,
      fields,
      rev: 1,
      created_by: "nikhil",
      created_at_ms: Date.now(),
    });
  };
  const link = (from: string, kind: string, id: string, props: Fields = {}) =>
    edges.push({ from, kind, to: { kind: "local", value: id }, props });
  const projects = [
    ["runtime", "Runtime", "Runtime services and graph primitives"],
    [
      "surfaces",
      "Web surfaces",
      "Interactive tools for the engineering workspace",
    ],
    ["identity", "Identity", "Authentication, principals, and permissions"],
  ];
  for (const [id, name, description] of projects)
    add(id, "project", { key: id, name, description });
  link("identity", "parent_project", "runtime");
  add("nikhil", "human", {
    name: "Nikhil",
    role: "admin",
    handle: "nikhil",
    active: true,
  });
  add("mira", "human", {
    name: "Mira",
    role: "member",
    handle: "mira",
    active: true,
  });
  add("astra", "agent", { name: "Astra", role: "worker", active: true });
  add("cody", "agent", { name: "Cody", role: "reviewer", active: true });
  for (const [id] of projects) {
    link(id, "human_manager", "nikhil");
    link(id, "agent_manager", "astra");
  }
  add("m3", "milestone", { name: "Layer 3", state: "active", key: "L3" });
  link("m3", "in_project", "surfaces");
  add("beta", "milestone", {
    name: "Public beta",
    state: "planned",
    key: "BETA",
  });
  const issues = [
    [
      "Define the workspace navigation model",
      "open",
      "surfaces",
      "decision",
      "1",
      "mira",
    ],
    ["Index graph edges by target", "open", "runtime", "task", "2", "astra"],
    [
      "Review principal activity flags",
      "open",
      "identity",
      "issue",
      "3",
      "nikhil",
    ],
    [
      "Build the interactive board renderer",
      "in_progress",
      "surfaces",
      "task",
      "1",
      "astra",
    ],
    [
      "Stream commit events to connected clients",
      "in_progress",
      "runtime",
      "task",
      "2",
      "mira",
    ],
    [
      "Polish keyboard navigation",
      "in_progress",
      "surfaces",
      "chore",
      "3",
      "cody",
    ],
    [
      "Verify session cookie boundaries",
      "in_review",
      "identity",
      "bug",
      "0",
      "nikhil",
    ],
    [
      "Validate the promotion timeline",
      "in_review",
      "surfaces",
      "issue",
      "2",
      "cody",
    ],
    [
      "Register staging passkey credentials",
      "blocked",
      "identity",
      "issue",
      "1",
      "nikhil",
    ],
    ["Land the space wire contract", "done", "runtime", "task", "2", "mira"],
    ["Publish the schema registry", "done", "runtime", "task", "4", "astra"],
  ];
  issues.forEach(([title, state, p, kind, priority, owner], i) => {
    const id = "issue-" + (142 + i);
    add(id, "task", {
      legacy_id: "PLG-" + (142 + i),
      title,
      kind,
      priority: Number(priority),
      labels: [],
      state,
      description:
        i === 0
          ? "Group surfaces by project and keep the most recent view one keystroke away."
          : "",
    });
    link(id, "owned_by", owner);
    link(id, "in_project", p);
    if (i % 3 !== 2) link(id, "in_milestone", "m3");
  });
  add("stage", "release", {
    version: "v2.0.0-rc.1",
    environment: "staging",
    git_sha: "f5533c9814e5fa4fa884d1f0a7471da38d756d87",
    state: "live",
  });
  add("prod", "release", {
    version: "v2.0.0",
    environment: "production",
    git_sha: "f5533c9814e5fa4fa884d1f0a7471da38d756d87",
    state: "draft",
  });
  link("prod", "promoted_from", "stage");
  link("issue-151", "shipped_in", "stage");
  add("go", "_obligation", {
    policy_key: "prod_release_go",
    status: "pending",
    epoch: 1,
    target_node_id: "prod",
    sealed_digest: "c".repeat(64),
  });
  link("prod", "_requires", "go");
  add("security", "_obligation", {
    policy_key: "security_signoff",
    status: "pending",
    epoch: 2,
    target_node_id: "issue-148",
    sealed_digest: "1".repeat(64),
  });
  add("thread-1", "thread", { status: "open", title: "Navigation" });
  link("thread-1", "discusses", "issue-142");
  add("comment-1", "comment", {
    body: "Keep the board and list selection in sync.",
    thread_id: "thread-1",
  });
  link("comment-1", "in_thread", "thread-1");
  add("surface-triage", "_surface", {
    surface_kind: "declarative",
    spec: {
      kind: "table",
      node_type: "task",
      fields: ["close_reason"],
      actions: [],
    },
  });
  const task = type(
    "Task",
    {
      title: text,
      kind: {
        enum: ["task", "issue", "bug", "decision", "epic", "spike", "chore"],
        default: "task",
      },
      priority: { type: "integer", minimum: 0, maximum: 4, default: 2 },
      labels: { type: "array", items: text, default: [] },
      description: text,
    },
    ["title", "kind", "priority", "labels"],
  );
  task.compose = [
    {
      trait: "std.stateful",
      config: {
        initial: "open",
        states: Object.fromEntries(states.map((s) => [s, {}])),
        transitions: [
          ["open", "start", "in_progress"],
          ["in_progress", "submit_review", "in_review"],
          ["in_review", "complete", "done"],
          ["blocked", "start", "in_progress"],
          ["in_progress", "block", "blocked"],
          ["in_review", "revise", "in_progress"],
        ].map(([from, action, to]) => ({ from: [from], action, to })),
      },
    },
    { trait: "std.rich_text", config: { fields: ["description"] } },
    { trait: "std.claimable", config: {} },
    { trait: "std.commentable", config: {} },
    { trait: "std.attachable", config: {} },
  ];
  const ontology: Ontology = {
    format: "plug.ontology/2",
    version: 1,
    node_types: {
      task,
      project: type("Project", { name: text, key: text }),
      milestone: type("Milestone", { name: text }),
      release: type("Release", {
        version: text,
        git_sha: text,
        environment: { enum: ["staging", "production"] },
      }),
      human: type("Human", { name: text }),
      agent: type("Agent", { name: text }),
      _obligation: type("Obligation", {}),
      _surface: type("Surface", {}),
    },
    plugins: {
      "std.obligations": {
        policies: {
          prod_release_go: { require_human_presence: true },
          security_signoff: { require_human_presence: true },
        },
      },
    },
  };
  return { nodes, edges, ontology };
}

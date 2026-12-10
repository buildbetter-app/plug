import shellManifest from "../default-shell.json";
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
  const now = Date.now();
  const add = (
    id: string,
    node_type: string,
    fields: Fields,
    meta: Partial<Pick<GraphNode, "created_by" | "created_at_ms" | "updated_at_ms">> = {},
  ) => {
    nodes.push({
      id,
      node_type,
      fields,
      rev: 1,
      created_by: "nikhil",
      created_at_ms: now,
      ...meta,
    });
  };
  const ago = (minutes: number) => now - minutes * 60_000;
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
    add(
      id,
      "task",
      {
        title,
        kind,
        priority: Number(priority),
        labels: [],
        state,
        description:
          i === 0
            ? "Group surfaces by project and keep the most recent view one keystroke away."
            : "",
      },
      { created_at_ms: ago(60 * 24 * 3 + i * 7), updated_at_ms: ago(30 + i * 45) },
    );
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
  add("thread-1", "thread", { status: "open", title: "Navigation" }, { created_at_ms: ago(300) });
  link("thread-1", "discusses", "issue-142");
  add(
    "comment-1",
    "comment",
    { body: "Keep the board and list selection in sync.", thread_id: "thread-1" },
    { created_by: "mira", created_at_ms: ago(280) },
  );
  link("comment-1", "in_thread", "thread-1");

  // A structured decision an agent is blocked on.
  add(
    "issue-153",
    "task",
    {
      title: "GATE: Choose Redis stream mitigation",
      kind: "decision",
      priority: 0,
      labels: [],
      state: "in_progress",
      description: [
        "Redis memory on `events-prod` is at **81%** and climbing ~2% a day.",
        "",
        "### What's happening",
        "- The `commit-events` stream is never trimmed; 6 weeks of entries are resident.",
        "- Consumers only read the last 24h.",
        "",
        "### Options",
        "1. **One-time XTRIM** to 7 days — frees ~300 MB now, no deploy.",
        "2. **Scale the cluster** to the next tier — +$180/mo, no code change.",
        "3. **Wait** for the MAXLEN fix in the next release (~5 days).",
      ].join("\n"),
    },
    { created_at_ms: ago(60 * 26), updated_at_ms: ago(12) },
  );
  link("issue-153", "owned_by", "astra");
  link("issue-153", "in_project", "runtime");
  link("issue-153", "in_milestone", "m3");
  link("issue-153", "blocks", "issue-143");
  link("issue-153", "blocks", "issue-146");
  add(
    "redis",
    "_obligation",
    {
      policy_key: "human_decision",
      status: "pending",
      epoch: 1,
      target_node_id: "issue-153",
      sealed_digest: "7".repeat(64),
      prompt: "Redis is at 81%. Which mitigation should I run before the weekend?",
      response_schema: {
        type: "object",
        properties: {
          action: {
            type: "string",
            title: "Mitigation",
            enum: ["xtrim", "scale", "wait"],
            default: "xtrim",
            "x-options": [
              {
                value: "xtrim",
                label: "One-time XTRIM",
                description: "Trim to 7 days now. Frees ~300 MB, no deploy.",
                recommended: true,
              },
              {
                value: "scale",
                label: "Scale cluster",
                description: "Next tier, +$180/mo. No code change.",
              },
              { value: "wait", label: "Wait for code fix", description: "MAXLEN lands in ~5 days." },
            ],
          },
          notify: {
            type: "array",
            title: "Notify",
            items: { type: "string", enum: ["ops", "eng", "exec"] },
            uniqueItems: true,
          },
        },
        required: ["action"],
      },
    },
    { created_by: "astra", created_at_ms: ago(40) },
  );
  link("issue-153", "_requires", "redis");
  add("thread-2", "thread", { status: "open", title: "Mitigation" }, { created_by: "astra", created_at_ms: ago(90) });
  link("thread-2", "discusses", "issue-153");
  [
    ["c-2a", "astra", 85, "Memory graph attached. Growth is linear since the stream was added on Oct 28."],
    ["c-2b", "mira", 50, "XTRIM is safe — consumers never read past 24h. I checked the lag metrics."],
    ["c-2c", "astra", 14, "Holding the deploy until you pick. **XTRIM** is ready to run as soon as you confirm."],
  ].forEach(([id, who, mins, body]) => {
    add(id as string, "comment", { body, thread_id: "thread-2" }, {
      created_by: who as string,
      created_at_ms: ago(mins as number),
    });
    link(id as string, "in_thread", "thread-2");
  });

  // A legacy yes/no gate that is really a multiple-choice question.
  add(
    "issue-154",
    "task",
    {
      title: "GATE: Ship navigation v2 now or wait for the beta?",
      kind: "decision",
      priority: 1,
      labels: [],
      state: "open",
      description: "Navigation v2 is behind a flag and passes QA. Shipping now gives two weeks of feedback before the beta.",
    },
    { created_at_ms: ago(60 * 30), updated_at_ms: ago(95) },
  );
  link("issue-154", "owned_by", "cody");
  link("issue-154", "in_project", "surfaces");
  add(
    "nav-ship",
    "_obligation",
    {
      policy_key: "ship_go",
      status: "pending",
      epoch: 1,
      target_node_id: "issue-154",
      sealed_digest: "a".repeat(64),
    },
    { created_by: "cody", created_at_ms: ago(95) },
  );

  // Still pending, but the work it guards is already done.
  add(
    "wire-gate",
    "_obligation",
    {
      policy_key: "ship_go",
      status: "pending",
      epoch: 1,
      target_node_id: "issue-151",
      sealed_digest: "b".repeat(64),
      prompt: "OK to land the wire contract?",
    },
    { created_by: "mira", created_at_ms: ago(60 * 50) },
  );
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
      project: { ...type("Project", { name: text, key: text, description: text, status_note: text }), compose: [{ trait: "std.commentable", config: {} }] },
      comment: { ...type("Comment", { body: text }), compose: [{ trait: "std.attachable", config: {} }] },
      milestone: type("Milestone", { name: text }),
      release: type("Release", {
        version: text,
        git_sha: text,
        environment: { enum: ["staging", "production"] },
      }),
      human: { ...type("Human", { name: text }), compose: [{ trait: "std.principal", config: {} }] },
      agent: { ...type("Agent", { name: text }), compose: [{ trait: "std.principal", config: {} }] },
      _obligation: type("Obligation", {}),
      _surface: type("Surface", {}),
    },
    edge_types: {
      in_project: { from_types: ["task", "milestone"], to_types: ["project"], max_out: 1, on_delete_to: "restrict" },
      in_milestone: { from_types: ["task"], to_types: ["milestone"], max_out: 1 },
      blocks: { from_types: ["task"], to_types: ["task"], acyclic: true },
      owned_by: { from_types: ["task", "release"], to_traits: ["std.principal"], max_out: 1 },
      agent_manager: { from_types: ["project"], to_types: ["agent"], max_out: 1 },
    },
    plugins: {
      "plug.shell": structuredClone(shellManifest),
      "plug.subscriptions": { anchor_edges: ["in_thread", "discusses", "in_milestone", "in_project", "parent_project"] },
      "std.obligations": {
        requirements: [{ mode: "must_be_satisfied", policy_key: "human_decision", node_types: ["task"], applies_when: 'node.fields.kind == "decision"' }],
        policies: {
          prod_release_go: { require_human_presence: true },
          security_signoff: { require_human_presence: true },
          human_decision: { require_human_presence: false, dismiss_reasons: ["proceeded_without_answer", "no_longer_needed", "superseded", "duplicate"] },
          ship_go: { require_human_presence: false },
        },
      },
    },
  };
  return { nodes, edges, ontology };
}

import { projectsFor } from "./model";
import type {
  Edge,
  Fields,
  FieldSchema,
  GraphNode,
  ObjectSchema,
  OptionMeta,
  Session,
} from "./api/types";
import { PlugError } from "./api/plugClient";
import {
  field,
  humanize,
  isTerminal,
  nameOf,
  related,
  ticket,
  touchedAt,
  type Graph,
} from "./model";

/* ------------------------------------------------------------------ */
/* Response schemas                                                    */
/* ------------------------------------------------------------------ */

export interface ChoiceOption {
  value: unknown;
  key: string;
  label: string;
  description?: string;
  recommended?: boolean;
}

export function primaryType(schema?: FieldSchema): string | undefined {
  if (!schema?.type) return undefined;
  return Array.isArray(schema.type)
    ? schema.type.find((t) => t !== "null")
    : schema.type;
}

export function extractOptions(schema: FieldSchema): ChoiceOption[] {
  const metaList: OptionMeta[] =
    schema["x-options"] ?? schema.oneOf ?? schema.anyOf ?? [];
  const metaByKey = new Map<string, OptionMeta>();
  for (const m of metaList) {
    const val = m.const !== undefined ? m.const : m.value;
    if (val !== undefined) metaByKey.set(String(val), m);
  }
  const option = (val: unknown, m?: OptionMeta): ChoiceOption => ({
    value: val,
    key: String(val),
    label: m?.label ?? m?.title ?? humanize(String(val)),
    description: m?.description,
    recommended: m?.recommended,
  });
  if (schema.enum?.length)
    return schema.enum.map((val) => option(val, metaByKey.get(String(val))));
  return metaList
    .filter((m) => m.const !== undefined || m.value !== undefined)
    .map((m) => option(m.const !== undefined ? m.const : m.value, m));
}

export function isMultiChoice(schema: FieldSchema): boolean {
  return (
    primaryType(schema) === "array" &&
    !!schema.items &&
    extractOptions(schema.items).length > 0
  );
}

export const isSingleChoice = (schema: FieldSchema) =>
  !isMultiChoice(schema) && extractOptions(schema).length > 0;

/** The obligation's structured response schema, if it declares one. */
export function responseSchema(
  n: GraphNode,
  policy?: Fields,
): ObjectSchema | undefined {
  const raw =
    (n.fields.response_schema as ObjectSchema | undefined) ??
    (policy?.response_schema as ObjectSchema | undefined);
  return raw && typeof raw === "object" && raw.properties
    ? raw
    : undefined;
}

/**
 * The starting draft for a structured decision.
 *
 * SAFETY: `schema.default` is deliberately ignored. An agent's preferred answer
 * must never look like the human's answer, so every choice starts unselected
 * and needs an explicit tap. Recommended options are shown as badges only.
 */
export function initialDraft(schema: ObjectSchema): Fields {
  const draft: Fields = {};
  for (const [k, s] of Object.entries(schema.properties ?? {}))
    if (isMultiChoice(s)) draft[k] = [];
  return draft;
}

export function buildResponsePayload(
  schema: ObjectSchema,
  draft: Fields,
): { payload: Fields; missing: string[] } {
  const payload: Fields = {};
  const required = new Set(schema.required ?? []);
  const missing: string[] = [];
  for (const [k, s] of Object.entries(schema.properties ?? {})) {
    const raw = draft[k];
    const label = s.title ?? humanize(k);
    const t = primaryType(s);
    if (isMultiChoice(s)) {
      const arr = Array.isArray(raw) ? raw : [];
      if (arr.length > 0) payload[k] = arr;
      else if (required.has(k) || (s.minItems ?? 0) > 0) missing.push(label);
      if (s.minItems && arr.length > 0 && arr.length < s.minItems)
        missing.push(`${label} (select at least ${s.minItems})`);
    } else if (t === "boolean") {
      if (typeof raw === "boolean") payload[k] = raw;
      else if (required.has(k)) missing.push(label);
    } else if (t === "integer" || t === "number") {
      if (raw !== undefined && raw !== "" && raw !== null) {
        const num = Number(raw);
        if (Number.isNaN(num)) missing.push(`${label} (must be a number)`);
        else payload[k] = num;
      } else if (required.has(k)) missing.push(label);
    } else {
      const empty =
        raw === undefined ||
        raw === null ||
        (typeof raw === "string" && raw.trim() === "");
      if (!empty) payload[k] = typeof raw === "string" ? raw.trim() : raw;
      else if (required.has(k)) missing.push(label);
    }
  }
  return { payload, missing };
}

function labelFor(s: FieldSchema | undefined, value: unknown): string {
  if (!s) return String(value);
  const opts = extractOptions(isMultiChoice(s) && s.items ? s.items : s);
  return opts.find((o) => o.key === String(value))?.label ?? String(value);
}

/**
 * The human-readable outcome of a structured draft, built from the chosen
 * option labels, e.g. "One-time XTRIM" or "One-time XTRIM · Ops, Eng".
 * Empty when no choice field has a selection yet.
 */
export function choiceSummary(schema: ObjectSchema, draft: Fields): string {
  const parts: string[] = [];
  for (const [k, s] of Object.entries(schema.properties ?? {})) {
    const v = draft[k];
    if (isMultiChoice(s)) {
      if (Array.isArray(v) && v.length)
        parts.push(v.map((x) => labelFor(s, x)).join(", "));
    } else if (isSingleChoice(s)) {
      if (typeof v === "string" ? v.trim() : v !== undefined && v !== null)
        parts.push(labelFor(s, v));
    } else if (primaryType(s) === "boolean" && typeof v === "boolean") {
      parts.push((s.title ?? humanize(k)) + ": " + (v ? "Yes" : "No"));
    }
  }
  return parts.join(" · ");
}

/** Render a recorded response for humans, using option labels when known. */
export function formatResponse(response: unknown, schema?: ObjectSchema): string {
  if (!response || typeof response !== "object") return String(response ?? "");
  return Object.entries(response as Fields)
    .map(([k, v]) => {
      const s = schema?.properties?.[k];
      const title = s?.title ?? humanize(k);
      const shown = Array.isArray(v)
        ? v.map((x) => labelFor(s, x)).join(", ")
        : typeof v === "boolean"
          ? v
            ? "Yes"
            : "No"
          : labelFor(s, v);
      return `${title}: ${shown}`;
    })
    .join(" · ");
}

/* ------------------------------------------------------------------ */
/* Subjects                                                            */
/* ------------------------------------------------------------------ */

const GATE_PREFIX = /^\s*\[?\s*(gate|decision|decide)\s*\]?\s*[:\-–—]\s*/i;

/** Split a redundant "GATE:" prefix off a title so the question leads. */
export function stripGate(title: string): { subject: string; gate: boolean } {
  const match = title.match(GATE_PREFIX);
  if (!match) return { subject: title.trim(), gate: false };
  const subject = title.slice(match[0].length).trim();
  return { subject: subject || title.trim(), gate: true };
}

/**
 * Heuristic: does a yes/no (legacy) gate actually ask the person to pick
 * between several options? Used to nudge them to answer via "Ask agent".
 */
export function looksMultiOption(text: string): boolean {
  const t = text.toLowerCase();
  if (/\b(which|choose|pick|select)\b/.test(t)) return true;
  if (/\?/.test(t) && /\b(or|vs\.?|versus)\b/.test(t)) return true;
  if (/(^|\n|\s)(\(?[a-d1-4]\)|option [a-d1-4])\s/i.test(text)) return true;
  return /\b[a-z][\w-]*\s*\/\s*[a-z][\w-]*\s*\/\s*[a-z][\w-]*\b/i.test(text);
}

/* ------------------------------------------------------------------ */
/* Queue                                                               */
/* ------------------------------------------------------------------ */

export interface DecisionItem {
  obligation: GraphNode;
  target?: GraphNode;
  project?: GraphNode;
  subject: string;
  gate: boolean;
  prompt: string;
  priority?: number;
  targetState: string;
  /** The target was already closed (done/cancelled) while still pending. */
  terminal: boolean;
  /** Non-terminal tasks this target blocks. */
  blocking: number;
  updatedAt: number;
  schema?: ObjectSchema;
  policy?: Fields;
  presence: boolean;
  /** The signed-in principal already attested at the current epoch. */
  voted: boolean;
}

export const isPending = (n: GraphNode) =>
  n.node_type === "_obligation" && n.fields.status === "pending";

export function obligationPolicies(graph: Graph) {
  return graph.ontology.plugins?.["std.obligations"]?.policies as
    | Record<string, Fields>
    | undefined;
}

/** The `_attests` votes cast on an obligation, newest epoch first. */
export function votesOn(graph: Graph, obligation: GraphNode): Edge[] {
  return (graph.incoming.get(obligation.id) ?? [])
    .filter((e) => e.kind === "_attests")
    .sort((a, b) => Number(b.props.epoch ?? 0) - Number(a.props.epoch ?? 0));
}

export function myIds(session?: Session) {
  return new Set(
    [session?.principal_node?.id, session?.actor?.id].filter(
      (x): x is string => !!x,
    ),
  );
}

function priorityOf(node?: GraphNode) {
  const raw = node?.fields.priority;
  if (raw === undefined || raw === null || raw === "") return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

export function decisionItem(
  graph: Graph,
  obligation: GraphNode,
  session?: Session,
): DecisionItem {
  const target = graph.byId.get(field(obligation, "target_node_id"));
  const policies = obligationPolicies(graph);
  const policyKey = field(obligation, "policy_key");
  const policy = policies?.[policyKey];
  const prompt = field(obligation, "prompt");
  const { subject, gate } = stripGate(
    target ? nameOf(target) : prompt.split("\n")[0] || humanize(policyKey),
  );
  const mine = myIds(session);
  const epoch = Number(obligation.fields.epoch);
  return {
    obligation,
    target,
    project: target ? related(graph, target, "in_project")[0] : undefined,
    subject,
    gate,
    prompt,
    priority: priorityOf(target),
    targetState: field(target, "state"),
    terminal: !!target && isTerminal(graph, target),
    blocking: target
      ? related(graph, target, "blocks").filter((t) => !isTerminal(graph, t))
          .length
      : 0,
    updatedAt: touchedAt(target) || touchedAt(obligation),
    schema: responseSchema(obligation, policy),
    policy,
    presence: Boolean(
      policy?.require_human_presence ??
        obligation.fields.require_human_presence ??
        ["prod_release_go", "security_signoff"].includes(policyKey),
    ),
    voted: votesOn(graph, obligation).some(
      (e) => mine.has(e.from) && Number(e.props.epoch) === epoch,
    ),
  };
}

const itemCache = new WeakMap<Graph, Map<string, DecisionItem[]>>();
/** All pending obligations as decision items (memoized per graph + session). */
export function decisionItems(graph: Graph, session?: Session): DecisionItem[] {
  const key = [...myIds(session)].join("|");
  let perGraph = itemCache.get(graph);
  if (!perGraph) itemCache.set(graph, (perGraph = new Map()));
  let items = perGraph.get(key);
  if (!items) {
    items = graph.nodes
      .filter(isPending)
      .map((n) => decisionItem(graph, n, session));
    perGraph.set(key, items);
  }
  return items;
}

/** Pending obligations keyed by target node ID. */
const byTargetCache = new WeakMap<Graph, Map<string, GraphNode[]>>();
export function pendingByTarget(graph: Graph): Map<string, GraphNode[]> {
  let map = byTargetCache.get(graph);
  if (!map) {
    map = new Map();
    for (const n of graph.nodes) {
      if (!isPending(n)) continue;
      const t = field(n, "target_node_id");
      map.set(t, [...(map.get(t) ?? []), n]);
    }
    byTargetCache.set(graph, map);
  }
  return map;
}

interface GateRequirement {
  node_types: string[];
  mode: string;
  applies_when?: string;
  policy_key: string;
}

// The shipped requirements use field/literal predicates. Unknown expressions
// stay server-authoritative rather than presenting a false missing-gate claim.
function appliesToNode(node: GraphNode, expression?: string) {
  if (!expression || expression.trim() === "true") return true;
  const match = /^node[.]fields[.](\w+)\s*(==|!=|in)\s*(.+)$/.exec(expression.trim());
  if (!match || !Object.hasOwn(node.fields, match[1])) return false;
  try {
    const raw = match[3];
    const literal = /^'[^'\\]*'$/.test(raw) ? raw.slice(1, -1) : JSON.parse(raw);
    const field = node.fields[match[1]];
    if (match[2] === "in") return Array.isArray(literal) && literal.includes(field);
    return match[2] === "==" ? field === literal : field !== literal;
  } catch { return false; }
}

export function ungatedDecisionTasks(graph: Graph) {
  const requirements = (graph.ontology.plugins?.["std.obligations"]?.requirements ?? []) as GateRequirement[];
  const gates = new Map<string, GraphNode[]>();
  for (const n of graph.nodes) {
    if (n.node_type !== "_obligation" || n.fields.status === "dismissed") continue;
    const key = field(n, "target_node_id");
    const list = gates.get(key) ?? [];
    list.push(n);
    gates.set(key, list);
  }
  return graph.nodes.flatMap(target => {
    if (isTerminal(graph, target)) return [];
    const requirement = requirements.find(r => r.mode === "must_be_satisfied" &&
      r.node_types.includes(target.node_type) && appliesToNode(target, r.applies_when) &&
      !(gates.get(target.id) ?? []).some(g => g.fields.policy_key === r.policy_key && g.fields.status !== "vetoed"));
    return requirement ? [{ target, policyKey: requirement.policy_key }] : [];
  });
}

export function dismissReasons(item: DecisionItem): string[] {
  const reasons = item.policy?.dismiss_reasons;
  return !item.presence && Array.isArray(reasons) ? reasons.filter((r): r is string => typeof r === "string") : [];
}

/** Projects including descendants via parent_project edges. */
export function projectFamily(graph: Graph, root: string): Set<string> {
  const out = new Set([root]);
  const stack = [root];
  while (stack.length) {
    const id = stack.pop()!;
    for (const e of graph.incoming.get(id) ?? [])
      if (e.kind === "parent_project" && !out.has(e.from)) {
        out.add(e.from);
        stack.push(e.from);
      }
  }
  return out;
}

export function inScope(
  graph: Graph,
  item: Pick<DecisionItem, "target">,
  project: string,
  milestone: string,
) {
  if (!project && !milestone) return true;
  const t = item.target;
  if (!t) return false;
  if (project) {
    const family = projectFamily(graph, project);
    if (!projectsFor(graph, t).some((p) => family.has(p.id)))
      return false;
  }
  if (milestone && !related(graph, t, "in_milestone").some((m) => m.id === milestone))
    return false;
  return true;
}

export interface QueueSplit {
  /** Actionable decisions: pending, target still open, not yet voted by me. */
  needsYou: DecisionItem[];
  /** Pending on a closed target, eligible for explicit close-out. */
  closed: DecisionItem[];
  /** Pending, already voted by me at this epoch, waiting on others. */
  waiting: DecisionItem[];
}

export function splitQueue(
  items: DecisionItem[],
  hidden: ReadonlySet<string> = new Set(),
): QueueSplit {
  const out: QueueSplit = { needsYou: [], closed: [], waiting: [] };
  for (const item of items) {
    if (item.terminal) out.closed.push(item);
    else if (!item.target || item.voted || hidden.has(item.obligation.id)) out.waiting.push(item);
    else out.needsYou.push(item);
  }
  out.needsYou = sortDecisions(out.needsYou);
  out.closed = sortDecisions(out.closed);
  out.waiting = sortDecisions(out.waiting);
  return out;
}

/** Highest priority first, then oldest request. Unset priorities and unknown dates sort last. */
export function sortDecisions(items: DecisionItem[]): DecisionItem[] {
  return [...items].sort(
    (a, b) =>
      (a.priority ?? Infinity) - (b.priority ?? Infinity) ||
      (a.obligation.created_at_ms || Infinity) - (b.obligation.created_at_ms || Infinity) ||
      a.obligation.id.localeCompare(b.obligation.id),
  );
}

export type PriorityFilter = "all" | "urgent" | "none" | "0" | "1" | "2" | "3" | "4";
export const priorityFilters: { value: PriorityFilter; label: string }[] = [
  { value: "all", label: "All priorities" },
  { value: "urgent", label: "P0–P1" },
  { value: "0", label: "P0" },
  { value: "1", label: "P1" },
  { value: "2", label: "P2" },
  { value: "3", label: "P3" },
  { value: "4", label: "P4" },
  { value: "none", label: "No priority" },
];

/** Project-filter key for decisions whose target has no project. */
export const NO_PROJECT = "__none__";
const projectKey = (item: DecisionItem) => item.project?.id ?? NO_PROJECT;

export function filterDecisions(
  items: DecisionItem[],
  opts: { query?: string; project?: string; priority?: PriorityFilter },
): DecisionItem[] {
  const q = opts.query?.trim().toLowerCase() ?? "";
  return items.filter((item) => {
    if (opts.project && projectKey(item) !== opts.project) return false;
    switch (opts.priority) {
      case undefined:
      case "all":
        break;
      case "urgent":
        if (item.priority === undefined || item.priority > 1) return false;
        break;
      case "none":
        if (item.priority !== undefined) return false;
        break;
      default:
        if (item.priority !== Number(opts.priority)) return false;
    }
    if (!q) return true;
    const hay = [
      item.subject,
      item.prompt,
      item.target ? ticket(item.target) : "",
      item.target?.id ?? "",
      item.project ? nameOf(item.project) : "",
      field(item.obligation, "policy_key"),
    ]
      .join(" ")
      .toLowerCase();
    return q.split(/\s+/).every((word) => hay.includes(word));
  });
}

/** Per-project counts for filter pills, most pending first. */
export function projectCounts(items: DecisionItem[]) {
  const counts = new Map<string, { project?: GraphNode; count: number }>();
  for (const item of items) {
    const id = projectKey(item);
    const entry = counts.get(id) ?? { project: item.project, count: 0 };
    entry.count++;
    counts.set(id, entry);
  }
  return [...counts.entries()]
    .map(([id, v]) => ({ id, ...v }))
    .sort(
      (a, b) =>
        Number(a.id === NO_PROJECT) - Number(b.id === NO_PROJECT) ||
        b.count - a.count ||
        a.id.localeCompare(b.id),
    );
}

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

/**
 * Network-shaped failures where the server may or may not have applied the
 * write. The caller should re-read state before suggesting a retry.
 */
export function isUncertainError(e: unknown): boolean {
  if (e instanceof TypeError) return true;
  if (e instanceof Error && ["AbortError", "TimeoutError"].includes(e.name))
    return true;
  if (e instanceof PlugError)
    return e.code === "invalid_response" || (e.status ?? 0) >= 500;
  return false;
}

export function errorText(e: unknown) {
  return e instanceof Error ? e.message : String(e);
}

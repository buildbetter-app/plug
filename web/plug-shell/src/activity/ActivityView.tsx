import { PrincipalPicker } from "../components/PrincipalPicker";
import { useContext, useId, useMemo, useState } from "react";
import type { GraphNode } from "../api/types";
import type { Graph } from "../model";
import { Workspace } from "../workspace";
import type { ActivityClient, ActivityQuery } from "./api";
import { ActivityRows } from "./ActivityRows";
import { activityNodeLabel, declaredActivityKinds, describeActivityChange } from "./labels";
import type { LabeledEntry } from "./feed";
import "./activity.css";

export interface ActivityViewProps {
  client: ActivityClient;
  graph: Graph;
  scopeNodeId?: string;
  scopeLabel?: string;
  placementEdges?: readonly string[];
  onInspectNode: (node: GraphNode) => void;
  headRev?: number;
}
export interface NodeHistoryPanelProps extends Omit<ActivityViewProps, "scopeNodeId" | "placementEdges"> {
  nodeId: string;
}
const EMPTY: readonly string[] = [];

function descendants(graph: Graph, root: string, kinds: readonly string[]) {
  const ids = new Set([root]), queue = [{ id: root, depth: 0 }];
  for (let i = 0; i < queue.length; i++) {
    const { id, depth } = queue[i];
    if (depth === 16) continue;
    for (const e of graph.incoming.get(id) ?? []) {
      if (!kinds.includes(e.kind) || ids.has(e.from) || !graph.byId.has(e.from)) continue;
      ids.add(e.from);
      queue.push({ id: e.from, depth: depth + 1 });
    }
  }
  return ids;
}

function FeedControls({ client, graph, scopeNodeId, scopeLabel, placementEdges = EMPTY, headRev,
  onInspectNode, compact = false }: ActivityViewProps & { compact?: boolean }) {
  const [picked, setPicked] = useState(""), [search, setSearch] = useState(""), [picking, setPicking] = useState(false);
  const [contained, setContained] = useState(!!scopeNodeId && !!placementEdges.length && !compact);
  const [kinds, setKinds] = useState<string[]>([]), [actor, setActor] = useState("all");
  const [quiet, setQuiet] = useState(false), [checkpoints, setCheckpoints] = useState(false);
  const [range, setRange] = useState<LabeledEntry[]>([]);
  const picker = useId();
  const session = useContext(Workspace);
  const allowed = useMemo(() => scopeNodeId ? descendants(graph, scopeNodeId, placementEdges) : undefined,
    [graph, placementEdges, scopeNodeId]);
  const root = picked && graph.byId.has(picked) && (!allowed || allowed.has(picked)) ? picked : scopeNodeId;
  const nodeOptions = useMemo(() => graph.nodes.filter(n => !allowed || allowed.has(n.id)).map(n =>
    ({ id: n.id, label: activityNodeLabel(n, graph.ontology) })), [graph, allowed]);
  const options = picking ? nodeOptions.filter(n => (n.id + " " + n.label).toLowerCase().includes(search.trim().toLowerCase())).slice(0, 20) : [];
  const principals = useMemo(() => graph.nodes.flatMap(node => {
    const trait = graph.ontology.node_types[node.node_type]?.compose?.find(t => t.trait === "std.principal");
    if (!trait) return [];
    // std.principals records the authenticated subject as node:<id> in the journal.
    const ids = ["node:" + node.id];
    if (session?.client === client && session.session.principal_node?.id === node.id && session.session.actor) ids.push(session.session.actor.id);
    return [{ id: node.id, ids, label: activityNodeLabel(node, graph.ontology), human: trait.config.human_presence_capable === true }];
  }), [graph, session?.session, session?.client, client]);
  const observed = useMemo(() => {
    const facets = new Map<string, { label: string; count: number }>();
    for (const entry of range) for (const change of entry.changes) {
      const existing = facets.get(change.kind);
      if (existing) existing.count++;
      else facets.set(change.kind, { label: describeActivityChange(change, entry.ontology).chip, count: 1 });
    }
    return facets;
  }, [range]);
  const declared = useMemo(() => declaredActivityKinds(graph.ontology), [graph.ontology]);

  const actorIds = actor === "all" ? undefined : actor.startsWith("actor:") ? [actor.slice(6)] :
    [...new Set(principals.filter(p => actor.startsWith("principal:") ? p.id === actor.slice(10) :
      p.human === (actor === "humans")).flatMap(p => p.ids))].sort();
  const params: ActivityQuery = {};
  if (scopeNodeId && root !== scopeNodeId && placementEdges.length && !contained) {
    params.within = { root: scopeNodeId, edges: [...placementEdges], max_depth: 16 };
  }
  if (root) {
    if (contained && placementEdges.length) params.within = { root, edges: [...placementEdges], max_depth: 16 };
    else params.node_ids = [root];
  }
  if (kinds.length) params.kinds = kinds;
  if (actorIds) params.actor_ids = actorIds;
  if (checkpoints && !root && !kinds.length) params.include_empty = true;
  const key = JSON.stringify(params);
  // SSE graph replacements often contain the same query. Preserve the loaded history and scroll.
  const query = useMemo(() => JSON.parse(key) as ActivityQuery, [key]);
  const actorLabel = (id: string) => principals.find(p => p.ids.includes(id))?.label ?? id;
  const rawActors = new Set(range.map(e => e.actor_id).filter(id => !principals.some(p => p.ids.includes(id))));
  if (actor.startsWith("actor:")) rawActors.add(actor.slice(6));

  function choose(id: string) {
    setPicked(id); setPicking(false); setSearch("");
    setContained(id === scopeNodeId && !!placementEdges.length);
  }
  function kindControl(kind: string) {
    const seen = observed.get(kind);
    return <label key={kind} title={kind}><input type="checkbox" checked={kinds.includes(kind)} onChange={e =>
      setKinds(e.target.checked ? [...kinds, kind].sort() : kinds.filter(k => k !== kind))} />
      {seen?.label ?? describeActivityChange(kind, graph.ontology).chip}{kind.endsWith(":unlinked") && " (removed)"}{seen && " (" + seen.count + ")"}</label>;
  }
  return <section className="activity-view" aria-label={scopeLabel ? scopeLabel + " activity" : "Activity"}>
    <div className="activity-filters">
      {!compact && <div className="activity-picker" onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) setPicking(false); }}>
        <label htmlFor={picker}>Node</label>
        <input id={picker} type="search" autoComplete="off" placeholder="Find a node…" value={picking ? search : root ? nodeOptions.find(n => n.id === root)?.label ?? root : ""}
          onFocus={() => { setPicking(true); setSearch(""); }} onChange={e => { setPicking(true); setSearch(e.target.value); }}
          onKeyDown={e => { if (e.key === "Escape") setPicking(false); if (e.key === "Enter" && options[0]) { e.preventDefault(); choose(options[0].id); } }} />
        {picking && <div className="activity-pop" aria-label="Matching nodes">
          <button type="button" onClick={() => choose(scopeNodeId ?? "")}>{scopeLabel || "All nodes"}</button>
          {options.map(n => <button type="button" key={n.id} onClick={() => choose(n.id)}>{n.label} · {n.id}</button>)}
        </div>}
      </div>}
      {root && !compact && placementEdges.length > 0 && <label>Scope
        <select aria-label="Activity scope" value={contained ? "within" : "only"} onChange={e => setContained(e.target.value === "within")}>
          <option value="only">Only this node</option><option value="within">Include contained items</option>
        </select></label>}
      <details className="activity-kinds"><summary>Update kind{kinds.length ? " (" + kinds.length + ")" : ""}</summary>
        <div className="activity-pop"><strong>Observed in loaded range</strong>
          {observed.size ? [...observed.keys()].sort().map(kindControl) : <span>No kinds observed</span>}
          <strong>Declared in this ontology</strong>
          {[...new Set([...declared, ...kinds])].sort().filter(k => !observed.has(k)).map(kindControl)}
        </div>
      </details>
      <label>Actor<PrincipalPicker label="Actor" value={actor} onChange={setActor} options={[
        { id: "all", name: "All", avatar: false }, { id: "humans", name: "Humans", avatar: false }, { id: "agents", name: "Agents", avatar: false },
        ...principals.map(p => ({ id: "principal:" + p.id, name: p.label, label: p.label + " · " + p.id, node: graph.byId.get(p.id) })),
        ...[...rawActors].sort().map(id => ({ id: "actor:" + id, name: id })),
      ]} /></label>
      <label className="activity-check"><input type="checkbox" checked={quiet} onChange={e => setQuiet(e.target.checked)} />Show quiet updates</label>
      {!compact && !root && !kinds.length && <label className="activity-check"><input type="checkbox" checked={checkpoints} onChange={e => setCheckpoints(e.target.checked)} />Show system checkpoints</label>}
    </div>
    {actorIds && !actorIds.length ? <p>No matching principals in this space.</p> :
      <ActivityRows key={key} {...{ client, graph, query, quiet, headRev, onInspectNode, actorLabel }} onRange={setRange} />}
  </section>;
}

const clients = new WeakMap<ActivityClient, number>();
let nextClientId = 0;
function feedKey(client: ActivityClient, root?: string) {
  if (!clients.has(client)) clients.set(client, ++nextClientId);
  return JSON.stringify([clients.get(client), client.space, root]);
}
export function ActivityView(props: ActivityViewProps) {
  return <FeedControls key={feedKey(props.client, props.scopeNodeId)} {...props} />;
}
export function NodeHistoryPanel({ nodeId, ...props }: NodeHistoryPanelProps) {
  const [open, setOpen] = useState(false);
  return <details className="activity-history" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>History</summary>
    {open && <FeedControls key={feedKey(props.client, nodeId)} {...props} scopeNodeId={nodeId} compact />}
  </details>;
}

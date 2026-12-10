import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import type { GraphNode } from "../api/types";
import { field, humanize, isTerminal, kindName, nameOf, projectsFor, ticket, type Graph } from "../model";
import { CARD_HEIGHT, CARD_WIDTH, computeDependencyLayout, DEFAULT_DEPENDENCY_KINDS, indexDependencies, longestActiveChain, type DependencyLink } from "./layout";
import "./dependencies.css";

export interface DependencyGraphProps {
  graph: Graph;
  scopeNodes: readonly GraphNode[];
  selectedNodeId?: string;
  onSelectNode: (id: string) => void;
  onInspectNode: (node: GraphNode) => void;
  onJumpToProject?: (projectId: string) => void;
  dependencyEdgeKinds?: readonly string[];
}

const NODE_LIMIT = 150, EDGE_LIMIT = 300;
const clampZoom = (z: number) => Math.max(0.25, Math.min(1.75, z));

function neighborhood(id: string | undefined, adjacent: Map<string, string[]>) {
  const seen = new Set<string>(), stack = id === undefined ? [] : [id];
  while (stack.length) {
    const current = stack.pop()!;
    if (seen.has(current)) continue;
    seen.add(current);
    for (const next of adjacent.get(current) ?? []) stack.push(next);
  }
  return seen;
}

function scopeIndex(graph: Graph, scope: readonly GraphNode[], kinds: readonly string[], done: boolean) {
  const inside = new Set<string>();
  for (const scoped of scope) {
    const node = graph.byId.get(scoped.id);
    if (node && (done || !isTerminal(graph, node))) inside.add(node.id);
  }
  const ids = new Set(inside), edges: DependencyLink[] = [];
  for (const e of graph.edges) {
    if (e.to.kind !== "local" || !kinds.includes(e.kind)) continue;
    if (!inside.has(e.from) && !inside.has(e.to.value)) continue;
    const a = graph.byId.get(e.from), b = graph.byId.get(e.to.value);
    if (!a || !b || (!done && (isTerminal(graph, a) || isTerminal(graph, b)))) continue;
    ids.add(a.id);
    ids.add(b.id);
    edges.push({ from: a.id, to: b.id, kind: e.kind });
  }
  return { ...indexDependencies([...ids], edges, kinds), inside };
}

export function DependencyGraph({
  graph, scopeNodes, selectedNodeId, onSelectNode, onInspectNode, onJumpToProject,
  dependencyEdgeKinds = DEFAULT_DEPENDENCY_KINDS,
}: DependencyGraphProps) {
  const [showDone, setDone] = useState(false), [unlinked, setUnlinked] = useState(false);
  const [critical, setCritical] = useState(false), [list, setList] = useState(false);
  const [chain, setChain] = useState(""), [query, setQuery] = useState("");
  const [page, setPage] = useState<number>(), [hover, setHover] = useState<string>(), [focus, setFocus] = useState<string>();
  const [camera, setCamera] = useState({ x: 0, y: 0, z: 1 });
  const viewport = useRef<HTMLDivElement>(null), buttons = useRef(new Map<string, HTMLButtonElement>());
  const drag = useRef<{ id: number; x: number; y: number } | null>(null);
  const marker = useId();
  const index = useMemo(() => scopeIndex(graph, scopeNodes, dependencyEdgeKinds, showDone),
    [graph, scopeNodes, dependencyEdgeKinds, showDone]);
  const linked = (id: string) => Boolean(index.incoming.get(id)?.length || index.outgoing.get(id)?.length);
  const chains = index.components.filter(members => linked(members[0]));
  const isolates = index.ids.filter(id => !linked(id));
  const search = query.trim().toLowerCase();
  const criticalIds = useMemo(() => critical ? new Set(longestActiveChain(index,
    new Set(index.ids.filter(id => isTerminal(graph, graph.byId.get(id)))))) : undefined, [critical, index, graph]);
  const displayIds = useMemo(() => {
    const matching = new Set<string>();
    if (search) {
      for (const id of index.ids) {
        const node = graph.byId.get(id)!;
        if (!(id + " " + nameOf(node)).toLowerCase().includes(search)) continue;
        for (const item of [id, ...index.incoming.get(id)!, ...index.outgoing.get(id)!]) matching.add(item);
      }
    }
    return index.components.filter(c => !chain || c[0] === chain).flat().filter(id =>
      (!criticalIds || criticalIds.has(id)) && (search ? matching.has(id) : unlinked || index.incoming.get(id)!.length || index.outgoing.get(id)!.length));
  }, [index, chain, graph, search, unlinked, criticalIds]);
  // A deep link opens the window containing the requested node. Subsequent drawer changes keep the camera.
  const entrySelection = useRef(selectedNodeId);
  const initialPage = Math.floor(displayIds.indexOf(entrySelection.current ?? "") / NODE_LIMIT);
  const windowNumber = Math.max(0, Math.min(page ?? initialPage, Math.ceil(displayIds.length / NODE_LIMIT) - 1));
  const ids = useMemo(() => displayIds.slice(windowNumber * NODE_LIMIT, (windowNumber + 1) * NODE_LIMIT), [displayIds, windowNumber]);
  const visibleEdges = useMemo(() => {
    const visible = new Set(ids);
    return index.edges.filter(e => visible.has(e.from) && visible.has(e.to));
  }, [ids, index]);
  const layout = useMemo(() => computeDependencyLayout(ids, visibleEdges.slice(0, EDGE_LIMIT), {
    dependencyEdgeKinds,
    terminalIds: new Set(ids.filter(id => isTerminal(graph, graph.byId.get(id)))),
  }), [ids, visibleEdges, graph, dependencyEdgeKinds]);
  const active = hover ?? focus ?? selectedNodeId;
  const upstream = neighborhood(active, index.incoming), downstream = neighborhood(active, index.outgoing);
  function highlight(id: string) {
    if (id === active) return "active";
    if (upstream.has(id)) return "upstream";
    if (downstream.has(id)) return "downstream";
    if (active && ids.includes(active)) return "dim";
    if (criticalIds?.has(id)) return "critical";
    return undefined;
  }
  const pendingFocus = useRef<string | undefined>(undefined);
  useEffect(() => {
    const next = pendingFocus.current;
    if (next && buttons.current.has(next)) {
      buttons.current.get(next)!.focus({ preventScroll: true });
      pendingFocus.current = undefined;
    }
  }, [layout]);
  const located = useRef(false);
  useEffect(() => {
    if (located.current || !entrySelection.current) return;
    const selected = layout.nodes.find(n => n.id === entrySelection.current);
    if (!selected) return;
    located.current = true;
    setCamera({ z: 1, x: 40 - selected.x, y: 16 - selected.y });
  }, [layout]);
  function resetPosition() { setCamera({ x: 0, y: 0, z: 1 }); }
  function resetWindow() { setPage(0); resetPosition(); }
  function zoom(factor: number, cx: number, cy: number) {
    setCamera(old => {
      const z = clampZoom(old.z * factor);
      return { z, x: cx - (cx - old.x) * z / old.z, y: cy - (cy - old.y) * z / old.z };
    });
  }
  useEffect(() => {
    const el = viewport.current;
    if (!el) return;
    const wheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      zoom(Math.exp(-0.008 * e.deltaY), e.clientX - rect.left, e.clientY - rect.top);
    };
    el.addEventListener("wheel", wheel, { passive: false });
    return () => el.removeEventListener("wheel", wheel);
  }, [list]);
  function fit() {
    const el = viewport.current;
    if (!el || !layout.width || !el.clientWidth || !el.clientHeight) return;
    const z = clampZoom(Math.min(el.clientWidth / layout.width, el.clientHeight / layout.height));
    setCamera({ z, x: Math.max(0, (el.clientWidth - layout.width * z) / 2), y: Math.max(0, (el.clientHeight - layout.height * z) / 2) });
  }
  function navigate(e: KeyboardEvent<HTMLButtonElement>, id: string) {
    const node = graph.byId.get(id)!;
    if (e.key === "Enter") {
      e.preventDefault();
      onInspectNode(node);
      return;
    }
    if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)) return;
    e.preventDefault();
    const current = layout.nodes.find(n => n.id === id)!;
    const component = index.components.find(c => c.includes(id))!;
    const siblings = layout.nodes.filter(n => n.rank === current.rank && component.includes(n.id));
    const offset = e.key === "ArrowUp" ? -1 : 1;
    const next = e.key === "ArrowLeft" || e.key === "ArrowRight"
      ? (e.key === "ArrowLeft" ? index.incoming : index.outgoing).get(id)?.find(n => n !== id && displayIds.includes(n))
      : siblings[siblings.indexOf(current) + offset]?.id;
    if (next) {
      if (buttons.current.has(next)) buttons.current.get(next)!.focus({ preventScroll: true });
      else {
        pendingFocus.current = next;
        setPage(Math.floor(displayIds.indexOf(next) / NODE_LIMIT));
      }
      onSelectNode(next);
    }
  }
  function reveal(id: string) {
    setFocus(id);
    const card = layout.nodes.find(n => n.id === id), el = viewport.current;
    if (!card || !el?.clientWidth) return;
    setCamera(old => {
      const x = card.x * old.z + old.x, y = card.y * old.z + old.y;
      return { ...old,
        x: x < 0 || x + CARD_WIDTH * old.z > el.clientWidth ? 12 - card.x * old.z : old.x,
        y: y < 0 || y + CARD_HEIGHT * old.z > el.clientHeight ? 12 - card.y * old.z : old.y,
      };
    });
  }
  const buttonFor = (id: string) => {
    const n = graph.byId.get(id)!;
    return <button type="button" title={nameOf(n)} onClick={() => onInspectNode(n)}>{nameOf(n)} ({ticket(n)})</button>;
  };
  const mounted = new Set(ids);
  const filtered = new Set(displayIds);
  const chainCount = chains.filter(c => c.some(id => mounted.has(id))).length;
  return <section aria-label="Dependency graph" className="dep-graph">
    <div className="dep-summary" role="status">
      Showing {ids.filter(linked).length} linked items ({chainCount} {chainCount === 1 ? "chain" : "chains"}) · {isolates.filter(id => !mounted.has(id)).length} unlinked hidden
    </div>
    <div className="dep-tools">
      <input aria-label="Search dependencies" type="search" placeholder="Find an item…" value={query}
        onChange={e => { setQuery(e.target.value); setChain(""); resetWindow(); }} />
      <button type="button" aria-pressed={unlinked} onClick={() => { setUnlinked(!unlinked); setChain(""); resetWindow(); }}>Show unlinked</button>
      <button type="button" aria-pressed={showDone} onClick={() => { setDone(!showDone); setChain(""); resetWindow(); }}>Show done</button>
      <button type="button" aria-pressed={critical} onClick={() => { setCritical(!critical); setChain(""); resetWindow(); }}>Critical path</button>
      <button type="button" aria-pressed={list} onClick={() => setList(!list)}>List view (A blocks B)</button>
    </div>
    {chains.length > 1 && <div className="dep-chains" aria-label="Dependency chains">
      <button type="button" aria-pressed={!chain} onClick={() => { setChain(""); resetWindow(); }}>All chains</button>
      {chains.map((c, i) => <button type="button" key={c[0]} aria-pressed={chain === c[0]}
        onClick={() => { setChain(c[0]); resetWindow(); }}>Chain {i + 1} ({c.length})</button>)}
    </div>}
    {(displayIds.length > NODE_LIMIT || visibleEdges.length > EDGE_LIMIT) && <div className="dep-tools">
      {displayIds.length > NODE_LIMIT && <>
        <button type="button" disabled={!windowNumber} onClick={() => { setPage(windowNumber - 1); resetPosition(); }}>Previous items</button>
        <span>Items {windowNumber * NODE_LIMIT + 1}–{windowNumber * NODE_LIMIT + ids.length} of {displayIds.length}</span>
        <button type="button" disabled={(windowNumber + 1) * NODE_LIMIT >= displayIds.length} onClick={() => { setPage(windowNumber + 1); resetPosition(); }}>Next items</button>
      </>}
      {visibleEdges.length > EDGE_LIMIT && !list && <span>Showing {EDGE_LIMIT} of {visibleEdges.length} links. List view shows all links.</span>}
    </div>}
    {!ids.length && <p>No matching items. Try showing unlinked or completed items.</p>}
    {list ? <ul aria-label="Dependency list" className="dep-list">
      {index.edges.filter(e => filtered.has(e.from) && filtered.has(e.to) && (mounted.has(e.from) || mounted.has(e.to))).map(e =>
        <li key={JSON.stringify(e)}>{buttonFor(e.from)} {e.kind.replaceAll("_", " ")} {buttonFor(e.to)}</li>)}
      {ids.filter(id => !linked(id)).map(id => <li key={id}>{buttonFor(id)} · Unlinked</li>)}
    </ul> : <div className="dep-frame">
      <div className="dep-viewport" ref={viewport} aria-label="Dependency canvas"
        onPointerDown={e => {
          if (e.button !== 0 || (e.target as Element).closest("button")) return;
          e.currentTarget.setPointerCapture?.(e.pointerId);
          drag.current = { id: e.pointerId, x: e.clientX, y: e.clientY };
        }}
        onPointerMove={e => {
          const start = drag.current;
          if (!start || start.id !== e.pointerId) return;
          const dx = e.clientX - start.x, dy = e.clientY - start.y;
          drag.current = { id: e.pointerId, x: e.clientX, y: e.clientY };
          setCamera(old => ({ ...old, x: old.x + dx, y: old.y + dy }));
        }}
        onPointerUp={() => { drag.current = null; }} onLostPointerCapture={() => { drag.current = null; }}
        onPointerCancel={() => { drag.current = null; }}>
        <div className="dep-world" style={{ width: layout.width, height: layout.height, transform: `translate(${camera.x}px, ${camera.y}px) scale(${camera.z})` }}>
          <svg width={layout.width} height={layout.height} aria-hidden="true" focusable="false">
            <defs><marker id={marker} viewBox="0 0 6 6" refX="6" refY="3" markerWidth="6" markerHeight="6" orient="auto" markerUnits="userSpaceOnUse">
              <path d="M0 0 L6 3 L0 6 Z" fill="context-stroke" />
            </marker></defs>
            {layout.edges.map(e => <path key={JSON.stringify([e.from, e.kind, e.to])} d={e.d} className="dep-edge"
              data-tone={upstream.has(e.from) && upstream.has(e.to) ? "upstream" : downstream.has(e.from) && downstream.has(e.to) ? "downstream" :
                active && mounted.has(active) ? "dim" : criticalIds?.has(e.from) && criticalIds.has(e.to) ? "critical" : undefined}
              data-blocked={field(graph.byId.get(e.to), "state") === "blocked"}
              data-terminal={isTerminal(graph, graph.byId.get(e.from)) || isTerminal(graph, graph.byId.get(e.to))}
              markerEnd={`url(#${marker})`} />)}
          </svg>
          {layout.nodes.map(({ id, x, y }) => {
            const node = graph.byId.get(id)!, boundary = !index.inside.has(id);
            const project = boundary ? projectsFor(graph, node)[0] : undefined;
            const state = field(node, "state"), priority = field(node, "priority");
            return <div key={id} className="dep-card" data-boundary={boundary} data-selected={id === selectedNodeId}
              data-tone={highlight(id)} style={{ left: x, top: y, width: CARD_WIDTH, height: CARD_HEIGHT }}
              onPointerEnter={() => setHover(id)} onPointerLeave={() => setHover(undefined)}>
              <button type="button" className="dep-item" aria-label={nameOf(node) + " (" + ticket(node) + ")"} title={nameOf(node)}
                ref={el => { if (el) buttons.current.set(id, el); else buttons.current.delete(id); }}
                onFocus={() => reveal(id)} onBlur={() => setFocus(undefined)}
                onClick={() => onSelectNode(id)} onDoubleClick={() => onInspectNode(node)} onKeyDown={e => navigate(e, id)}>
                <span className="dep-meta"><span>{boundary ? (project ? nameOf(project) : "Outside scope") + " · " : ""}{ticket(node)}</span>
                  <span className="dep-state" data-state={state} title={humanize(state)} aria-label={humanize(state)} /></span>
                <strong>{nameOf(node)}</strong>
                {!boundary && <small>{kindName(graph.ontology.node_types[node.node_type], field(node, "kind"))}{priority && " · P" + priority}</small>}
              </button>
              {boundary && project && onJumpToProject && <button type="button" className="dep-expand" onClick={() => onJumpToProject(project.id)}>Expand into {nameOf(project)}</button>}
            </div>;
          })}
        </div>
      </div>
      <div className="dep-zoom" aria-label="Graph zoom">
        <button type="button" aria-label="Zoom out" disabled={camera.z <= 0.25} onClick={() => zoom(1 / 1.25, 0, 0)}>−</button>
        <button type="button" aria-label="Reset zoom" onClick={resetPosition}>{Math.round(camera.z * 100)}%</button>
        <button type="button" aria-label="Zoom in" disabled={camera.z >= 1.75} onClick={() => zoom(1.25, 0, 0)}>+</button>
        <button type="button" onClick={fit}>Fit</button>
      </div>
    </div>}
  </section>;
}

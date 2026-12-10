/** Layout uses only local, visible endpoints supplied by the caller. */
export const CARD_WIDTH = 248;
export const CARD_HEIGHT = 86;
export const DEFAULT_DEPENDENCY_KINDS = ["blocks"] as const;

export interface DependencyLink {
  from: string;
  to: string;
  kind: string;
}
export interface DependencyLayoutOptions {
  dependencyEdgeKinds?: readonly string[];
  terminalIds?: ReadonlySet<string>;
}
export interface PlacedNode {
  id: string;
  x: number;
  y: number;
  rank: number;
  scc: string;
}
const cmp = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
const neighbors = (ids: string[]) => new Map(ids.map(id => [id, [] as string[]]));

export function indexDependencies(
  nodeIds: readonly string[], links: readonly DependencyLink[],
  kinds: readonly string[] = DEFAULT_DEPENDENCY_KINDS,
) {
  const ids = [...new Set(nodeIds)].sort(cmp);
  const incoming = neighbors(ids), outgoing = neighbors(ids);
  const allowed = new Set(kinds);
  const edges = links.filter(e => allowed.has(e.kind) && outgoing.has(e.from) && incoming.has(e.to))
    .sort((a, b) => cmp(a.from, b.from) || cmp(a.to, b.to) || cmp(a.kind, b.kind));
  for (const e of edges) {
    outgoing.get(e.from)!.push(e.to);
    incoming.get(e.to)!.push(e.from);
  }

  const components: string[][] = [];
  const visited = new Set<string>();
  for (const id of ids) {
    if (visited.has(id)) continue;
    // Breadth-first membership order also gives large components a connected first window.
    const members = [id];
    visited.add(id);
    for (let i = 0; i < members.length; i++) {
      for (const next of [...outgoing.get(members[i])!, ...incoming.get(members[i])!]) {
        if (visited.has(next)) continue;
        visited.add(next);
        members.push(next);
      }
    }
    components.push(members);
  }
  components.sort((a, b) => b.length - a.length || cmp(a[0], b[0]));
  return { ids, edges, incoming, outgoing, components };
}
type Index = ReturnType<typeof indexDependencies>;

/** Each DFS frame owns its neighbor cursor. The separate open stack is Tarjan's SCC stack. */
function condense(index: Index, excluded?: ReadonlySet<string>) {
  const discovery = new Map<string, number>(), low = new Map<string, number>();
  const open: string[] = [], onStack = new Set<string>();
  const group = new Map<string, string>(), members = new Map<string, string[]>();
  function enter(id: string) {
    low.set(id, discovery.size);
    discovery.set(id, discovery.size);
    open.push(id);
    onStack.add(id);
    return { id, cursor: 0 };
  }
  for (const root of index.ids) {
    if (discovery.has(root) || excluded?.has(root)) continue;
    const frames = [enter(root)];
    while (frames.length) {
      const frame = frames[frames.length - 1], { id } = frame;
      const adjacent = index.outgoing.get(id)!;
      if (frame.cursor < adjacent.length) {
        const next = adjacent[frame.cursor++];
        if (excluded?.has(next)) continue;
        if (!discovery.has(next)) frames.push(enter(next));
        else if (onStack.has(next)) low.set(id, Math.min(low.get(id)!, discovery.get(next)!));
        continue;
      }
      frames.pop();
      if (frames.length) {
        const parent = frames[frames.length - 1].id;
        low.set(parent, Math.min(low.get(parent)!, low.get(id)!));
      }
      if (low.get(id) !== discovery.get(id)) continue;
      const scc: string[] = [];
      let member: string;
      do {
        member = open.pop()!;
        onStack.delete(member);
        scc.push(member);
      } while (member !== id);
      scc.sort(cmp);
      members.set(scc[0], scc);
      for (const item of scc) group.set(item, scc[0]);
    }
  }

  const ids = [...members.keys()].sort(cmp);
  const children = new Map(ids.map(id => [id, new Set<string>()]));
  const parents = new Map(ids.map(id => [id, new Set<string>()]));
  for (const e of index.edges) {
    const from = group.get(e.from), to = group.get(e.to);
    if (from === undefined || to === undefined || from === to) continue;
    children.get(from)!.add(to);
    parents.get(to)!.add(from);
  }
  const degree = new Map(ids.map(id => [id, parents.get(id)!.size]));
  const queue = ids.filter(id => !degree.get(id));
  const rank = new Map(ids.map(id => [id, 0]));
  const predecessor = new Map<string, string>();
  for (let i = 0; i < queue.length; i++) {
    const from = queue[i];
    for (const to of children.get(from)!) {
      const candidate = rank.get(from)! + 1;
      if (candidate > rank.get(to)! || (candidate === rank.get(to) && from < predecessor.get(to)!)) {
        rank.set(to, candidate);
        predecessor.set(to, from);
      }
      const remaining = degree.get(to)! - 1;
      degree.set(to, remaining);
      if (!remaining) queue.push(to);
    }
  }
  return { ids, members, group, children, parents, rank, predecessor };
}
type Condensed = ReturnType<typeof condense>;

/** A cycle is one unresolved blocker group. Never route a critical chain through a terminal node. */
function criticalChain(dag: Condensed) {
  let tip: string | undefined;
  for (const id of dag.ids) {
    if (tip === undefined || dag.rank.get(id)! > dag.rank.get(tip)!) tip = id;
  }
  const chain: string[] = [];
  while (tip !== undefined) {
    chain.push(tip);
    tip = dag.predecessor.get(tip);
  }
  return chain.reverse().flatMap(id => dag.members.get(id)!);
}

export function longestActiveChain(index: Index, terminalIds: ReadonlySet<string>) {
  return criticalChain(condense(index, terminalIds));
}

function orderLayers(component: string[], dag: Condensed) {
  const layers: string[][] = [];
  for (const id of component) {
    if (!dag.members.has(id)) continue;
    (layers[dag.rank.get(id)!] ??= []).push(id);
  }
  const position = new Map<string, number>();
  for (const layer of layers) layer.sort(cmp).forEach((id, i) => position.set(id, i));
  for (let pass = 0; pass < 4; pass++) {
    const forward = pass % 2 === 0;
    const neighbors = forward ? dag.parents : dag.children;
    for (let step = 1; step < layers.length; step++) {
      const layer = layers[forward ? step : layers.length - 1 - step];
      const scores = new Map(layer.map(id => {
        const adjacent = neighbors.get(id)!;
        let total = 0;
        for (const item of adjacent) total += position.get(item)!;
        return [id, adjacent.size ? total / adjacent.size : position.get(id)!];
      }));
      layer.sort((a, b) => scores.get(a)! - scores.get(b)! || cmp(a, b));
      layer.forEach((id, i) => position.set(id, i));
    }
  }
  return layers.map(layer => layer.flatMap(id => dag.members.get(id)!));
}

export function computeDependencyLayout(
  nodeIds: readonly string[], links: readonly DependencyLink[], options: DependencyLayoutOptions = {},
) {
  const index = indexDependencies(nodeIds, links, options.dependencyEdgeKinds);
  const dag = condense(index);
  const criticalPath = criticalChain(options.terminalIds?.size ? condense(index, options.terminalIds) : dag);
  const nodes: PlacedNode[] = [];
  let top = 16, width = 0;
  const channelTop = new Map<string, number>();
  const gutter = 72;
  for (const component of index.components) {
    const layers = orderLayers(component, dag);
    const hasDetours = component.some(id => index.outgoing.get(id)!.some(next =>
      dag.rank.get(dag.group.get(next)!)! !== dag.rank.get(dag.group.get(id)!)! + 1));
    const y0 = top + (hasDetours ? 42 : 0);
    let bottom = y0;
    layers.forEach((layer, rank) => layer.forEach((id, row) => {
      const x = 40 + rank * (CARD_WIDTH + gutter), y = y0 + row * (CARD_HEIGHT + 28);
      nodes.push({ id, rank, x, y, scc: dag.group.get(id)! });
      channelTop.set(id, top);
      width = Math.max(width, x + CARD_WIDTH + 48);
      bottom = Math.max(bottom, y + CARD_HEIGHT);
    }));
    top = bottom + 38;
  }
  const placed = new Map(nodes.map(node => [node.id, node]));
  const sent = new Map<string, number>(), received = new Map<string, number>();
  function port(id: string, counts: Map<string, number>, adjacent: Map<string, string[]>) {
    const ordinal = (counts.get(id) ?? 0) + 1;
    counts.set(id, ordinal);
    return { ordinal, fraction: ordinal / (adjacent.get(id)!.length + 1) };
  }
  const edges = index.edges.map(e => {
    const a = placed.get(e.from)!, b = placed.get(e.to)!;
    const out = port(a.id, sent, index.outgoing), into = port(b.id, received, index.incoming);
    const start = a.x + CARD_WIDTH, sy = a.y + 12 + out.fraction * (CARD_HEIGHT - 24);
    const ey = b.y + 12 + into.fraction * (CARD_HEIGHT - 24);
    let d: string;
    if (b.rank === a.rank + 1) {
      const lane = start + 10 + out.fraction * (gutter - 20);
      d = `M ${start} ${sy} H ${lane} V ${ey} H ${b.x}`;
    } else {
      const lane = channelTop.get(a.id)! + 30 * into.fraction;
      d = `M ${start} ${sy} H ${start + 10 + 22 * out.fraction} V ${lane} H ${b.x - 10 - 22 * into.fraction} V ${ey} H ${b.x}`;
    }
    return { ...e, d };
  });
  return { nodes, edges, components: index.components, criticalPath, width, height: top };
}
export type DependencyLayout = ReturnType<typeof computeDependencyLayout>;

import { PrincipalPicker } from "../components/PrincipalPicker";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  Columns3,
  GitFork,
  Eye,
  EyeOff,
  Hand,
  List,
  ListFilter,
  Plus,
  Search,
  Timer,
  X,
} from "lucide-react";
import type { GraphNode, Spec } from "../api/types";
import { decisionItems, splitQueue, projectFamily } from "../decisions";
import { cn } from "../lib/utils";
import {
  field,
  humanize,
  typeLabel,
  indexedAliases,
  isTerminal,
  isTerminalState,
  initialState,
  kindName,
  nameOf,
  related,
  projectsFor,
  stateList,
  ticket,
  transitions,
} from "../model";
import { SEARCH_EVENT, useWork } from "../workspace";
import {
  Avatar,
  Empty,
  Kind,
  Milestone,
  NeedsYouBadge,
  Priority,
  ProjectLabel,
  StatusIcon,
  Ticket,
} from "../components/UI";
import { Button } from "../components/ui/button";
import { Input, Kbd, Label, NativeSelect } from "../components/ui/input";
import { Segmented } from "../components/ui/tabs";

import type { DependencyGraphProps } from "../dependencies/DependencyGraph";

function GraphView(props: DependencyGraphProps) {
  const [failed, setFailed] = useState(false);
  const [Graph, setGraph] = useState<typeof import("../dependencies").DependencyGraph>();
  useEffect(() => {
    let active = true;
    void import("../dependencies").then(module => { if (active) setGraph(() => module.DependencyGraph); }, () => { if (active) setFailed(true); });
    return () => { active = false; };
  }, []);
  if (failed) return <p role="alert">Could not load the dependency graph. Reload to try again.</p>;
  return Graph ? <Graph {...props} /> : <p role="status">Loading dependency graph…</p>;
}
export type IssueMode = "board" | "table" | "graph";

function useTransition(spec: Spec) {
  const { client, graph, run } = useWork();
  const options = (n: GraphNode) =>
    transitions(graph.ontology.node_types[n.node_type], field(n, "state")).filter(
      (t) => !spec.actions?.length || spec.actions.includes(t.action),
    );
  const move = (node: GraphNode, to: string) =>
    run(async () => {
      const t = options(node).find((t) => t.to === to);
      if (!t)
        throw new Error(
          "No transition from " + humanize(field(node, "state")) + " to " + humanize(to),
        );
      await client.command("std.state_machine", "transition", {
        node_id: node.id,
        action: t.action,
        to_state: to,
      });
    });
  return { options, move };
}

function StateSelect({ node, spec, compact }: { node: GraphNode; spec: Spec; compact?: boolean }) {
  const { options, move } = useTransition(spec),
    state = field(node, "state");
  const choices = options(node);
  return (
    <label
      className={cn(
        "relative inline-flex h-8 max-w-full min-w-0 items-center gap-1.5 rounded-md border border-transparent px-1.5 text-[13px] text-subtle-foreground transition-colors hover:border-border hover:bg-accent focus-within:border-border",
        compact && "w-8 justify-center px-0",
      )}
      title={choices.length ? "Change state" : humanize(state)}
    >
      <StatusIcon state={state} />
      {!compact && <span className="truncate">{humanize(state) || "No state"}</span>}
      <select
        aria-label={"State for " + nameOf(node)}
        value={state}
        disabled={!choices.length}
        onClick={(e) => e.stopPropagation()}
        onChange={(e) => void move(node, e.target.value)}
        className="absolute inset-0 cursor-pointer appearance-none opacity-0 disabled:cursor-default"
      >
        <option value={state}>{humanize(state) || "No state"}</option>
        {choices.map((t) => (
          <option key={t.action + t.to} value={t.to}>
            {humanize(t.to)}
          </option>
        ))}
      </select>
    </label>
  );
}

function IssueCard({
  node,
  spec,
  decision,
}: {
  node: GraphNode;
  spec: Spec;
  decision?: GraphNode;
}) {
  const { graph, inspect, openDecision } = useWork(),
    owner = related(graph, node, "owned_by")[0],
    milestone = related(graph, node, "in_milestone")[0],
    project = projectsFor(graph, node)[0];
  const lease = graph.leases.get(node.id);
  const leaseLabel = "Active " + typeLabel(graph.ontology, node.node_type).toLowerCase() + " lease";
  return (
    <article
      className={cn(
        "group grid w-full min-w-0 grid-cols-1 overflow-hidden gap-2 rounded-lg wrap-anywhere border bg-card p-3 transition-[border-color,box-shadow] duration-150 hover:border-border-strong",
        decision ? "border-attention/35" : "border-border",
      )}
      draggable
      onDragStart={(e) => {
        e.dataTransfer.setData("text/plug-node", node.id);
        e.dataTransfer.effectAllowed = "move";
      }}
    >
      <div className="flex min-w-0 items-center gap-2">
        <Ticket className="min-w-0 truncate">{ticket(node)}</Ticket>
        {decision && (
          <NeedsYouBadge onClick={openDecision ? () => openDecision(decision.id) : undefined} />
        )}
        <span className="ml-auto shrink-0">
          <Priority node={node} />
        </span>
      </div>
      <button
        type="button"
        title={nameOf(node)}
        className="min-w-0 text-left text-[0.8125rem] leading-snug font-medium text-foreground hover:underline hover:decoration-border-strong hover:underline-offset-2"
        onClick={() => inspect(node)}
      >
        <span className="line-clamp-2 min-h-[2lh] [overflow-wrap:anywhere]">{nameOf(node)}</span>
      </button>
      <div className="flex min-h-5 flex-wrap items-center gap-2">
        <Kind node={node} />
        {milestone && <Milestone name={nameOf(milestone)} />}
      </div>
      {spec.fields
        ?.filter((k) => !["title", "name", "state", "kind", "priority", "labels"].includes(k))
        .map((k) => (
          <small key={k} className="text-xs text-muted-foreground">
            {humanize(k)} · {field(node, k) || "—"}
          </small>
        ))}
      <div className="flex min-w-0 items-center gap-2 border-t border-border pt-2">
        <ProjectLabel node={project} className="min-w-0 flex-1" />
        {lease && lease.expires_at_ms > Date.now() && (
          <Timer className="size-3.5 text-state-progress" aria-label={leaseLabel} role="img">
            <title>{leaseLabel}</title>
          </Timer>
        )}
        <Avatar node={owner} />
        <StateSelect node={node} spec={spec} compact />
      </div>
    </article>
  );
}

function Toggle({
  pressed,
  onChange,
  children,
  tone = "default",
}: {
  pressed: boolean;
  onChange: (v: boolean) => void;
  children: React.ReactNode;
  tone?: "default" | "attention";
}) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      onClick={() => onChange(!pressed)}
      className={cn(
        "inline-flex h-9 shrink-0 items-center gap-1.5 rounded-md border px-2.5 text-[13px] font-medium whitespace-nowrap transition-colors desk:h-8 [&_svg]:size-3.5",
        pressed
          ? tone === "attention"
            ? "border-attention/45 bg-attention/12 text-attention"
            : "border-primary/45 bg-primary/10 text-foreground"
          : "border-border text-muted-foreground hover:border-border-strong hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

export default function IssueViews({
  spec,
  mode: controlledMode,
  onModeChange,
}: {
  spec: Spec;
  mode?: IssueMode;
  onModeChange?: (m: IssueMode) => void;
}) {
  const { graph, session, inspect, create, project, milestone, openDecision, graphSelection, selectGraphNode, jumpToProjectGraph, desktop = true } =
    useWork();
  const [internalMode, setInternalMode] = useState<IssueMode>(
    spec.kind === "table" ? "table" : "board",
  );
  const mode = controlledMode ?? internalMode;
  const setMode = (m: IssueMode) => (onModeChange ? onModeChange(m) : setInternalMode(m));
  const [query, setQuery] = useState(""),
    [showFilters, setShowFilters] = useState(false),
    [needsYou, setNeedsYou] = useState(false),
    [showDone, setShowDone] = useState(false);
  const [filters, setFilters] = useState<Record<string, string>>({}),
    [sort, setSort] = useState("natural"),
    [selected, setSelected] = useState<string>(),
    [over, setOver] = useState(""),
    [colLimits, setColLimits] = useState<Record<string, number>>({}),
    [tableLimit, setTableLimit] = useState(50);
  const search = useRef<HTMLInputElement>(null),
    rows = useRef(new Map<string, HTMLButtonElement>()),
    { move } = useTransition(spec);
  const fields = ["in_project", "in_milestone", "state", "kind", "owned_by", "priority"];
  const labels = ["Project", "Milestone", "State", "Kind", "Owner", "Priority"];
  const actionable = useMemo(() => splitQueue(decisionItems(graph, session)).needsYou, [graph, session]);
  const pending = useMemo(() => new Map(actionable.filter(i => i.target).map(i => [i.target!.id, i.obligation])), [actionable]);
  const decisionFor = (n: GraphNode) => pending.get(n.id);
  const all = useMemo(
    () => graph.nodes.filter((n) => n.node_type === spec.node_type),
    [graph, spec.node_type],
  );
  const value = (n: GraphNode, k: string) =>
    k === "in_project" ? projectsFor(graph, n)[0]?.id ?? "" : ["in_milestone", "owned_by"].includes(k)
      ? (related(graph, n, k)[0]?.id ?? "")
      : field(n, k);
  const family = useMemo(
    () => (project ? projectFamily(graph, project) : null),
    [graph, project],
  );
  const terminalHidden = mode !== "graph" && !showDone && !filters.state;
  const list = useMemo(() => {
    const q = query.toLowerCase();
    const out = all.filter(
      (n) =>
        (!family || family.has(value(n, "in_project"))) &&
        (!milestone || value(n, "in_milestone") === milestone) &&
        (!needsYou || pending.has(n.id)) &&
        (!terminalHidden || !isTerminal(graph, n)) &&
        Object.entries(filters).every(([k, v]) => !v || value(n, k) === v) &&
        (!q ||
          (
            n.id +
            " " +
            indexedAliases(graph, n)
              .map(([, v]) => v)
              .join(" ") +
            " " +
            nameOf(n)
          )
            .toLowerCase()
            .includes(q)),
    );
    if (sort === "priority")
      out.sort((a, b) => Number(a.fields.priority ?? 5) - Number(b.fields.priority ?? 5));
    if (sort === "title") out.sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
    return out;
  }, [all, filters, graph, milestone, project, query, sort, needsYou, terminalHidden, pending]);
  const byState = useMemo(() => {
    const grouped = new Map<string, GraphNode[]>();
    for (const n of list) {
      const s = field(n, "state") || "unassigned";
      const bucket = grouped.get(s);
      if (bucket) bucket.push(n);
      else grouped.set(s, [n]);
    }
    return grouped;
  }, [list]);
  const shown = list.slice(0, tableLimit);
  const selectedIndex = shown.findIndex((n) => n.id === selected);
  useEffect(() => {
    const handle = (e: KeyboardEvent) => {
      if (
        e.metaKey ||
        e.ctrlKey ||
        e.altKey ||
        document.querySelector("[role=dialog],[role=menu]") ||
        (e.target instanceof HTMLElement &&
          e.target.closest("input,textarea,select,[contenteditable=true]"))
      )
        return;
      if (e.key === "/") {
        e.preventDefault();
        search.current?.focus();
      }
      if (e.key === "c") {
        e.preventDefault();
        create(spec.node_type);
      }
      if (mode !== "table" || !shown.length) return;
      if (e.key === "j" || e.key === "k") {
        e.preventDefault();
        const i = Math.max(
          0,
          Math.min(shown.length - 1, selectedIndex + (e.key === "j" ? 1 : -1)),
        );
        setSelected(shown[i].id);
        rows.current.get(shown[i].id)?.focus();
      }
      if (
        e.key === "Enter" &&
        selectedIndex >= 0 &&
        document.activeElement === rows.current.get(shown[selectedIndex].id)
      ) {
        e.preventDefault();
        inspect(shown[selectedIndex]);
      }
    };
    window.addEventListener("keydown", handle);
    return () => window.removeEventListener("keydown", handle);
  });
  useEffect(() => {
    const focus = () => search.current?.focus();
    window.addEventListener(SEARCH_EVENT, focus);
    return () => window.removeEventListener(SEARCH_EVENT, focus);
  }, []);
  const activeFilters = Object.values(filters).filter(Boolean).length;
  const type = graph.ontology.node_types[spec.node_type];
  const typeStates = stateList(type);
  const itemLabel = type?.display_name || humanize(spec.node_type);
  const stateLabel = (s: string) => humanize(s).replace(/\b\w/g, c => c.toUpperCase());
  const columns = [
    ...new Set([
      ...(spec.node_type === "task" ? typeStates : []),
      ...list.map((n) => field(n, "state") || "unassigned"),
    ]),
  ].filter(
    (s) =>
      !terminalHidden ||
      !isTerminalState(type, s) ||
      (byState.get(s)?.length ?? 0) > 0,
  );
  const extraFields =
    spec.fields?.filter(
      (k) => !["title", "state", "priority", "kind", "labels", "name"].includes(k),
    ) ?? [];
  const doneCount = all.filter((n) => isTerminal(graph, n)).length;
  const needsCount = actionable.length;

  const plural = itemLabel.toLowerCase() + "s";
  return (
    <section className="flex h-full min-h-0 flex-col">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border px-3 py-2.5 desk:px-5">
        <Segmented
          label="Layout"
          value={mode}
          onValueChange={setMode}
          options={[
            { value: "board", label: "Board", icon: <Columns3 /> },
            { value: "table", label: "List", icon: <List /> },
            { value: "graph", label: "Graph", icon: <GitFork /> },
          ]}
        />
        <Toggle pressed={needsYou} onChange={setNeedsYou} tone="attention">
          <Hand />
          Needs you
          <span className="tabular-nums opacity-75">{needsCount}</span>
        </Toggle>
        {mode !== "graph" && <Toggle pressed={showDone} onChange={setShowDone}>
          {showDone ? <Eye /> : <EyeOff />}
          Show done
          {doneCount > 0 && <span className="tabular-nums opacity-75">{doneCount}</span>}
        </Toggle>}
        <Button
          variant={activeFilters ? "secondary" : "ghost"}
          size="sm"
          className="h-9 desk:h-8"
          aria-expanded={showFilters}
          onClick={() => setShowFilters(!showFilters)}
        >
          <ListFilter className="size-3.5" />
          {activeFilters > 0 ? "Filter · " + activeFilters : "Filter"}
        </Button>
        <div className="order-last flex w-full items-center gap-2 desk:order-none desk:ml-auto desk:w-auto">
          <label className="relative block min-w-0 flex-1 desk:w-64 desk:flex-none">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              ref={search}
              type="search"
              aria-label={"Search " + plural}
              placeholder={"Search " + plural}
              className="h-9 pl-8 desk:h-8"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            {desktop && !query && <Kbd className="absolute top-1/2 right-2 -translate-y-1/2">/</Kbd>}
          </label>
          <NativeSelect
            aria-label={"Sort " + plural}
            wrapperClassName="w-auto"
            className="h-9 w-[7.5rem] desk:h-8 desk:w-[8.5rem]"
            value={sort}
            onChange={(e) => setSort(e.target.value)}
          >
            <option value="natural">{desktop ? "Default order" : "Default"}</option>
            <option value="priority">Priority</option>
            <option value="title">Title</option>
          </NativeSelect>
        </div>
      </div>
      {showFilters && (
        <div className="grid shrink-0 grid-cols-2 gap-2.5 border-b border-border bg-card px-3 py-3 desk:flex desk:flex-wrap desk:items-end desk:px-5">
          {fields.map((k, i) => (
            <Label key={k} className="desk:w-40">
              {labels[i]}
              {k === "owned_by" ? <PrincipalPicker label="Owner" empty="All" value={filters[k] ?? ""}
                onChange={id => setFilters({ ...filters, [k]: id })}
                options={[...new Set(all.map(n => value(n, k)).filter(Boolean))].sort().map(id => ({
                  id, name: graph.byId.has(id) ? nameOf(graph.byId.get(id)) : id, node: graph.byId.get(id),
                }))} /> : (
              <NativeSelect
                value={filters[k] ?? ""}
                onChange={(e) => setFilters({ ...filters, [k]: e.target.value })}
              >
                <option value="">All</option>
                {[...new Set(all.map((n) => value(n, k)).filter((v) => v !== ""))]
                  .sort()
                  .map((v) => (
                    <option key={v} value={v}>
                      {graph.byId.has(v) ? nameOf(graph.byId.get(v)) : k === "kind" ? kindName(type, v) : humanize(v)}
                    </option>
                  ))}
              </NativeSelect>)}
            </Label>
          ))}
          <Button
            variant="ghost"
            size="sm"
            className="h-10 self-end desk:h-9"
            aria-label="Clear filters"
            onClick={() => setFilters({})}
          >
            <X className="size-3.5" />
            Clear
          </Button>
        </div>
      )}
      {mode === "graph" ? (
        <div className="min-h-0 flex-1 overflow-auto px-3 pt-3 desk:px-5 desk:pt-4">
          <GraphView graph={graph} scopeNodes={list} selectedNodeId={graphSelection ?? selected}
            onSelectNode={selectGraphNode ?? setSelected} onInspectNode={inspect} onJumpToProject={jumpToProjectGraph} />
        </div>
      ) : mode === "board" ? (
        <div className="grid min-h-0 flex-1 grid-flow-col auto-cols-[min(85vw,312px)] desk:auto-cols-[var(--kanban-col-width)] snap-x snap-mandatory gap-3 overflow-x-auto overflow-y-hidden px-3 py-3 desk:snap-none desk:px-5 desk:py-4">
          {columns.map((state) => {
            const items = byState.get(state) ?? [];
            const cap = colLimits[state] ?? 30;
            const visible = items.slice(0, cap);
            return (
              <section
                className={cn(
                  "flex h-full min-h-0 w-full min-w-0 snap-start flex-col overflow-hidden rounded-lg",
                  over === state && "bg-primary/5 outline-1 outline-dashed outline-primary/50",
                )}
                key={state}
                aria-label={stateLabel(state)}
                onDragOver={(e) => {
                  if (e.dataTransfer.types.includes("text/plug-node")) {
                    e.preventDefault();
                    setOver(state);
                  }
                }}
                onDragLeave={() => setOver("")}
                onDrop={(e) => {
                  e.preventDefault();
                  setOver("");
                  const n = graph.byId.get(e.dataTransfer.getData("text/plug-node"));
                  if (n && field(n, "state") !== state) void move(n, state);
                }}
              >
                <div className="flex h-9 shrink-0 items-center gap-2 px-1">
                  <StatusIcon state={state} />
                  <h2 className="text-[13px] font-semibold text-foreground">{stateLabel(state)}</h2>
                  <span className="text-xs text-muted-foreground tabular-nums">{items.length}</span>
                  {state === initialState(type) && (
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      className="ml-auto size-7"
                      aria-label={"Quick create " + itemLabel.toLowerCase()}
                      onClick={() => create(spec.node_type)}
                    >
                      <Plus className="size-4" />
                    </Button>
                  )}
                </div>
                <div className="grid min-h-0 min-w-0 flex-1 auto-rows-max grid-cols-1 content-start gap-2 overflow-x-hidden overflow-y-auto [scrollbar-gutter:stable] pb-2">
                  {visible.map((n) => (
                    <IssueCard key={n.id} node={n} spec={spec} decision={decisionFor(n)} />
                  ))}
                  {items.length > cap && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setColLimits({ ...colLimits, [state]: cap + 40 })}
                    >
                      Show more ({items.length - cap} remaining)
                    </Button>
                  )}
                  {!items.length && (
                    <p className="rounded-lg border border-dashed border-border px-3 py-6 text-center text-xs text-faint-foreground">
                      No {plural}
                    </p>
                  )}
                </div>
              </section>
            );
          })}
        </div>
      ) : (
        <div className="min-h-0 flex-1 overflow-auto">
          <table className="w-full border-collapse text-[13px]">
            <thead className="sticky top-0 z-[1] bg-background">
              <tr className="border-b border-border text-left text-xs text-muted-foreground">
                <th className="px-3 py-2 font-medium desk:pl-5">{itemLabel}</th>
                <th className="px-2 py-2 font-medium">State</th>
                <th className="px-2 py-2 font-medium">Priority</th>
                <th className="hidden px-2 py-2 font-medium desk:table-cell">Project</th>
                <th className="hidden px-2 py-2 font-medium desk:table-cell">Kind</th>
                <th className="px-2 py-2 pr-3 font-medium desk:pr-5">Owner</th>
                {extraFields.map((k) => (
                  <th key={k} className="hidden px-2 py-2 font-medium desk:table-cell">
                    {humanize(k)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {shown.map((n) => {
                const decision = decisionFor(n);
                const project = projectsFor(graph, n)[0];
                return (
                  <tr
                    key={n.id}
                    className={cn(
                      "border-b border-border align-top transition-colors hover:bg-accent/60",
                      selected === n.id && "bg-accent",
                    )}
                  >
                    <td className="w-full max-w-0 px-3 py-2 desk:pl-5">
                      <button
                        type="button"
                        className="grid w-full gap-1 rounded-sm text-left focus-visible:outline-offset-1"
                        ref={(el) => {
                          if (el) rows.current.set(n.id, el);
                          else rows.current.delete(n.id);
                        }}
                        onFocus={() => setSelected(n.id)}
                        onClick={() => inspect(n)}
                      >
                        <span className="text-[14px] leading-snug font-medium whitespace-normal text-foreground desk:text-[13.5px]">
                          {nameOf(n)}
                        </span>
                        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                          <Ticket>{ticket(n)}</Ticket>
                          <ProjectLabel node={project} className="desk:hidden" />
                        </span>
                      </button>
                      {decision && (
                        <NeedsYouBadge
                          className="mt-1.5"
                          onClick={
                            openDecision ? () => openDecision(decision.id) : undefined
                          }
                        />
                      )}
                    </td>
                    <td className="px-2 py-1.5">
                      <StateSelect node={n} spec={spec} compact={!desktop} />
                    </td>
                    <td className="px-2 py-2">
                      <Priority node={n} />
                    </td>
                    <td className="hidden max-w-[12rem] px-2 py-2 desk:table-cell">
                      <ProjectLabel node={project} />
                    </td>
                    <td className="hidden px-2 py-2 desk:table-cell">
                      <Kind node={n} />
                    </td>
                    <td className="px-2 py-2 pr-3 desk:pr-5">
                      <Avatar full={desktop} node={related(graph, n, "owned_by")[0]} />
                    </td>
                    {extraFields.map((k) => (
                      <td key={k} className="hidden px-2 py-2 text-muted-foreground desk:table-cell">
                        {field(n, k) || "—"}
                      </td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
          {list.length > tableLimit && (
            <Button variant="ghost" size="sm" className="m-3" onClick={() => setTableLimit((n) => n + 60)}>
              Show more ({list.length - tableLimit} remaining)
            </Button>
          )}
          {!list.length && <Empty>No matching {plural}</Empty>}
        </div>
      )}
    </section>
  );
}

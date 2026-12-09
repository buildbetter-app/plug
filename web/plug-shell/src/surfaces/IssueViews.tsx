import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowDownWideNarrow,
  Columns3,
  Filter,
  GripVertical,
  Layers,
  List,
  Plus,
  Search,
  Timer,
  X,
} from "lucide-react";
import type { GraphNode, Spec } from "../api/types";
import {
  field,
  humanize,
  indexedAliases,
  nameOf,
  related,
  states,
  ticket,
  transitions,
} from "../model";
import {
  Avatar,
  Empty,
  Kind,
  Milestone,
  Priority,
  StatusIcon,
} from "../components/UI";
import { useWork } from "../workspace";

function useTransition(spec: Spec) {
  const { client, graph, run } = useWork();
  const options = (n: GraphNode) =>
    transitions(
      graph.ontology.node_types[n.node_type],
      field(n, "state"),
    ).filter((t) => !spec.actions?.length || spec.actions.includes(t.action));
  const move = (node: GraphNode, to: string) =>
    run(async () => {
      const t = options(node).find((t) => t.to === to);
      if (!t)
        throw new Error(
          "No transition from " +
            humanize(field(node, "state")) +
            " to " +
            humanize(to),
        );
      await client.command("std.state_machine", "transition", {
        node_id: node.id,
        action: t.action,
        to_state: to,
      });
    });
  return { options, move };
}
function StateSelect({ node, spec }: { node: GraphNode; spec: Spec }) {
  const { options, move } = useTransition(spec),
    state = field(node, "state");
  return (
    <label className="stateSelect" title="Change state">
      <StatusIcon state={state} />
      <select
        aria-label={"State for " + nameOf(node)}
        value={state}
        onChange={(e) => void move(node, e.target.value)}
      >
        <option value={state}>{humanize(state) || "No state"}</option>
        {options(node).map((t) => (
          <option key={t.action + t.to} value={t.to}>
            {humanize(t.to)}
          </option>
        ))}
      </select>
    </label>
  );
}
function IssueCard({ node, spec }: { node: GraphNode; spec: Spec }) {
  const { graph, inspect } = useWork(),
    owner = related(graph, node, "owned_by")[0],
    milestone = related(graph, node, "in_milestone")[0];
  const lease = graph.leases.get(node.id),
    project = related(graph, node, "in_project")[0];
  return (
    <article
      className="issueCard"
      draggable
      onDragStart={(e) => {
        e.dataTransfer.setData("text/plug-node", node.id);
        e.dataTransfer.effectAllowed = "move";
      }}
    >
      <div className="cardTop">
        <span className="ticket">{ticket(node)}</span>
        <Priority node={node} />
      </div>
      <button className="cardTitle" onClick={() => inspect(node)}>
        {nameOf(node)}
      </button>
      <div className="cardMeta">
        <Kind node={node} />
        {milestone && <Milestone name={nameOf(milestone)} />}
      </div>
      {spec.fields
        ?.filter(
          (k) =>
            !["title", "name", "state", "kind", "priority"].includes(k),
        )
        .map((k) => (
          <small key={k}>
            {humanize(k)} · {field(node, k) || "—"}
          </small>
        ))}
      <div className="cardFoot">
        <span className="projectLabel">
          <Layers size={12} />
          {project ? nameOf(project) : "Unassigned"}
        </span>
        <span className="inline">
          {lease && lease.expires_at_ms > Date.now() && (
            <Timer size={13} className="lease" aria-label="Active work lease">
              <title>Active work lease</title>
            </Timer>
          )}
          <Avatar node={owner} />
        </span>
      </div>
      <div className="cardTransition">
        <StateSelect node={node} spec={spec} />
      </div>
    </article>
  );
}
export default function IssueViews({ spec }: { spec: Spec }) {
  const { graph, inspect, create, project, milestone } = useWork();
  const [mode, setMode] = useState(spec.kind),
    [query, setQuery] = useState(""),
    [showFilters, setShowFilters] = useState(false);
  const [filters, setFilters] = useState<Record<string, string>>({}),
    [sort, setSort] = useState("natural"),
    [selected, setSelected] = useState<string>(),
    [over, setOver] = useState(""),
    [colLimits, setColLimits] = useState<Record<string, number>>({}),
    [tableLimit, setTableLimit] = useState(50);
  const search = useRef<HTMLInputElement>(null),
    rows = useRef(new Map<string, HTMLButtonElement>()),
    { move } = useTransition(spec);
  const fields = [
    "in_project",
    "in_milestone",
    "state",
    "kind",
    "owned_by",
    "priority",
  ];
  const labels = ["Project", "Milestone", "State", "Kind", "Owner", "Priority"];
  const all = useMemo(
    () => graph.nodes.filter((n) => n.node_type === spec.node_type),
    [graph, spec.node_type],
  );
  const value = (n: GraphNode, k: string) =>
    ["in_project", "in_milestone", "owned_by"].includes(k)
      ? (related(graph, n, k)[0]?.id ?? "")
      : field(n, k);
  const list = useMemo(() => {
    const q = query.toLowerCase();
    const out = all.filter(
      (n) =>
        (!project || value(n, "in_project") === project) &&
        (!milestone || value(n, "in_milestone") === milestone) &&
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
      out.sort(
        (a, b) => Number(a.fields.priority ?? 5) - Number(b.fields.priority ?? 5),
      );
    if (sort === "title") out.sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
    return out;
  }, [all, filters, graph, milestone, project, query, sort]);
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
  const selectedIndex = list.findIndex((n) => n.id === selected);
  useEffect(() => {
    const handle = (e: KeyboardEvent) => {
      if (
        e.metaKey ||
        e.ctrlKey ||
        e.altKey ||
        document.querySelector("dialog[open]") ||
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
      if (mode !== "table" || !list.length) return;
      if (e.key === "j" || e.key === "k") {
        e.preventDefault();
        const i = Math.max(
          0,
          Math.min(list.length - 1, selectedIndex + (e.key === "j" ? 1 : -1)),
        );
        setSelected(list[i].id);
        rows.current.get(list[i].id)?.focus();
      }
      if (
        e.key === "Enter" &&
        selectedIndex >= 0 &&
        document.activeElement === rows.current.get(list[selectedIndex].id)
      ) {
        e.preventDefault();
        inspect(list[selectedIndex]);
      }
    };
    window.addEventListener("keydown", handle);
    return () => window.removeEventListener("keydown", handle);
  });
  const activeFilters = Object.values(filters).filter(Boolean).length;
  const columns = [
    ...new Set([
      ...(spec.node_type === "task" ? states : []),
      ...list.map((n) => field(n, "state") || "unassigned"),
    ]),
  ];
  return (
    <section className="issues">
      <div className="viewTools">
        <div className="segments">
          <button
            aria-pressed={mode === "board"}
            onClick={() => setMode("board")}
          >
            <Columns3 />
            Board
          </button>
          <button
            aria-pressed={mode === "table"}
            onClick={() => setMode("table")}
          >
            <List />
            List
          </button>
        </div>
        <span className="divider" />
        <button
          className={"quiet " + (activeFilters ? "accent" : "")}
          aria-expanded={showFilters}
          onClick={() => setShowFilters(!showFilters)}
        >
          <Filter size={14} />
          Filter{activeFilters > 0 && " · " + activeFilters}
        </button>
        <div className="toolSpacer" />
        <label className="search">
          <Search size={15} />
          <input
            ref={search}
            aria-label="Search issues"
            placeholder="Search issues"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <kbd>/</kbd>
        </label>
        <label className="sort">
          <ArrowDownWideNarrow size={15} />
          <select
            aria-label="Sort issues"
            value={sort}
            onChange={(e) => setSort(e.target.value)}
          >
            <option value="natural">Default order</option>
            <option value="priority">Priority</option>
            <option value="title">Title</option>
          </select>
        </label>
      </div>
      {showFilters && (
        <div className="filters">
          {fields.map((k, i) => (
            <label key={k}>
              {labels[i]}
              <select
                value={filters[k] ?? ""}
                onChange={(e) =>
                  setFilters({ ...filters, [k]: e.target.value })
                }
              >
                <option value="">All</option>
                {[
                  ...new Set(
                    all.map((n) => value(n, k)).filter((v) => v !== ""),
                  ),
                ]
                  .sort()
                  .map((v) => (
                    <option key={v} value={v}>
                      {graph.byId.has(v)
                        ? nameOf(graph.byId.get(v))
                        : humanize(v)}
                    </option>
                  ))}
              </select>
            </label>
          ))}
          <button aria-label="Clear filters" onClick={() => setFilters({})}>
            <X size={14} />
          </button>
        </div>
      )}
      {mode === "board" ? (
        <div className="board">
          {columns.map((state) => {
            const items = byState.get(state) ?? [];
            const cap = colLimits[state] ?? 30;
            const visible = items.slice(0, cap);
            return (
              <section
                className={"column " + (over === state ? "dragOver" : "")}
                key={state}
                aria-label={humanize(state)}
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
                  const n = graph.byId.get(
                    e.dataTransfer.getData("text/plug-node"),
                  );
                  if (n && field(n, "state") !== state) void move(n, state);
                }}
              >
                <div className="columnHead">
                  <StatusIcon state={state} />
                  <h2>{humanize(state)}</h2>
                  <span className="count">{items.length}</span>
                  {state === "open" && (
                    <button
                      className="icon"
                      aria-label="Quick create issue"
                      onClick={() => create(spec.node_type)}
                    >
                      <Plus size={15} />
                    </button>
                  )}
                </div>
                {visible.map((n) => (
                  <IssueCard key={n.id} node={n} spec={spec} />
                ))}
                {items.length > cap && (
                  <button
                    className="bare"
                    onClick={() =>
                      setColLimits({ ...colLimits, [state]: cap + 40 })
                    }
                  >
                    Show more ({items.length - cap} remaining)
                  </button>
                )}
                {!items.length && <p className="columnEmpty">No issues</p>}
              </section>
            );
          })}
        </div>
      ) : (
        <div className="tableScroll">
          <table>
            <thead>
              <tr>
                <th>Issue</th>
                <th>State</th>
                <th>Priority</th>
                <th>Kind</th>
                <th>Owner</th>
                {spec.fields
                  ?.filter(
                    (k) => !["title", "state", "priority", "kind"].includes(k),
                  )
                  .map((k) => (
                    <th key={k}>{humanize(k)}</th>
                  ))}
              </tr>
            </thead>
            <tbody>
              {list.slice(0, tableLimit).map((n) => (
                <tr key={n.id} className={selected === n.id ? "selected" : ""}>
                  <td>
                    <button
                      className="issueRow"
                      ref={(el) => {
                        if (el) rows.current.set(n.id, el);
                        else rows.current.delete(n.id);
                      }}
                      onFocus={() => setSelected(n.id)}
                      onClick={() => inspect(n)}
                    >
                      <GripVertical size={12} />
                      <span className="ticket">{ticket(n)}</span>
                      {nameOf(n)}
                    </button>
                  </td>
                  <td>
                    <StateSelect node={n} spec={spec} />
                  </td>
                  <td>
                    <Priority node={n} />
                  </td>
                  <td>
                    <Kind node={n} />
                  </td>
                  <td>
                    <Avatar full node={related(graph, n, "owned_by")[0]} />
                  </td>
                  {spec.fields
                    ?.filter(
                      (k) =>
                        !["title", "state", "priority", "kind"].includes(k),
                    )
                    .map((k) => (
                      <td key={k}>{field(n, k) || "—"}</td>
                    ))}
                </tr>
              ))}
            </tbody>
          </table>
          {list.length > tableLimit && (
            <button
              className="bare"
              onClick={() => setTableLimit((n) => n + 60)}
            >
              Show more ({list.length - tableLimit} remaining)
            </button>
          )}
          {!list.length && <Empty>No matching issues</Empty>}
        </div>
      )}
    </section>
  );
}

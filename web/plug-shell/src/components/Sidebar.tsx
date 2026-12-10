import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, Workflow, Cable, ChevronDown, ChevronRight, Columns3, Flag, Folder, GitPullRequest, Hand, Layers, Plus, Wrench } from "lucide-react";
import type { GraphNode, Session } from "../api/types";
import { cn } from "../lib/utils";
import { field, nameOf, related, typeLabel, type Graph } from "../model";
import type { View, Route, ProjectTab } from "../route";
import { compareProjects, handleProjectShortcut, ProjectMenu, reorderProject, setProjectArchived, useProjectDrag, type UndoProjectMove } from "../projects";
import { useWork, type Work } from "../workspace";
import { Avatar, Principal, StatusIcon } from "./UI";
import { Button } from "./ui/button";
import { CountBadge } from "./ui/badge";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuItem } from "./ui/dropdown-menu";
import { Collapsible, CollapsibleTrigger, CollapsibleContent } from "./ui/collapsible";

export function CreateMenu({ project, milestone, create, label, full = false }: {
  project: string; milestone?: string; create: Work["create"]; label: string; full?: boolean;
}) {
  const task = typeLabel(useWork().graph.ontology, "task");
  const options = milestone ? [["task", task]] : [
    ["project", "Subproject"], ["milestone", "Milestone"], ["task", task], ...(full ? [["decision", "Decision"]] : []),
  ];
  return <DropdownMenu>
    <DropdownMenuTrigger asChild>
      <Button variant={full ? "outline" : "ghost"} size={full ? "sm" : "icon-sm"} aria-label={label}
        className={full ? undefined : "size-6 shrink-0 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 data-[state=open]:opacity-100 max-desk:opacity-100"}>
        <Plus />{full && "New"}
      </Button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end">
      {options.map(([type, title]) => <DropdownMenuItem key={type} onSelect={() => create(type, { project, milestone })}>{title}</DropdownMenuItem>)}
    </DropdownMenuContent>
  </DropdownMenu>;
}

export function NavItem({
  icon,
  label,
  active,
  count,
  onClick,
  className,
}: {
  icon: React.ReactNode;
  label: string;
  active?: boolean;
  count?: number;
  onClick: () => void;
  className?: string;
}) {
  return (
    <button
      type="button"
      aria-current={active ? "page" : undefined}
      onClick={onClick}
      className={cn(
        "flex h-8 w-full items-center gap-2.5 rounded-md px-2 text-left text-[13px] font-medium text-subtle-foreground transition-colors hover:bg-accent hover:text-foreground [&>svg]:size-4 [&>svg]:shrink-0 [&>svg]:text-muted-foreground",
        active && "bg-accent text-foreground [&>svg]:text-foreground",
        className,
      )}
    >
      {icon}
      <span className="min-w-0 flex-1 truncate">{label}</span>
      {count !== undefined && <CountBadge count={count} />}
    </button>
  );
}

export function GroupLabel({ children }: { children: React.ReactNode }) {
  return (
    <h3 className="px-2 pt-4 pb-1 text-[11px] font-semibold tracking-[0.06em] text-faint-foreground uppercase">
      {children}
    </h3>
  );
}

export const byName = (a: GraphNode, b: GraphNode) =>
  nameOf(a).localeCompare(nameOf(b), undefined, { numeric: true, sensitivity: "base" });

export function OrphanMilestones({ milestones, selected, choose, create }: {
  milestones: GraphNode[]; selected: string; choose: (id: string) => void; create: Work["create"];
}) {
  if (!milestones.length) return null;
  return <>
    <GroupLabel>Milestones</GroupLabel>
    {milestones.map(m => <div key={m.id} className="group flex min-h-8 items-center rounded-md px-2 hover:bg-accent">
      <Flag className="mr-2 size-3.5 shrink-0 text-muted-foreground" />
      <button title={nameOf(m)} aria-current={selected === m.id ? "page" : undefined}
        className="line-clamp-2 min-w-0 flex-1 py-1 text-left" onClick={() => choose(m.id)}>{nameOf(m)}</button>
      <CreateMenu project="" milestone={m.id} create={create} label={"Create in " + nameOf(m)} />
    </div>)}
  </>;
}

export function ProjectTree({
  graph,
  selectedProject,
  selectedMilestone,
  chooseProject,
  chooseMilestone,
  inspectNode,
  create,
  touch,
}: {
  graph: Graph;
  selectedProject: string;
  selectedMilestone: string;
  chooseProject: (id: string) => void;
  chooseMilestone: (projectId: string, milestoneId: string) => void;
  create: Work["create"];
  inspectNode: (node: GraphNode) => void;
  touch?: boolean;
}) {
  // Explicit user overrides: projectId -> expanded boolean; "m:<projectId>" for milestone sub-group;
  // "t:<milestoneId>" for tasks inside a milestone.
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const {client, run} = useWork();
  const [undo, setUndo] = useState<UndoProjectMove>();
  const moved = (action: UndoProjectMove) => setUndo(() => action);
  const expand = useCallback((id: string) => setExpanded(prev => prev[id] ? prev : {...prev, [id]: true}), []);
  const drag = useProjectDrag(moved, expand);
  const projects = useMemo(
    () => graph.nodes.filter((n) => n.node_type === "project").sort(compareProjects),
    [graph],
  );

  // Auto-expand ancestors of the active project or milestone so the selected scope is visible.
  const activeAncestors = useMemo(() => {
    const set = new Set<string>();
    const addParents = (startId: string) => {
      let cur = graph.byId.get(startId);
      while (cur && !set.has(cur.id)) {
        set.add(cur.id);
        cur = related(graph, cur, "parent_project")[0];
      }
    };
    if (selectedProject) addParents(selectedProject);
    if (selectedMilestone) {
      const m = graph.byId.get(selectedMilestone);
      if (m) {
        const owner = related(graph, m, "in_project").find((p) => p.node_type === "project");
        if (owner) {
          addParents(owner.id);
          set.add("m:" + owner.id);
        }
      }
    }
    return set;
  }, [graph, selectedProject, selectedMilestone]);

  const toggle = (key: string, current: boolean) =>
    setExpanded((prev) => ({ ...prev, [key]: !current }));

  const renderMilestone = (projectId: string, m: GraphNode, depth: number) => {
    const tasks = related(graph, m, "in_milestone", "in")
      .filter((n) => n.node_type === "task")
      .sort(byName);
    const taskKey = "t:" + m.id;
    const tasksOpen = expanded[taskKey] ?? false;
    const isSelected = selectedMilestone === m.id;
    return (
      <div key={m.id}>
        <div
          className={cn(
            "group flex items-center gap-1 rounded-md pr-1.5 transition-colors hover:bg-accent",
            touch ? "min-h-11" : "min-h-8",
            isSelected && "bg-accent",
          )}
          style={{ paddingLeft: 4 + depth * 14 }}
        >
          {tasks.length > 0 ? (
            <button
              type="button"
              aria-label={"Expand milestone " + nameOf(m)}
              aria-expanded={tasksOpen}
              className="inline-flex size-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:text-foreground"
              onClick={() => toggle(taskKey, tasksOpen)}
            >
              {tasksOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
            </button>
          ) : (
            <span className="inline-flex size-6 shrink-0 items-center justify-center text-muted-foreground">
              <Flag className="size-3" />
            </span>
          )}
          <button
            type="button"
            aria-current={isSelected ? "true" : undefined}
            title={nameOf(m)}
            className={cn(
              "flex min-w-0 flex-1 items-center gap-1.5 text-left font-medium",
              touch ? "text-[14px]" : "text-[12.5px]",
              isSelected ? "text-foreground" : "text-subtle-foreground group-hover:text-foreground",
            )}
            onClick={() => chooseMilestone(projectId, m.id)}
          >
            {tasks.length > 0 && <Flag className="size-3 shrink-0 text-muted-foreground" />}
            <span className="line-clamp-2 min-w-0 flex-1 py-1">{nameOf(m)}</span>
          </button>
          <CreateMenu project={projectId} milestone={m.id} create={create} label={"Create in " + nameOf(m)} />
          {tasks.length > 0 && (
            <span className="shrink-0 text-[11px] text-faint-foreground tabular-nums">
              {tasks.length}
            </span>
          )}
        </div>
        {tasksOpen && tasks.length > 0 && (
          <div className="grid gap-0.5 py-0.5">
            {tasks.map((t) => (
              <button
                key={t.id}
                type="button"
                title={nameOf(t)}
                onClick={() => inspectNode(t)}
                className={cn(
                  "flex w-full items-center gap-1.5 rounded-md pr-2 text-left text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                  touch ? "min-h-10 text-[13.5px]" : "h-7 text-[12px]",
                )}
                style={{ paddingLeft: 12 + (depth + 1) * 14 }}
              >
                <StatusIcon state={field(t, "state")} />
                <span className="min-w-0 flex-1 truncate">{nameOf(t)}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    );
  };

  const render = (n: GraphNode, ancestors: string[], depth: number): React.ReactNode => {
    if (ancestors.includes(n.id)) return null;
    const subprojects = related(graph, n, "parent_project", "in")
      .filter((c) => c.node_type === "project" && c.fields.archived !== true)
      .sort(compareProjects);
    const milestones = related(graph, n, "in_project", "in")
      .filter((m) => m.node_type === "milestone")
      .sort(byName);
    const hasSubprojects = subprojects.length > 0;
    const hasMilestones = milestones.length > 0;
    const hasChildren = hasSubprojects || hasMilestones;

    // Subproject trees default open so hierarchy is immediately visible;
    // milestone-only projects default collapsed until expanded (or when selected).
    const defaultOpen = hasSubprojects || activeAncestors.has(n.id);
    const open = expanded[n.id] ?? defaultOpen;

    const msGroupKey = "m:" + n.id;
    const msGroupOpen = expanded[msGroupKey] ?? activeAncestors.has(msGroupKey);

    const managers = ["human_manager", "agent_manager"].flatMap((k) =>
      related(graph, n, k).map((m) => (
        <Avatar key={k + m.id} node={m} size="xs" title={k.replace("_", " ") + " · " + nameOf(m)} />
      )),
    );

    const isSelected = selectedProject === n.id && !selectedMilestone;
    return (
      <div key={n.id}>
        <div {...drag.rowProps(n)}
          onKeyDown={event => handleProjectShortcut(event, direction => void run(async () => {
            const action = await reorderProject(client, graph, n, direction);
            if (action) moved(action);
          }))}
          className={cn(
            "group flex items-center gap-1 rounded-md pr-1.5 transition-colors hover:bg-accent",
            touch ? "min-h-11" : "min-h-8",
            isSelected && "bg-accent",
          )}
          // Reserve room for the project name and actions in a narrow tree.
          style={{ paddingLeft: `clamp(4px, calc(100% - 11rem), ${4 + depth * 14}px)` }}
        >
          {hasChildren ? (
            <button
              type="button"
              aria-label={"Toggle " + nameOf(n)}
              aria-expanded={open}
              className="inline-flex size-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:text-foreground"
              onClick={() => toggle(n.id, open)}
            >
              {open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
            </button>
          ) : (
            <span className="inline-flex size-6 shrink-0 items-center justify-center text-muted-foreground">
              <Folder className="size-3.5" />
            </span>
          )}
          <button
            type="button"
            aria-current={isSelected ? "true" : undefined}
            title={nameOf(n)}
            className={cn(
              "min-w-0 flex-1 truncate text-left font-medium",
              touch ? "text-[15px]" : "text-[13px]",
              isSelected || selectedProject === n.id
                ? "text-foreground"
                : "text-subtle-foreground group-hover:text-foreground",
            )}
            onClick={() => chooseProject(n.id)}
          >
            {nameOf(n)}
          </button>
          {hasMilestones && !open && (
            <button
              type="button"
              aria-label={"Show " + milestones.length + " milestones in " + nameOf(n)}
              title={milestones.length + " milestone" + (milestones.length === 1 ? "" : "s")}
              onClick={() => toggle(n.id, open)}
              className="inline-flex shrink-0 items-center gap-0.5 rounded px-1 py-0.5 text-[10px] font-medium text-muted-foreground hover:bg-secondary hover:text-foreground tabular-nums"
            >
              <Flag className="size-2.5" />
              {milestones.length}
            </button>
          )}
          <CreateMenu project={n.id} create={create} label={"Create in " + nameOf(n)} />
          {managers.length > 0 && <span className="flex shrink-0 -space-x-1">{managers}</span>}
          <ProjectMenu project={n} onMoved={moved} />
        </div>
        {open && hasChildren && (
          <div>
            {subprojects.map((c) => render(c, [...ancestors, n.id], depth + 1))}
            {hasMilestones &&
              (hasSubprojects ? (
                <div>
                  <button
                    type="button"
                    aria-label={"Toggle milestones in " + nameOf(n)}
                    aria-expanded={msGroupOpen}
                    onClick={() => toggle(msGroupKey, msGroupOpen)}
                    className={cn(
                      "flex w-full items-center gap-1 rounded-md pr-2 text-left text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                      touch ? "min-h-10 text-[13.5px]" : "h-7 text-[12px]",
                    )}
                    style={{ paddingLeft: 4 + (depth + 1) * 14 }}
                  >
                    <span className="inline-flex size-6 shrink-0 items-center justify-center">
                      {msGroupOpen ? (
                        <ChevronDown className="size-3" />
                      ) : (
                        <ChevronRight className="size-3" />
                      )}
                    </span>
                    <Flag className="size-3 shrink-0" />
                    <span className="min-w-0 flex-1 truncate font-medium">Milestones</span>
                    <span className="text-[11px] text-faint-foreground tabular-nums">
                      {milestones.length}
                    </span>
                  </button>
                  {msGroupOpen &&
                    milestones.map((m) => renderMilestone(n.id, m, depth + 2))}
                </div>
              ) : (
                milestones.map((m) => renderMilestone(n.id, m, depth + 1))
              ))}
          </div>
        )}
      </div>
    );
  };
  const archived = projects.filter(n => n.fields.archived === true);
  if (!projects.length)
    return <p className="px-2 py-1 text-xs text-muted-foreground">No projects</p>;
  return (
    <>
      {undo && <div role="status" className="sticky top-0 z-10 flex items-center gap-1 rounded border border-border bg-popover p-2 text-xs">
        Project moved <Button size="xs" onClick={async () => { if (await run(undo)) setUndo(undefined); }}>Undo</Button>
        <Button size="xs" variant="ghost" onClick={() => setUndo(undefined)}>Dismiss</Button>
      </div>}
      {drag.showTopLevel && <div {...drag.topLevelProps} className="rounded border border-dashed p-2 text-xs">Move to top level</div>}
      {projects
        .filter(n => n.fields.archived !== true && !related(graph, n, "parent_project").some(p => p.node_type === "project" && p.fields.archived !== true))
        .map((n) => render(n, [], 0))}
      {!!archived.length && <Collapsible>
        <CollapsibleTrigger className="px-2 py-1 text-xs">Archived ({archived.length})</CollapsibleTrigger>
        <CollapsibleContent>{archived.map(n => <div key={n.id} className="flex min-w-0 items-center gap-1 pr-1.5 pl-2">
          <button className="min-w-0 flex-1 truncate text-left text-xs" onClick={() => chooseProject(n.id)}>{nameOf(n)}</button>
          <Button variant="ghost" size="xs" aria-label={"Restore " + nameOf(n)} onClick={() => void run(() => setProjectArchived(client, n, false))}>Restore</Button>
          <ProjectMenu project={n} onMoved={moved} />
        </div>)}</CollapsibleContent>
      </Collapsible>}
    </>
  );
}

export function Sidebar({ side = "left", hasSubscriptions, graph, session, view, route, spacePicker, tools, orphanMilestones, needsYou, inspect, go, setScope, openProject, create }: {
  side?: "left" | "right"; hasSubscriptions: boolean; graph: Graph | null; session: Session; view?: View; route: Route; spacePicker: React.ReactNode;
  tools: React.ReactNode; orphanMilestones: GraphNode[]; needsYou: number; inspect: Work["inspect"];
  go: (view: View) => void; setScope: (scope: Partial<Pick<Route, "project" | "milestone">>) => void;
  openProject: (id: string, tab?: ProjectTab, milestone?: string) => void; create: Work["create"];
}) {
  const clamp = (w: number) => Math.min(480, Math.max(200, Math.round(w)));
  const [width, setWidth] = useState(() => {
    const stored = Number(localStorage.getItem("plug.sidebar.width"));
    return Number.isFinite(stored) && stored > 0 ? clamp(stored) : 268;
  });
  const resize = (w: number) => setWidth(clamp(w));
  useEffect(() => { localStorage.setItem("plug.sidebar.width", String(width)); }, [width]);
  return (
    <aside style={{ width }} className={cn("relative flex shrink-0 flex-col border-window bg-sidebar", side === "left" ? "border-r" : "border-l")}>
      <div className="flex h-12 shrink-0 items-center gap-1.5 px-3">
        <span className="inline-flex size-[21px] shrink-0 items-center justify-center rounded-[5px] bg-foreground text-background">
          <Cable className="size-3.5" />
        </span>
        {spacePicker}
      </div>
      <nav aria-label="Workspace" className="min-h-0 flex-1 overflow-y-auto px-2 pb-3">
        <div className="grid gap-0.5 pt-1">
          <NavItem
            icon={<Hand />}
            label="Decisions"
            count={needsYou}
            active={view?.name === "decisions"}
            onClick={() => go({ name: "decisions" })}
          />
          <NavItem
            icon={<Columns3 />}
            label={typeLabel(graph?.ontology, "task") + "s"}
            active={view?.name === "work"}
            onClick={() =>
              go({ name: "work", mode: view?.name === "work" ? view.mode : "board" })
            }
          />
          <NavItem icon={<Activity />} label="Activity" active={view?.name === "activity"} onClick={() => go({name: "activity"})} />
          {hasSubscriptions && <NavItem icon={<Workflow />} label="Automations" active={view?.name === "automations"} onClick={() => go({name: "automations"})} />}
          <NavItem
            icon={<GitPullRequest />}
            label="Releases & Milestones"
            active={view?.name === "releases"}
            onClick={() => go({ name: "releases" })}
          />
        </div>
        <GroupLabel>Projects</GroupLabel>
        <NavItem
          icon={<Layers />}
          label="All projects"
          active={!route.project && !route.milestone}
          onClick={() => setScope({})}
        />
        {graph && (
          <ProjectTree
            graph={graph}
            selectedProject={route.project}
            selectedMilestone={route.milestone}
            create={create}
            chooseProject={id => openProject(id)}
            chooseMilestone={(id, m) => openProject(id, "work", m)}
            inspectNode={inspect}
          />
        )}
        <OrphanMilestones milestones={orphanMilestones} selected={route.milestone} create={create}
          choose={id => setScope({ milestone: route.milestone === id ? "" : id })} />
      </nav>
      <Collapsible className="shrink-0 border-t border-border px-2 py-1.5">
        <CollapsibleTrigger className="h-8 px-2 text-xs text-muted-foreground">
          <Wrench className="size-3.5" />
          Workspace tools
        </CollapsibleTrigger>
        <CollapsibleContent className="pb-1">{tools}</CollapsibleContent>
      </Collapsible>
      <div className="flex h-12 shrink-0 items-center gap-2 border-t border-border px-3">
        <Principal
          node={session.principal_node}
          id={session.actor!.id}
          provider={session.actor!.authentication_plugin}
        />
      </div>
      <div role="separator" tabIndex={0} aria-label="Resize sidebar" aria-orientation="vertical"
        aria-valuemin={200} aria-valuemax={480} aria-valuenow={width}
        className={cn("absolute inset-y-0 z-10 w-2 cursor-col-resize touch-none select-none hover:bg-primary/15 focus-visible:bg-primary/20", side === "left" ? "-right-1" : "-left-1")}
        onPointerDown={e => { if (e.button === 0) { e.preventDefault(); e.currentTarget.setPointerCapture(e.pointerId); } }}
        onPointerMove={e => { if (e.currentTarget.hasPointerCapture(e.pointerId)) {
          const rect = e.currentTarget.parentElement!.getBoundingClientRect();
          resize(side === "left" ? e.clientX - rect.left : rect.right - e.clientX);
        } }}
        onPointerUp={e => { if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId); }}
        onDoubleClick={() => resize(268)}
        onKeyDown={e => {
          if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
          e.preventDefault();
          resize(width + ((e.key === "ArrowRight") === (side === "left") ? 8 : -8));
        }}
      />
    </aside>
  );

}

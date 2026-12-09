import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Blocks,
  Bot,
  Box,
  Cable,
  ChevronDown,
  ChevronRight,
  Columns3,
  Flag,
  Folder,
  GitPullRequest,
  Hand,
  Layers,
  LogOut,
  Menu,
  Moon,
  Plus,
  Search,
  SlidersHorizontal,
  Sun,
  Wrench,
  X,
} from "lucide-react";
import { PlugClient } from "./api/plugClient";
import type { GraphNode, LiveStatus, Session, Spec } from "./api/types";
import { AuthGate, PasskeyStepUp, type StepRequest } from "./components/AuthGate";
import NewSurface from "./components/NewSurface";
import { Empty, Principal, StatusIcon } from "./components/UI";
import { CountBadge } from "./components/ui/badge";
import { Button } from "./components/ui/button";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "./components/ui/collapsible";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "./components/ui/dialog";
import { Kbd, NativeSelect } from "./components/ui/input";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "./components/ui/sheet";
import { decisionItems, splitQueue } from "./decisions";
import { useIsDesktop } from "./hooks/useMediaQuery";
import { cn } from "./lib/utils";
import {
  applyCommits,
  field,
  loadGraph,
  nameOf,
  related,
  specOf,
  surfaceTitle,
  ticket,
  type Graph,
} from "./model";
import { useHashRoute, type Route, type View } from "./route";
import BundleHost from "./surfaces/BundleHost";
import Decisions from "./surfaces/Decisions";
import DeclarativeRenderer from "./surfaces/DeclarativeRenderer";
import Detail from "./surfaces/Detail";
import IssueViews from "./surfaces/IssueViews";
import { RailPlanReview, Timeline } from "./surfaces/Reviews";
import SchemaForm from "./surfaces/SchemaForm";
import { SEARCH_EVENT, Workspace, type Work } from "./workspace";

/* ------------------------------------------------------------------ */
/* Navigation pieces                                                   */
/* ------------------------------------------------------------------ */

function NavItem({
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
      {!!count && <CountBadge count={count} />}
    </button>
  );
}

function GroupLabel({ children }: { children: React.ReactNode }) {
  return (
    <h3 className="px-2 pt-4 pb-1 text-[11px] font-semibold tracking-[0.06em] text-faint-foreground uppercase">
      {children}
    </h3>
  );
}

const byName = (a: GraphNode, b: GraphNode) =>
  nameOf(a).localeCompare(nameOf(b), undefined, { numeric: true, sensitivity: "base" });

function ProjectTree({
  graph,
  selectedProject,
  selectedMilestone,
  chooseProject,
  chooseMilestone,
  inspectNode,
  touch,
}: {
  graph: Graph;
  selectedProject: string;
  selectedMilestone: string;
  chooseProject: (id: string) => void;
  chooseMilestone: (projectId: string, milestoneId: string) => void;
  inspectNode: (node: GraphNode) => void;
  touch?: boolean;
}) {
  // Explicit user overrides: projectId -> expanded boolean; "m:<projectId>" for milestone sub-group;
  // "t:<milestoneId>" for tasks inside a milestone.
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const projects = useMemo(
    () => graph.nodes.filter((n) => n.node_type === "project").sort(byName),
    [graph],
  );

  // Auto-expand ancestors of the active project or milestone so the selected scope is visible.
  const activeAncestors = useMemo(() => {
    const set = new Set<string>();
    const addParents = (startId: string) => {
      let cur = graph.byId.get(startId);
      while (cur) {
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
            touch ? "min-h-11" : "h-8",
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
              "flex min-w-0 flex-1 items-center gap-1.5 truncate text-left font-medium",
              touch ? "text-[14px]" : "text-[12.5px]",
              isSelected ? "text-foreground" : "text-subtle-foreground group-hover:text-foreground",
            )}
            onClick={() => chooseMilestone(projectId, m.id)}
          >
            {tasks.length > 0 && <Flag className="size-3 shrink-0 text-muted-foreground" />}
            <span className="min-w-0 flex-1 truncate">{nameOf(m)}</span>
          </button>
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
      .filter((c) => c.node_type === "project")
      .sort(byName);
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
        <span
          key={k + m.id}
          aria-label={k + " " + nameOf(m)}
          title={k.replace("_", " ") + " · " + nameOf(m)}
          className={cn(
            "inline-flex size-4 items-center justify-center rounded-full text-[9px] font-semibold",
            m.node_type === "agent" ? "bg-state-review/15 text-state-review" : "bg-secondary text-subtle-foreground",
          )}
        >
          {m.node_type === "agent" ? <Bot className="size-2.5" /> : nameOf(m)[0]}
        </span>
      )),
    );

    const isSelected = selectedProject === n.id && !selectedMilestone;
    return (
      <div key={n.id}>
        <div
          className={cn(
            "group flex items-center gap-1 rounded-md pr-1.5 transition-colors hover:bg-accent",
            touch ? "min-h-11" : "h-8",
            isSelected && "bg-accent",
          )}
          style={{ paddingLeft: 4 + depth * 14 }}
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
          {managers.length > 0 && <span className="flex shrink-0 -space-x-1">{managers}</span>}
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
  if (!projects.length)
    return <p className="px-2 py-1 text-xs text-muted-foreground">No projects</p>;
  return (
    <>
      {projects
        .filter((n) => !related(graph, n, "parent_project").some((p) => p.node_type === "project"))
        .map((n) => render(n, [], 0))}
    </>
  );
}

function ConnectionDot({ status, label }: { status: LiveStatus; label?: boolean }) {
  const tone =
    status === "Live"
      ? "bg-success"
      : status === "Demo"
        ? "bg-state-review"
        : "bg-warning animate-pulse";
  const text = status === "Demo" ? "Local demo" : status;
  return (
    <span
      className="inline-flex items-center gap-1.5 text-xs text-muted-foreground"
      role="status"
      aria-label={"Connection: " + text}
      title={"Connection: " + text}
    >
      <span aria-hidden className={cn("size-2 rounded-full", tone)} />
      {label && <span aria-hidden>{text}</span>}
    </span>
  );
}

const viewTitle = (view: View | undefined, surface?: GraphNode) => {
  switch (view?.name) {
    case "decisions":
      return "Decisions";
    case "work":
      return "Work";
    case "releases":
      return "Releases & Milestones";
    case "admin":
      return "Ontology review";
    case "surface":
      return surface ? surfaceTitle(surface) : "Surface";
    default:
      return "Plug";
  }
};

/* ------------------------------------------------------------------ */
/* Shell                                                               */
/* ------------------------------------------------------------------ */

function Shell({
  client,
  session,
  logout,
  switchSpace,
}: {
  client: PlugClient;
  session: Session;
  logout: () => Promise<void>;
  switchSpace: (id: string) => void;
}) {
  const [graph, setGraph] = useState<Graph | null>(null),
    [status, setStatus] = useState<LiveStatus>("Connecting"),
    [error, setError] = useState(""),
    [plugins, setPlugins] = useState<string[]>([]),
    [spaces, setSpaces] = useState<string[]>([client.space]);
  const [modal, setModal] = useState<"" | "surface" | "create">(""),
    [newType, setNewType] = useState("task"),
    [step, setStep] = useState<StepRequest | null>(null),
    [sheet, setSheet] = useState<"" | "projects" | "more">("");
  const [revision, setRevision] = useState(0);
  const [theme, setTheme] = useState<"light" | "dark">(() =>
    localStorage.getItem("plug.theme") === "light" ? "light" : "dark",
  );
  const [route, navigate] = useHashRoute();
  const desktop = useIsDesktop();
  const refresh = useRef<() => void>(() => {});
  const detailPushed = useRef(false);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("plug.theme", theme);
    document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute("content", theme === "dark" ? "#111214" : "#fbfbfa");
  }, [theme]);

  /* Graph sync: full snapshot first, then incremental history diffs per SSE commit. */
  useEffect(() => {
    let active = true,
      running = false,
      pending = false,
      stop: (() => void) | undefined,
      timer: ReturnType<typeof setTimeout> | undefined,
      initialized = false,
      loadedGraph: Graph | null = null,
      loadedRev = 0;
    async function sync() {
      if (!active) return;
      if (running) {
        pending = true;
        return;
      }
      running = true;
      try {
        if (!initialized) {
          const meta = await client.rpc("space.meta", {});
          if (!active) return;
          loadedRev = meta.head_rev;
          setRevision(meta.head_rev);
          stop = client.events(
            meta.head_rev,
            (rev) => {
              setRevision(rev);
              schedule();
            },
            (s) => {
              if (!active) return;
              setStatus(s);
              if (s === "Reconnecting" && !client.demo) {
                client.me().catch((err) => {
                  if (
                    active &&
                    err &&
                    typeof err === "object" &&
                    "status" in err &&
                    (err as { status?: number }).status === 401
                  ) {
                    void logout();
                  }
                });
              }
            },
          );
          initialized = true;
        }
        if (!client.demo && loadedGraph) {
          try {
            const [{ entries }, { leases }] = await Promise.all([
              client.rpc("history.list", { after_rev: loadedRev, limit: 100 }),
              client.rpc("lease.list", {}),
            ]);
            if (!active) return;
            const canPatch = entries.every((e, i) =>
              e.rev === loadedRev + i + 1 && !e.redacted && e.ontology_rev === loadedGraph!.ontology.version
            );
            if (canPatch) {
              if (entries.length > 0) {
                loadedRev = entries[entries.length - 1].rev;
                setRevision(loadedRev);
              }
              loadedGraph = applyCommits(loadedGraph, entries, leases);
              setGraph(loadedGraph);
              if (entries.length === 100) pending = true;
              return;
            }
          } catch {
            // Fall through to a full snapshot load if incremental history fails.
          }
        }
        const metaBefore = await client.rpc("space.meta", {});
        if (!active) return;
        const snapshot = await loadGraph(client, () => active);
        if (active) {
          loadedGraph = snapshot;
          loadedRev = metaBefore.head_rev;
          setRevision(metaBefore.head_rev);
          setGraph(snapshot);
        }
      } catch (e) {
        if (active) setError(e instanceof Error ? e.message : String(e));
      } finally {
        running = false;
        if (pending) {
          pending = false;
          schedule();
        }
      }
    }
    function schedule() {
      if (active && timer === undefined) {
        timer = setTimeout(() => {
          timer = undefined;
          void sync();
        }, 80);
      }
    }
    refresh.current = schedule;
    void sync();
    client.plugins().then(({ plugins }) => {
      if (active) setPlugins(plugins);
    }).catch(() => {
      if (active) setPlugins([]);
    });
    client
      .spaces()
      .then((data) => {
        if (active)
          setSpaces([...new Set([client.space, ...data.spaces.map((s) => s.space_id)])]);
      })
      .catch((e) => {
        if (active) setError(String(e));
      });
    return () => {
      active = false;
      clearTimeout(timer);
      stop?.();
    };
  }, [client]);
  useEffect(() => {
    if (!graph) return;
    const now = Date.now();
    const ends = Array.from(graph.leases.values(), (l) => l.expires_at_ms).filter((end) => end > now);
    if (!ends.length) return;
    const timer = setTimeout(
      () => refresh.current(),
      Math.min(Math.min(...ends) - now + 1, 2147483647),
    );
    return () => clearTimeout(timer);
  }, [graph]);

  const run = useCallback(async (action: () => Promise<unknown>) => {
    try {
      setError("");
      await action();
      refresh.current();
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return false;
    }
  }, []);

  const needsYou = useMemo(
    () => (graph ? splitQueue(decisionItems(graph, session)).needsYou.length : 0),
    [graph, session],
  );

  /* Default landing: Decisions when something needs a decision, else Work. */
  useEffect(() => {
    if (!graph || route.view) return;
    navigate(
      { view: needsYou > 0 ? { name: "decisions" } : { name: "work", mode: "board" } },
      { replace: true },
    );
  }, [graph, route.view, needsYou, navigate]);

  const go = (view: View, extra?: Partial<Route>) => {
    setSheet("");
    navigate({ view, node: "", ...extra });
  };
  const setScope = (scope: Partial<Pick<Route, "project" | "milestone">>) => {
    setSheet("");
    navigate({ project: "", milestone: "", ...scope }, { replace: true });
  };
  const create = useCallback((type = "task") => {
    setNewType(type);
    setModal("create");
  }, []);
  const inspect = useCallback(
    (n: GraphNode) => {
      detailPushed.current = !route.node;
      navigate({ node: n.id });
    },
    [navigate, route.node],
  );
  const closeDetail = () => {
    if (detailPushed.current) {
      detailPushed.current = false;
      history.back();
    } else navigate({ node: "" }, { replace: true });
  };
  const openDecision = useCallback(
    (id: string) => {
      detailPushed.current = false;
      setSheet("");
      navigate({ view: { name: "decisions", id }, node: "" });
    },
    [navigate],
  );

  const view = route.view;
  const surface = view?.name === "surface" ? graph?.byId.get(view.id) : undefined;
  const scopeNode = surface && graph ? related(graph, surface, "surface_scope")[0] : undefined;
  const activeProject =
    route.project || (scopeNode?.node_type === "project" ? scopeNode.id : "");
  const activeMilestone =
    route.milestone || (scopeNode?.node_type === "milestone" ? scopeNode.id : "");
  const projectNode = route.project ? graph?.byId.get(route.project) : undefined;
  const milestoneNode = route.milestone ? graph?.byId.get(route.milestone) : undefined;
  const surfaces = graph?.nodes.filter((n) => n.node_type === "_surface") ?? [];
  const orphanMilestones = useMemo(
    () =>
      graph
        ? graph.nodes
            .filter(
              (n) =>
                n.node_type === "milestone" &&
                !related(graph, n, "in_project").some((p) => p.node_type === "project"),
            )
            .sort(byName)
        : [],
    [graph],
  );
  const title = viewTitle(view, surface);
  const detailNode = route.node ? graph?.byId.get(route.node) : undefined;
  const searchable = view?.name === "decisions" || view?.name === "work";

  const work: Work | null = graph
    ? {
        client,
        graph,
        session,
        plugins,
        project: activeProject,
        milestone: activeMilestone,
        run,
        create,
        inspect,
        stepUp: setStep,
        openDecision,
        refresh: () => refresh.current(),
        desktop,
      }
    : null;

  let content: React.ReactNode = null;
  if (graph)
    switch (view?.name) {
      case "decisions":
        content = (
          <Decisions
            selectedId={view.id}
            onSelect={(id, opts) => navigate({ view: { name: "decisions", id } }, opts)}
          />
        );
        break;
      case "work":
        content = (
          <IssueViews
            spec={{ kind: "board", node_type: "task" }}
            mode={view.mode === "list" ? "table" : "board"}
            onModeChange={(m) =>
              navigate({ view: { name: "work", mode: m === "table" ? "list" : "board" } }, { replace: true })
            }
          />
        );
        break;
      case "releases":
        content = <Timeline />;
        break;
      case "admin":
        content = <RailPlanReview />;
        break;
      case "surface":
        if (!surface) content = <Empty>This surface no longer exists.</Empty>;
        else if (surface.fields.surface_kind === "bundle")
          content = (
            <BundleHost
              key={surface.id + "/" + field(surface, "blob_digest")}
              client={client}
              surface={surface}
              actor={session.actor!}
              target={scopeNode?.id}
              refreshKey={revision}
              theme={theme}
            />
          );
        else {
          const spec: Spec = specOf(surface) ?? { kind: "board", node_type: "task" };
          content = (
            <DeclarativeRenderer key={surface.id} spec={spec} target={scopeNode?.id} />
          );
        }
        break;
    }

  const scopeChips = (projectNode || milestoneNode) && (
    <div className="flex min-w-0 items-center gap-1.5">
      {[projectNode, milestoneNode].map(
        (n) =>
          n && (
            <span
              key={n.id}
              className="inline-flex h-7 min-w-0 items-center gap-1 rounded-full border border-border bg-muted pr-1 pl-2.5 text-xs font-medium text-subtle-foreground"
            >
              {n.node_type === "milestone" ? <Flag className="size-3 shrink-0" /> : <Layers className="size-3 shrink-0" />}
              <span className="max-w-[10rem] truncate">{nameOf(n)}</span>
              <button
                type="button"
                aria-label={"Clear " + n.node_type + " scope"}
                onClick={() =>
                  setScope(n.node_type === "milestone" ? { project: route.project } : { milestone: route.milestone })
                }
                className="inline-flex size-5 items-center justify-center rounded-full text-muted-foreground hover:bg-accent hover:text-foreground"
              >
                <X className="size-3" />
              </button>
            </span>
          ),
      )}
    </div>
  );

  const workspaceTools = (touch: boolean) => (
    <div className="grid gap-0.5">
      <NavItem
        icon={<SlidersHorizontal />}
        label="Ontology review"
        active={view?.name === "admin"}
        className={touch ? "h-11 text-[15px]" : undefined}
        onClick={() => go({ name: "admin", tool: "ontology" })}
      />
      {surfaces.map((n) => (
        <NavItem
          key={n.id}
          icon={<Blocks />}
          label={surfaceTitle(n)}
          active={view?.name === "surface" && view.id === n.id}
          className={touch ? "h-11 text-[15px]" : undefined}
          onClick={() => go({ name: "surface", id: n.id })}
        />
      ))}
      <NavItem
        icon={<Plus />}
        label="New surface"
        className={touch ? "h-11 text-[15px]" : undefined}
        onClick={() => {
          setSheet("");
          setModal("surface");
        }}
      />
      <NavItem
        icon={theme === "dark" ? <Sun /> : <Moon />}
        label={theme === "dark" ? "Light theme" : "Dark theme"}
        className={touch ? "h-11 text-[15px]" : undefined}
        onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
      />
      <div
        className={cn(
          "flex items-center gap-2.5 px-2 text-xs text-muted-foreground",
          touch ? "h-11" : "h-8",
        )}
      >
        <Box className="size-4 shrink-0" />
        <span className="min-w-0 flex-1">Revision</span>
        <span className="font-mono tabular-nums">{revision}</span>
      </div>
      <NavItem
        icon={<LogOut />}
        label="Sign out"
        className={touch ? "h-11 text-[15px]" : undefined}
        onClick={() => void logout()}
      />
    </div>
  );

  const spacePicker = (
    <NativeSelect
      aria-label="Space"
      value={client.space}
      wrapperClassName="min-w-0"
      className="h-8 border-transparent bg-transparent pl-2 text-[13px] font-medium hover:bg-accent desk:h-8"
      onChange={(e) => switchSpace(e.target.value)}
    >
      {spaces.map((s) => (
        <option key={s}>{s}</option>
      ))}
    </NativeSelect>
  );

  const sidebar = (
    <aside className="flex w-[248px] shrink-0 flex-col border-r border-border">
      <div className="flex h-12 shrink-0 items-center gap-1.5 px-3">
        <span className="inline-flex size-6 shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground">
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
            label="Work"
            active={view?.name === "work"}
            onClick={() =>
              go({ name: "work", mode: view?.name === "work" ? view.mode : "board" })
            }
          />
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
            chooseProject={(id) => setScope({ project: id })}
            chooseMilestone={(projectId, milestoneId) =>
              setScope({
                project: projectId,
                milestone: route.milestone === milestoneId ? "" : milestoneId,
              })
            }
            inspectNode={(n) => inspect(n)}
          />
        )}
        {orphanMilestones.length > 0 && (
          <>
            <GroupLabel>Milestones</GroupLabel>
            {orphanMilestones.map((n) => (
              <NavItem
                key={n.id}
                icon={<Flag />}
                label={nameOf(n)}
                active={route.milestone === n.id}
                onClick={() =>
                  setScope({
                    project: route.project,
                    milestone: route.milestone === n.id ? "" : n.id,
                  })
                }
              />
            ))}
          </>
        )}
      </nav>
      <Collapsible className="shrink-0 border-t border-border px-2 py-1.5">
        <CollapsibleTrigger className="h-8 px-2 text-xs text-muted-foreground">
          <Wrench className="size-3.5" />
          Workspace tools
        </CollapsibleTrigger>
        <CollapsibleContent className="pb-1">{workspaceTools(false)}</CollapsibleContent>
      </Collapsible>
      <div className="flex h-12 shrink-0 items-center gap-2 border-t border-border px-3">
        <Principal
          node={session.principal_node}
          id={session.actor!.id}
          provider={session.actor!.authentication_plugin}
        />
      </div>
    </aside>
  );

  const header = (
    <header className="flex h-12 shrink-0 items-center gap-2 border-b border-border px-3 desk:px-5">
      <h1 className="min-w-0 truncate text-[15px] font-semibold tracking-[-0.01em]">{title}</h1>
      {view?.name === "decisions" ? (
        <CountBadge count={needsYou} tone={needsYou ? "attention" : "neutral"} aria-label={needsYou + " need you"} />
      ) : (
        needsYou > 0 &&
        desktop && (
          <button
            type="button"
            onClick={() => go({ name: "decisions" })}
            className="inline-flex h-6 items-center gap-1 rounded-full border border-attention/40 bg-attention/10 px-2 text-xs font-medium text-attention hover:bg-attention/18"
          >
            <Hand className="size-3" />
            {needsYou} need you
          </button>
        )
      )}
      {desktop && scopeChips}
      <span className="flex-1" />
      {searchable && (
        <Button
          variant="ghost"
          size={desktop ? "icon-sm" : "icon-touch"}
          aria-label={view?.name === "decisions" ? "Search and filter decisions" : "Search issues"}
          onClick={() => window.dispatchEvent(new Event(SEARCH_EVENT))}
        >
          <Search />
        </Button>
      )}
      {view?.name === "work" && graph && (
        <Button
          size={desktop ? "sm" : "icon-touch"}
          variant={desktop ? "default" : "ghost"}
          aria-label="New issue"
          onClick={() => create("task")}
        >
          <Plus />
          {desktop && (
            <>
              New issue <Kbd className="border-primary-foreground/20 bg-primary-foreground/10 text-primary-foreground">C</Kbd>
            </>
          )}
        </Button>
      )}
      <ConnectionDot status={status} label={desktop} />
    </header>
  );

  const tabs = (
    <nav
      aria-label="Primary"
      className="box-content flex h-14 shrink-0 border-t border-border bg-background pb-[env(safe-area-inset-bottom)]"
    >
      {(
        [
          ["Decide", <Hand key="i" />, view?.name === "decisions", () => go({ name: "decisions" }), needsYou],
          ["Work", <Columns3 key="i" />, view?.name === "work", () => go({ name: "work", mode: view?.name === "work" ? view.mode : "board" }), 0],
          ["Projects", <Layers key="i" />, sheet === "projects" || !!route.project, () => setSheet("projects"), 0],
          ["More", <Menu key="i" />, sheet === "more" || ["releases", "admin", "surface"].includes(view?.name ?? ""), () => setSheet("more"), 0],
        ] as const
      ).map(([label, icon, active, onClick, count]) => (
        <button
          key={label}
          type="button"
          aria-current={active ? "page" : undefined}
          onClick={onClick}
          className={cn(
            "relative flex min-h-[44px] flex-1 flex-col items-center justify-center gap-0.5 text-[11px] font-medium text-muted-foreground transition-colors [&>svg]:size-5",
            active && "text-foreground",
          )}
        >
          {icon}
          {label}
          {count > 0 && (
            <CountBadge count={count} className="absolute top-1 left-[calc(50%+4px)]" aria-label={count + " need you"} />
          )}
        </button>
      ))}
    </nav>
  );

  return (
    <div className="flex h-dvh overflow-hidden bg-background text-foreground">
      {desktop && sidebar}
      <main className="flex min-w-0 flex-1 flex-col">
        {header}
        {!desktop && scopeChips && (
          <div className="flex h-10 shrink-0 items-center gap-2 overflow-x-auto border-b border-border px-3">
            {scopeChips}
          </div>
        )}
        {error && (
          <div
            role="alert"
            className="flex shrink-0 items-center gap-3 border-b border-destructive/30 bg-destructive/10 px-4 py-2 text-[13px] text-destructive"
          >
            <span className="min-w-0 flex-1 break-words">{error}</span>
            <Button
              variant="outline"
              size="xs"
              onClick={() => {
                setError("");
                refresh.current();
              }}
            >
              Retry
            </Button>
            <Button variant="ghost" size="icon-sm" aria-label="Dismiss error" onClick={() => setError("")}>
              <X className="size-3.5" />
            </Button>
          </div>
        )}
        <div
          className="min-h-0 flex-1 overflow-y-auto"
          style={desktop ? undefined : ({ "--safe-bottom": "0px" } as React.CSSProperties)}
        >
          {work ? (
            <Workspace.Provider value={work}>{content}</Workspace.Provider>
          ) : (
            <div className="flex h-full items-center justify-center gap-2 text-[13px] text-muted-foreground">
              <span className="size-2 animate-pulse rounded-full bg-primary" />
              Loading workspace…
            </div>
          )}
        </div>
        {!desktop && tabs}
      </main>

      {work && (
        <Workspace.Provider value={work}>
          <Dialog open={modal === "create"} onOpenChange={(o) => !o && setModal("")}>
            <DialogContent aria-describedby={undefined}>
              <DialogHeader>
                <DialogTitle>{"Create " + (newType === "task" ? "issue" : newType)}</DialogTitle>
              </DialogHeader>
              <DialogBody>
                <SchemaForm type={newType} done={() => setModal("")} />
              </DialogBody>
            </DialogContent>
          </Dialog>
          <Dialog open={modal === "surface"} onOpenChange={(o) => !o && setModal("")}>
            <DialogContent aria-describedby={undefined}>
              <DialogHeader>
                <DialogTitle>New surface</DialogTitle>
              </DialogHeader>
              <DialogBody>
                <NewSurface
                  done={(id) => {
                    setModal("");
                    if (id) go({ name: "surface", id });
                  }}
                />
              </DialogBody>
            </DialogContent>
          </Dialog>
          <Sheet open={!!detailNode} onOpenChange={(o) => !o && closeDetail()}>
            <SheetContent side={desktop ? "right" : "bottom"} className={desktop ? undefined : "h-[92dvh]"} aria-describedby={undefined}>
              <SheetHeader className="border-b border-border">
                <SheetTitle className="flex items-center gap-2 text-[13px] font-medium text-muted-foreground">
                  Details
                  {detailNode && <span className="font-mono text-xs">{ticket(detailNode)}</span>}
                </SheetTitle>
              </SheetHeader>
              <SheetBody className="pt-4 desk:px-6">
                {detailNode && <Detail key={detailNode.id} node={detailNode} />}
              </SheetBody>
            </SheetContent>
          </Sheet>
          {!desktop && (
            <>
              <Sheet open={sheet === "projects"} onOpenChange={(o) => !o && setSheet("")}>
                <SheetContent side="bottom" aria-describedby="projects-desc">
                  <SheetHeader>
                    <SheetTitle>Projects</SheetTitle>
                    <SheetDescription id="projects-desc">
                      Scope {title} without leaving it.
                    </SheetDescription>
                  </SheetHeader>
                  <SheetBody className="grid gap-0.5">
                    <NavItem
                      icon={<Layers />}
                      label="All projects"
                      active={!route.project && !route.milestone}
                      className="h-11 text-[15px]"
                      onClick={() => setScope({})}
                    />
                    <ProjectTree
                      graph={work.graph}
                      touch
                      selectedProject={route.project}
                      selectedMilestone={route.milestone}
                      chooseProject={(id) => setScope({ project: id })}
                      chooseMilestone={(projectId, milestoneId) =>
                        setScope({
                          project: projectId,
                          milestone: route.milestone === milestoneId ? "" : milestoneId,
                        })
                      }
                      inspectNode={(n) => {
                        setSheet("");
                        inspect(n);
                      }}
                    />
                    {orphanMilestones.length > 0 && <GroupLabel>Milestones</GroupLabel>}
                    {orphanMilestones.map((n) => (
                      <NavItem
                        key={n.id}
                        icon={<Flag />}
                        label={nameOf(n)}
                        active={route.milestone === n.id}
                        className="h-11 text-[15px]"
                        onClick={() =>
                          setScope({ project: route.project, milestone: route.milestone === n.id ? "" : n.id })
                        }
                      />
                    ))}
                  </SheetBody>
                </SheetContent>
              </Sheet>
              <Sheet open={sheet === "more"} onOpenChange={(o) => !o && setSheet("")}>
                <SheetContent side="bottom" aria-describedby="more-desc">
                  <SheetHeader>
                    <SheetTitle>More</SheetTitle>
                    <SheetDescription id="more-desc" className="flex items-center gap-2">
                      <ConnectionDot status={status} label /> · {client.space}
                    </SheetDescription>
                  </SheetHeader>
                  <SheetBody className="grid gap-0.5">
                    <NavItem
                      icon={<GitPullRequest />}
                      label="Releases & Milestones"
                      active={view?.name === "releases"}
                      className="h-11 text-[15px]"
                      onClick={() => go({ name: "releases" })}
                    />
                    <GroupLabel>Workspace tools</GroupLabel>
                    {workspaceTools(true)}
                    {spaces.length > 1 && (
                      <>
                        <GroupLabel>Space</GroupLabel>
                        {spacePicker}
                      </>
                    )}
                    <div className="mt-3 border-t border-border pt-3">
                      <Principal
                        node={session.principal_node}
                        id={session.actor!.id}
                        provider={session.actor!.authentication_plugin}
                      />
                    </div>
                  </SheetBody>
                </SheetContent>
              </Sheet>
            </>
          )}
          {step && (
            <PasskeyStepUp
              client={client}
              request={step}
              close={() => setStep(null)}
              done={() => {
                setStep(null);
                refresh.current();
              }}
            />
          )}
        </Workspace.Provider>
      )}
    </div>
  );
}

export default function App() {
  const query = new URLSearchParams(location.search);
  const [discovered, setDiscovered] = useState<string[]>([]);
  const [space, setSpace] = useState(query.get("space") || ""),
    [demo, setDemo] = useState(query.get("demo") === "1"),
    [client, setClient] = useState<PlugClient | null>(null),
    [failure, setFailure] = useState("");
  const offline = useCallback(() => setDemo(true), []);
  useEffect(() => {
    let active = true;
    setClient(null);
    setFailure("");
    async function connect() {
      if (demo) {
        const { Demo } = await import("./api/demo");
        const id = space || "demo";
        if (active) setClient(new PlugClient(id, new Demo(id)));
        return;
      }
      let id = space || "default";
      try {
        const res = await fetch("/healthz", {
          credentials: "same-origin",
          signal: AbortSignal.timeout(4000),
        });
        if (res.ok) {
          const health = await res.json();
          if (
            Array.isArray(health.spaces) &&
            health.spaces.every((s: unknown) => typeof s === "string")
          ) {
            if (active) setDiscovered(health.spaces);
            if (
              !new URLSearchParams(location.search).has("space") &&
              health.spaces.length &&
              !health.spaces.includes(space)
            )
              id = health.spaces[0];
          }
        }
      } catch {
        /* Auth discovery handles unavailable servers. */
      }
      if (active) setClient(new PlugClient(id));
    }
    connect().catch((e) => {
      if (active) setFailure(String(e));
    });
    return () => {
      active = false;
    };
  }, [space, demo]);
  const switchSpace = (id: string) => {
    const url = new URL(location.href);
    url.searchParams.set("space", id);
    history.replaceState(null, "", url);
    setSpace(id);
  };
  if (!client)
    return (
      <div className="flex h-dvh items-center justify-center text-[13px] text-muted-foreground">
        {failure || "Connecting to Plug…"}
      </div>
    );
  return (
    <AuthGate
      key={client.space + Boolean(client.demo)}
      client={client}
      offline={offline}
      spaces={discovered}
      switchSpace={switchSpace}
    >
      {(session, logout) => (
        <Shell client={client} session={session} logout={logout} switchSpace={switchSpace} />
      )}
    </AuthGate>
  );
}

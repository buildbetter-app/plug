import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  Blocks,
  Bot,
  Box,
  Cable,
  ChevronDown,
  ChevronRight,
  CircleDot,
  Columns3,
  Flag,
  Folder,
  GitPullRequest,
  Layers,
  List,
  LogOut,
  Menu,
  Moon,
  Plus,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  X,
} from "lucide-react";
import { PlugClient } from "./api/plugClient";
import type {
  GraphNode,
  LiveStatus,
  Session,
  Spec,
  ViewKind,
} from "./api/types";
import {
  AuthGate,
  PasskeyStepUp,
  type StepRequest,
} from "./components/AuthGate";
import Modal from "./components/Modal";
import NewSurface from "./components/NewSurface";
import { Principal } from "./components/UI";
import {
  applyCommits,
  field,
  loadGraph,
  nameOf,
  related,
  specOf,
  surfaceTitle,
  viewNames,
  type Graph,
} from "./model";
import { Workspace } from "./workspace";
import BundleHost from "./surfaces/BundleHost";
import DeclarativeRenderer from "./surfaces/DeclarativeRenderer";
import Detail from "./surfaces/Detail";
import SchemaForm from "./surfaces/SchemaForm";

const views: Partial<Record<ViewKind, typeof Columns3>> = {
  board: Columns3,
  table: List,
  approval_inbox: ShieldCheck,
  timeline: GitPullRequest,
  rail_plan_review: SlidersHorizontal,
};
const builtin: ViewKind[] = [
  "board",
  "table",
  "approval_inbox",
  "timeline",
  "rail_plan_review",
];
function ProjectTree({
  nodes,
  graph,
  selected,
  choose,
}: {
  nodes: GraphNode[];
  graph: Graph;
  selected: string;
  choose: (id: string) => void;
}) {
  const [collapsed, setCollapsed] = useState<string[]>([]);
  const render = (n: GraphNode, ancestors: string[]): React.ReactNode => {
    if (ancestors.includes(n.id)) return null;
    const children = related(graph, n, "parent_project", "in");
    const managers = ["human_manager", "agent_manager"].flatMap((k) =>
      related(graph, n, k).map((m) => (
        <span
          key={k}
          className="manager"
          aria-label={k + " " + nameOf(m)}
          title={k.replace("_", " ") + " · " + nameOf(m)}
        >
          {m.node_type === "agent" ? <Bot size={10} /> : nameOf(m)[0]}
        </span>
      )),
    );
    return (
      <div key={n.id} className="treeGroup">
        <div className={"treeRow " + (selected === n.id ? "on" : "")}>
          {children.length > 0 ? (
            <button
              className="branch"
              aria-label={"Toggle " + nameOf(n)}
              aria-expanded={!collapsed.includes(n.id)}
              onClick={() =>
                setCollapsed(
                  collapsed.includes(n.id)
                    ? collapsed.filter((id) => id !== n.id)
                    : [...collapsed, n.id],
                )
              }
            >
              {collapsed.includes(n.id) ? <ChevronRight /> : <ChevronDown />}
            </button>
          ) : (
            <Folder size={13} />
          )}
          <button className="treeLink" onClick={() => choose(n.id)}>
            {nameOf(n)}
          </button>
          <span className="managerGroup">{managers}</span>
        </div>
        {!collapsed.includes(n.id) &&
          children.map((c) => render(c, [...ancestors, n.id]))}
      </div>
    );
  };
  return (
    <>
      {nodes
        .filter((n) => !related(graph, n, "parent_project").length)
        .map((n) => render(n, []))}
    </>
  );
}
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
    [spaces, setSpaces] = useState<string[]>([client.space]);
  const [selection, setSelection] = useState("board"),
    [project, setProject] = useState(""),
    [milestone, setMilestone] = useState(""),
    [modal, setModal] = useState(""),
    [newType, setNewType] = useState("task"),
    [detail, setDetail] = useState(""),
    [step, setStep] = useState<StepRequest | null>(null);
  const [revision, setRevision] = useState(0);
  const [theme, setTheme] = useState<"light" | "dark">(() =>
      localStorage.getItem("plug.theme") === "light" ? "light" : "dark",
    ),
    [nav, setNav] = useState(false);
  const refresh = useRef<() => void>(() => {});
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("plug.theme", theme);
  }, [theme]);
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
              if (active) setStatus(s);
            },
          );
          initialized = true;
        }
        if (!client.demo && loadedGraph && loadedRev > 0) {
          try {
            const [{ entries }, { leases }] = await Promise.all([
              client.rpc("history.list", { after_rev: loadedRev, limit: 100 }),
              client.rpc("lease.list", {}),
            ]);
            if (!active) return;
            const canPatch =
              entries.length < 100 &&
              entries.every(
                (e) =>
                  !e.redacted &&
                  e.ontology_rev === loadedGraph!.ontology.version,
              );
            if (canPatch) {
              if (entries.length > 0) {
                loadedRev = entries[entries.length - 1].rev;
                setRevision(loadedRev);
              }
              loadedGraph = applyCommits(loadedGraph, entries, leases);
              setGraph(loadedGraph);
              return;
            }
          } catch {
            // Fall through to full snapshot load if incremental history fails.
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
    client
      .spaces()
      .then((data) => {
        if (active)
          setSpaces([
            ...new Set([client.space, ...data.spaces.map((s) => s.space_id)]),
          ]);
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
    const ends = Array.from(
      graph.leases.values(),
      (l) => l.expires_at_ms,
    ).filter((end) => end > now);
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
  const choose = (id: string) => {
    setSelection(id);
    setProject("");
    setMilestone("");
    setNav(false);
    setDetail("");
  };
  const create = (type = "task") => {
    setNewType(type);
    setModal("create");
  };
  const surface = graph?.byId.get(selection),
    spec: Spec = surface
      ? (specOf(surface) ?? { kind: "board", node_type: "task" })
      : {
          kind: builtin.includes(selection as ViewKind)
            ? (selection as ViewKind)
            : "board",
          node_type: "task",
        };
  const title = surface
    ? surfaceTitle(surface)
    : project
      ? nameOf(graph?.byId.get(project))
      : milestone
        ? nameOf(graph?.byId.get(milestone))
        : viewNames[spec.kind];
  const Icon =
    surface?.fields.surface_kind === "bundle"
      ? Blocks
      : (views[spec.kind] ?? Layers);
  const scope =
    surface && graph ? related(graph, surface, "surface_scope")[0] : undefined;
  const scopeTarget = scope?.id;
  const activeProject =
    project || (scope?.node_type === "project" ? scope.id : "");
  const activeMilestone =
    milestone || (scope?.node_type === "milestone" ? scope.id : "");
  const tasks =
    graph?.nodes.filter(
      (n) =>
        n.node_type === spec.node_type &&
        (!activeProject ||
          related(graph, n, "in_project").some(
            (p) => p.id === activeProject,
          )) &&
        (!activeMilestone ||
          related(graph, n, "in_milestone").some(
            (m) => m.id === activeMilestone,
          )),
    ) ?? [];
  const projects = graph?.nodes.filter((n) => n.node_type === "project") ?? [],
    milestones = graph?.nodes.filter((n) => n.node_type === "milestone") ?? [],
    surfaces = graph?.nodes.filter((n) => n.node_type === "_surface") ?? [];
  const approvals =
    graph?.nodes.filter(
      (n) => n.node_type === "_obligation" && n.fields.status === "pending",
    ).length ?? 0;
  const isIssue =
    !surface || surface.fields.surface_kind !== "bundle"
      ? ["board", "table"].includes(spec.kind)
      : false;
  const summary = isIssue
    ? tasks.length +
      " " +
      (spec.node_type === "task" ? "issues" : spec.node_type + " items") +
      " · " +
      projects.length +
      " projects"
    : spec.kind === "approval_inbox"
      ? approvals + " pending obligations"
      : spec.kind === "timeline"
        ? (graph?.nodes.filter((n) => n.node_type === "release").length ?? 0) +
          " releases · " +
          milestones.length +
          " milestones"
        : spec.kind === "rail_plan_review"
          ? "Current ontology · revision " + (graph?.ontology.version ?? "…")
          : surface
            ? field(surface, "surface_kind") + " surface"
            : "";
  return (
    <div className="app">
      {nav && (
        <button
          className="navShade"
          aria-label="Close navigation"
          onClick={() => setNav(false)}
        />
      )}
      <aside className={"sidebar " + (nav ? "visible" : "")}>
        <div className="brand">
          <span className="brandMark">
            <Cable size={20} />
          </span>
          <b>Plug</b>
          <span className="version">v2</span>
        </div>
        <label className="spacePicker">
          <Box size={16} />
          <select
            aria-label="Space"
            value={client.space}
            onChange={(e) => switchSpace(e.target.value)}
          >
            {spaces.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
          <ChevronDown size={12} />
        </label>
        <nav>
          <div className="navGroup">
            <h3>Workspace</h3>
            {builtin.map((v) => {
              const I = views[v]!;
              return (
                <button
                  key={v}
                  className={
                    "navLink " +
                    (selection === v && !project && !milestone ? "on" : "")
                  }
                  aria-current={
                    selection === v && !project && !milestone
                      ? "page"
                      : undefined
                  }
                  onClick={() => choose(v)}
                >
                  <I size={15} />
                  {viewNames[v]}
                  {v === "approval_inbox" && approvals > 0 && (
                    <span className="navCount">{approvals}</span>
                  )}
                </button>
              );
            })}
          </div>
          <div className="navGroup">
            <h3>Projects</h3>
            {graph && (
              <ProjectTree
                nodes={projects}
                graph={graph}
                selected={project}
                choose={(id) => {
                  choose("board");
                  setProject(id);
                }}
              />
            )}
            {!projects.length && <small>No projects</small>}
          </div>
          <div className="navGroup">
            <h3>Milestones</h3>
            {milestones.map((n) => (
              <button
                key={n.id}
                className={"navLink " + (milestone === n.id ? "on" : "")}
                onClick={() => {
                  choose("board");
                  setMilestone(n.id);
                }}
              >
                <Flag size={14} />
                {nameOf(n)}
              </button>
            ))}
            {!milestones.length && <small>No milestones</small>}
          </div>
          <div className="navGroup">
            <h3>Surfaces</h3>
            {surfaces.map((n) => (
              <button
                key={n.id}
                className={"navLink " + (selection === n.id ? "on" : "")}
                onClick={() => choose(n.id)}
              >
                <Blocks size={14} />
                {surfaceTitle(n)}
              </button>
            ))}
            <button
              className="navLink newSurface"
              onClick={() => {
                setModal("surface");
                setNav(false);
              }}
            >
              <Plus size={14} />
              New surface
            </button>
          </div>
        </nav>
        <div className="profile">
          <Principal
            node={session.principal_node}
            id={session.actor!.id}
            provider={session.actor!.authentication_plugin}
          />
          <button
            className="icon"
            title="Sign out"
            aria-label="Sign out"
            onClick={() => void logout()}
          >
            <LogOut size={15} />
          </button>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <button
            className="icon mobile"
            aria-label="Open navigation"
            onClick={() => setNav(true)}
          >
            <Menu size={18} />
          </button>
          <span className="crumb">
            <Layers size={14} />
            Workspace <ChevronRight size={12} />
          </span>
          <span>
            {surface
              ? "Surfaces"
              : project
                ? "Projects"
                : milestone
                  ? "Milestones"
                  : viewNames[spec.kind]}
          </span>
          <span className="toolSpacer" />
          <span className={"connection " + status.toLowerCase()}>
            <i />
            {status === "Demo" ? "Local demo" : status}
          </span>
          <button
            className="icon theme"
            title="Toggle theme"
            aria-label="Toggle theme"
            onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
          >
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          </button>
        </header>
        {error && (
          <div className="errorBar" role="alert">
            {error}
            <button
              onClick={() => {
                setError("");
                refresh.current();
              }}
            >
              Retry
            </button>
            <button
              className="icon"
              aria-label="Dismiss error"
              onClick={() => setError("")}
            >
              <X size={14} />
            </button>
          </div>
        )}
        <div className="pageHead">
          <div className="pageIcon">
            <Icon size={25} />
          </div>
          <div>
            <h1>{title}</h1>
            <p>{summary}</p>
          </div>
          <span className="toolSpacer" />
          {isIssue && graph && (
            <button
              className="primary newIssue"
              onClick={() => create(spec.node_type)}
            >
              <Plus size={15} />
              New {spec.node_type === "task" ? "issue" : spec.node_type}
              <kbd>C</kbd>
            </button>
          )}
        </div>
        {graph ? (
          <Workspace.Provider
            value={{
              client,
              graph,
              session,
              project: activeProject,
              milestone: activeMilestone,
              run,
              create,
              inspect: (n) => setDetail(n.id),
              stepUp: setStep,
            }}
          >
            <div className="viewBody">
              {surface?.fields.surface_kind === "bundle" ? (
                <BundleHost
                  key={surface.id + "/" + field(surface, "blob_digest")}
                  client={client}
                  surface={surface}
                  actor={session.actor!}
                  target={scopeTarget}
                  refreshKey={revision}
                  theme={theme}
                />
              ) : (
                <DeclarativeRenderer
                  key={selection + project + milestone}
                  spec={spec}
                  target={scopeTarget}
                />
              )}
            </div>
            {modal === "surface" && (
              <Modal title="New surface" close={() => setModal("")}>
                {error && <p role="alert">{error}</p>}
                <NewSurface
                  done={(id) => {
                    setModal("");
                    if (id) choose(id);
                  }}
                />
              </Modal>
            )}
            {modal === "create" && (
              <Modal
                title={"Create " + (newType === "task" ? "issue" : newType)}
                close={() => setModal("")}
              >
                {error && <p role="alert">{error}</p>}
                <SchemaForm type={newType} done={() => setModal("")} />
              </Modal>
            )}
            {detail && graph.byId.has(detail) && (
              <Modal drawer title="Details" close={() => setDetail("")}>
                {error && <p role="alert">{error}</p>}
                <Detail key={detail} node={graph.byId.get(detail)!} />
              </Modal>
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
        ) : (
          <div className="loading">
            <Activity size={16} />
            Loading workspace…
          </div>
        )}
        <footer>
          <CircleDot size={12} />
          <span>Revision {revision}</span>
          <span className="toolSpacer" />
          {isIssue && (
            <>
              <kbd>/</kbd> Search <kbd>C</kbd> Create
            </>
          )}
        </footer>
      </main>
    </div>
  );
}

export default function App() {
  const query = new URLSearchParams(location.search);
  const [discovered, setDiscovered] = useState<string[]>([]);
  const [space, setSpace] = useState(query.get("space") || "buildbetter-eng"),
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
        if (active) setClient(new PlugClient(space, new Demo()));
        return;
      }
      let id = space;
      {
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
    return <div className="loading">{failure || "Connecting to Plug…"}</div>;
  return (
    <AuthGate
      key={client.space + Boolean(client.demo)}
      client={client}
      offline={offline}
      spaces={discovered}
      switchSpace={switchSpace}
    >
      {(session, logout) => (
        <Shell
          client={client}
          session={session}
          logout={logout}
          switchSpace={switchSpace}
        />
      )}
    </AuthGate>
  );
}

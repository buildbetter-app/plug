import { ActorAvatar, Avatar } from "../components/Avatar";
import { lazy, useEffect, useMemo, useState } from "react";
import { ChevronRight } from "lucide-react";
import type { GraphNode } from "../api/types";
import { CreateMenu, byName } from "../components/Sidebar";
import { DiscussionTimeline } from "../components/Discussion";
import { StatusIcon } from "../components/UI";
import { Button } from "../components/ui/button";
import { Markdown } from "../components/ui/markdown";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { Textarea } from "../components/ui/textarea";
import { projectFamily } from "../decisions";
import { useDiscussion } from "../hooks/useDiscussion";
import {
  apply,
  field,
  flatten,
  humanize,
  milestoneProgress,
  nameOf,
  projectLineage,
  projectPlacementEdges,
  projectManager,
  related,
  relTime,
  touchedAt,
  type Graph,
} from "../model";
import type { ProjectTab } from "../route";
import { useWork } from "../workspace";
import Decisions from "./Decisions";
import { compareProjects, ProjectMenu, setProjectArchived } from "../projects";
import IssueViews, { type IssueMode } from "./IssueViews";

const ActivityView = lazy(() => import("../activity"));
const ProjectRulesPanel = lazy(() => import("../plugins/subscriptions").then(m => ({default: m.ProjectRulesPanel})));

type OpenProject = (id: string, tab?: ProjectTab, milestone?: string) => void;

function Health({ node }: { node: GraphNode }) {
  const health = field(node, "status_health");
  return health ? (
    <span className="health" data-health={health}>
      <i />
      {humanize(health)}
    </span>
  ) : null;
}

function ProjectStatus({ node }: { node: GraphNode }) {
  const { graph, client, run } = useWork();
  const [draft, setDraft] = useState<{ base: GraphNode; text: string }>();
  const [allowed, setAllowed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [author, setAuthor] = useState<string>();
  const note = field(node, "status_note").trim() || field(node, "description").trim();
  const schema = flatten(graph.ontology.node_types.project?.fields_schema ?? {});
  const hasNote = !!schema.properties?.status_note;
  useEffect(() => {
    let active = true;
    setAllowed(false);
    setAuthor(undefined);
    if (hasNote) {
      if (client.demo) setAllowed(true);
      else
        void client
          .rpc("tx.apply", {
            dry_run: true,
            changeset: {
              expect: [{ target: node.id, rev: node.rev }],
              ops: [
                { op: "patch_node", target: node.id, fields: { status_note: field(node, "status_note") } },
              ],
            },
          })
          .then(() => {
            if (active) setAllowed(true);
          })
          .catch(() => {});
    }
    if (!client.demo && node.rev > 0)
      void client
        .rpc("history.list", { after_rev: node.rev - 1, limit: 1 })
        .then(({ entries }) => {
          const entry = entries[0];
          const key = field(node, "status_note").trim() ? "status_note" : "description";
          if (
            active &&
            entry?.rev === node.rev &&
            entry.node_diffs.some(
              (d) => d.node_id === node.id && d.before?.fields[key] !== d.after?.fields[key],
            )
          )
            setAuthor(entry.actor_id);
        })
        .catch(() => {});
    return () => {
      active = false;
    };
  }, [client, node.id, node.rev, hasNote]);
  return (
    <section className="status-card" aria-label="Project status">
      <div className="status-card-meta">
        <div>
          <h2 className="section-title">Project status</h2>
          {author ? (
            <span className="status-card-author"><ActorAvatar actor={author} full size="xs" /></span>
          ) : (
            node.created_by && <span>Project created by <ActorAvatar actor={node.created_by} full size="xs" /></span>
          )}
          {touchedAt(node) > 0 && (
            <time title={new Date(touchedAt(node)).toLocaleString()}>
              {" "}
              · Updated {relTime(touchedAt(node))}
            </time>
          )}
        </div>
        {allowed && !draft && (
          <Button variant="ghost" size="xs" onClick={() => setDraft({ base: node, text: note })}>
            Edit status
          </Button>
        )}
      </div>
      {draft ? (
        <form
          className="grid gap-2"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            try {
              if (
                await run(() =>
                  apply(
                    client,
                    [{ op: "patch_node", target: node.id, fields: { status_note: draft.text } }],
                    draft.base,
                  ),
                )
              )
                setDraft(undefined);
            } finally {
              setBusy(false);
            }
          }}
        >
          <Textarea
            aria-label="Project status note"
            rows={4}
            value={draft.text}
            onChange={(e) => setDraft({ ...draft, text: e.target.value })}
          />
          <div className="flex justify-end gap-2">
            <Button variant="ghost" size="sm" disabled={busy} onClick={() => setDraft(undefined)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={busy}>
              Save status
            </Button>
          </div>
        </form>
      ) : (
        <Markdown className="status-card-body">{note || "No project update yet."}</Markdown>
      )}
    </section>
  );
}

function MilestoneRow({ node, open }: { node: GraphNode; open: () => void }) {
  const { graph } = useWork();
  const [expanded, setExpanded] = useState(false);
  const { done, total, segments } = milestoneProgress(graph, node);
  const name = nameOf(node);
  const code = /^(M(\d+))\b[\s:·–—-]*/i.exec(name);
  const state = field(node, "state") || "planned";
  const summary = field(node, "summary").trim();
  const description = field(node, "description").trim();
  const text = expanded && description ? description : summary || description;
  const due = new Date(Number(node.fields.due_at_ms));
  return (
    <article className="milestone-row-card">
      <button type="button" className="milestone-link" onClick={open} aria-label={"View work for " + name}>
        <span className="milestone-top">
          <span className="milestone-id-title">
            {code && (
              <span className="m-code" style={{ background: "var(--m" + (Number(code[2]) % 8) + ")" }}>
                {code[1]}
              </span>
            )}
            <span className="milestone-name">{code ? name.slice(code[0].length) || code[1] : name}</span>
          </span>
          <span className="milestone-right">
            <span className={"state-label " + state}>{humanize(state)}</span>
            <span className="milestone-count">
              {done} / {total}
            </span>
          </span>
        </span>
        <span className="segmented-bar" aria-label={done + " of " + total + " complete"}>
          {segments.map(({ state, count }) => (
            <span
              key={state}
              title={humanize(state) + " · " + count}
              className="segment"
              data-state={state}
              style={{ flexGrow: count }}
            />
          ))}
        </span>
      </button>
      {Number.isFinite(due.getTime()) && node.fields.due_at_ms != null && (
        <time className="section-meta" dateTime={due.toISOString()}>
          Due {due.toLocaleDateString()}
        </time>
      )}
      {text && (
        <div className="milestone-summary">
          <div className={expanded ? "" : "line-clamp-3"}>
            <Markdown>{text}</Markdown>
          </div>
          {(description || text.length > 160 || text.split("\n").length > 3) && (
            <button
              type="button"
              className="mt-1 text-xs text-muted-foreground"
              aria-expanded={expanded}
              onClick={() => setExpanded(!expanded)}
            >
              {expanded ? "Show less" : "Read more"}
            </button>
          )}
        </div>
      )}
    </article>
  );
}

function projectTasks(graph: Graph, id: string, descendants: boolean) {
  const ids = descendants ? projectFamily(graph, id) : new Set([id]);
  const tasks = new Map<string, GraphNode>();
  for (const projectId of ids) {
    const p = graph.byId.get(projectId);
    if (p)
      for (const n of related(graph, p, "in_project", "in")) {
        if (n.node_type === "task") tasks.set(n.id, n);
        if (n.node_type === "milestone")
          for (const t of related(graph, n, "in_milestone", "in"))
            if (t.node_type === "task" && !related(graph, t, "in_project").length) tasks.set(t.id, t);
      }
  }
  return [...tasks.values()].sort(byName);
}

function OverviewBody({ node, openProject }: { node: GraphNode; openProject: OpenProject }) {
  const { graph, create, inspect } = useWork();
  const [include, setInclude] = useState(false);
  const tasks = useMemo(() => projectTasks(graph, node.id, include), [graph, node.id, include]);
  const milestones = related(graph, node, "in_project", "in")
    .filter((n) => n.node_type === "milestone")
    .sort(byName);
  const children = related(graph, node, "parent_project", "in")
    .filter((n) => n.node_type === "project" && n.fields.archived !== true)
    .sort(compareProjects);
  const manager = projectManager(graph, node);
  const human = related(graph, node, "human_manager")[0];
  return (
    <div className="content-scroll">
      <div className="content-column">
        <header>
          <div className="project-head">
            <div className="project-title-row">
              <h1 className="project-title">{nameOf(node)}</h1>
              <Health node={node} />
            </div>
            <div className="flex items-center gap-1">
              {node.fields.archived !== true && <CreateMenu full label="New in project" project={node.id} create={create} />}
              <ProjectMenu project={node} />
            </div>
          </div>
          <div className="manager-line">
            {human && (
              <span>
                <Avatar node={human} full />
              </span>
            )}
            {manager && (
              <span>
                <Avatar node={manager.agent} full />
                {manager.owner.id !== node.id && <small>Inherited from {nameOf(manager.owner)}</small>}
              </span>
            )}
          </div>
        </header>
        <ProjectStatus node={node} />
        {children.length > 0 && (
          <section className="section">
            <h2 className="section-title">Subprojects</h2>
            <div className="subprojects-row">
              {children.map((child) => {
                const manager =
                  projectManager(graph, child)?.agent ?? related(graph, child, "human_manager")[0];
                return (
                  <button className="subproject-item" key={child.id} onClick={() => openProject(child.id)}>
                    <span>{nameOf(child)}</span>
                    <Health node={child} />
                    <small>
                      {manager && <><Avatar node={manager} size="xs" full /> · </>}
                      {projectTasks(graph, child.id, true).length} items
                    </small>
                  </button>
                );
              })}
            </div>
          </section>
        )}
        {milestones.length > 0 && (
          <section className="section" aria-label="Milestones">
            <h2 className="section-title">Milestones</h2>
            <div className="milestone-list">
              {milestones.map((m) => (
                <MilestoneRow key={m.id} node={m} open={() => openProject(node.id, "work", m.id)} />
              ))}
            </div>
          </section>
        )}
        <section className="section">
          <div className="section-head">
            <h2 className="section-title">Direct work</h2>
            <label className="section-meta flex items-center gap-2">
              <input type="checkbox" checked={include} onChange={(e) => setInclude(e.target.checked)} />
              Include subprojects
            </label>
          </div>
          {tasks.slice(0, 6).map((t) => (
            <button
              type="button"
              key={t.id}
              className="flex min-w-0 items-center gap-2 text-left"
              onClick={() => inspect(t)}
            >
              <StatusIcon state={field(t, "state")} />
              {nameOf(t)}
            </button>
          ))}
          {!tasks.length && <p className="section-meta">No work items yet.</p>}
          <Button
            variant="link"
            size="xs"
            className="justify-self-start self-start"
            onClick={() => openProject(node.id, "work")}
          >
            View work <ChevronRight />
          </Button>
        </section>
      </div>
    </div>
  );
}

function Chat({ node }: { node: GraphNode }) {
  const { client, graph } = useWork();
  const manager = projectManager(graph, node);
  const discussion = useDiscussion(client, node.id, node.rev);
  return (
    <aside className="agent-rail" aria-label="Manager chat">
      <header className="rail-header">
        <div>
          <h2 className="agent-name">{manager ? <Avatar node={manager.agent} full /> : "Project discussion"}</h2>
          {manager && (
            <p className="agent-role">
              Managing agent{manager.owner.id !== node.id && " · Inherited from " + nameOf(manager.owner)}
            </p>
          )}
        </div>
      </header>
      <DiscussionTimeline node={node} managerChat discussion={discussion} canAttach={false} />
    </aside>
  );
}

export default function ProjectOverview({
  node,
  tab,
  mode,
  onModeChange,
  openProject,
}: {
  node: GraphNode;
  tab: ProjectTab;
  mode?: IssueMode;
  onModeChange?: (mode: IssueMode) => void;
  openProject: OpenProject;
}) {
  const { graph, client, inspect, headRev, run, plugins, desktop = true, milestone } = useWork();
  const chain = projectLineage(graph, node).reverse();
  const canChat = graph.ontology.node_types.project?.compose?.some((t) => t.trait === "std.commentable");
  const rules = plugins.includes("plug.subscriptions");
  const selected = tab === "rules" && !rules || tab === "chat" && (desktop || !canChat) ? "overview" : tab;
  const tabs = ["overview", "work", "decisions", "activity", ...(rules ? ["rules"] : []), ...(!desktop && canChat ? ["chat"] : [])];
  return (
    <Tabs
      className="project-page"
      value={selected}
      onValueChange={(t) => openProject(node.id, t as ProjectTab)}
    >
      <div className="topbar">
        <nav className="breadcrumb" aria-label="Project breadcrumb">
          {chain.map((p) => (
            <span key={p.id}>
              {p.id === node.id ? (
                <strong>{nameOf(p)}</strong>
              ) : (
                <>
                  <button onClick={() => openProject(p.id)}>{nameOf(p)}</button> /{" "}
                </>
              )}
            </span>
          ))}
        </nav>
        <TabsList className="tab-bar" aria-label="Project sections">
          {tabs.map((t) => (
            <TabsTrigger className="tab-btn" key={t} value={t}>
              {humanize(t)}
            </TabsTrigger>
          ))}
        </TabsList>
      </div>
      {node.fields.archived === true && <div className="flex items-center gap-3 border-b border-border px-4 py-2 text-sm">
        Archived project <Button size="xs" onClick={() => void run(() => setProjectArchived(client, node, false))}>Restore</Button>
      </div>}
      <TabsContent value="activity" className="project-tab-panel px-3 pt-3 desk:px-5 desk:pt-4">
        <ActivityView client={client} graph={graph} scopeNodeId={node.id} scopeLabel={nameOf(node)} placementEdges={projectPlacementEdges} headRev={headRev} onInspectNode={inspect} />
      </TabsContent>
      {rules && <TabsContent value="rules" className="project-tab-panel"><ProjectRulesPanel project={node} /></TabsContent>}
      <TabsContent value="overview" className="workspace-body">
        <OverviewBody node={node} openProject={openProject} />
        {desktop && canChat && <Chat node={node} />}
      </TabsContent>
      <TabsContent value="work" className="project-tab-panel">
        {milestone && (
          <div className="flex items-center gap-2 border-b border-border px-4 py-2">
            {nameOf(graph.byId.get(milestone))}
            <Button size="xs" variant="ghost" onClick={() => openProject(node.id, "work")}>
              Clear milestone
            </Button>
          </div>
        )}
        <IssueViews mode={mode} onModeChange={onModeChange} spec={{ kind: "board", node_type: "task" }} />
      </TabsContent>
      <TabsContent value="decisions" className="project-tab-panel">
        <Decisions />
      </TabsContent>
      {!desktop && canChat && (
        <TabsContent value="chat" className="project-tab-panel">
          <Chat node={node} />
        </TabsContent>
      )}
    </Tabs>
  );
}

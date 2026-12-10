import { Avatar } from "../components/Avatar";
import { useEffect, useRef, useState } from "react";
import type { GraphNode } from "../api/types";
import { Button } from "../components/ui/button";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "../components/ui/dialog";
import { Input, Label, NativeSelect } from "../components/ui/input";
import { nameOf, projectManager, related, typeLabel } from "../model";
import { useWork } from "../workspace";
import { contentDestinations, deleteBlocker, deleteProject, oversizedDelete, projectContentCounts, readProjectContents, type ProjectContents } from "./deletion";
import { moveProject, setProjectArchived, type UndoProjectMove } from "./move";
import { parentOf, projectPath, validMoveDestinations } from "./rank";

interface ProjectDialogProps {
  project: GraphNode;
  onClose: () => void;
}

export interface MoveProjectDialogProps extends ProjectDialogProps {
  onMoved: (undo: UndoProjectMove) => void;
}

export function MoveProjectDialog({ project, onClose, onMoved }: MoveProjectDialogProps) {
  const { graph, client, run } = useWork();
  const parent = parentOf(graph, project);
  const [selected, select] = useState(parent?.id ?? "");
  const [query, search] = useState("");
  const [busy, setBusy] = useState(false);
  const choices = validMoveDestinations(graph, project);
  const destination = choices.find(d => (d.project?.id ?? "") === selected);
  const options = choices.filter(d => !d.project || ((!d.disabledReason || d.disabledReason === "Max nesting depth (8)")
    && d.path.toLowerCase().includes(query.trim().toLowerCase())));
  const before = projectManager(graph, project)?.agent;
  const after = related(graph, project, "agent_manager")[0] ?? projectManager(graph, destination?.project ?? undefined)?.agent;
  const valid = !!destination && options.includes(destination) && !destination.disabledReason && selected !== (parent?.id ?? "");
  async function move() {
    if (!valid || busy) return;
    setBusy(true);
    let undo: UndoProjectMove | undefined;
    try {
      if (await run(async () => { undo = await moveProject(client, graph, project, selected || null); }) && undo) {
        onMoved(undo);
        onClose();
      }
    } finally { setBusy(false); }
  }
  return (
    <Dialog open onOpenChange={open => { if (!open && !busy) onClose(); }}>
      <DialogContent hideClose={busy}>
        <DialogHeader>
          <DialogTitle>Move {nameOf(project)}</DialogTitle>
          <DialogDescription>Choose the project's new parent.</DialogDescription>
        </DialogHeader>
        <DialogBody className="grid gap-3">
          <Input type="search" aria-label="Search projects" placeholder="Search projects…" value={query} onChange={e => search(e.target.value)} />
          <fieldset className="grid max-h-60 gap-1 overflow-y-auto">
            <legend className="sr-only">New parent</legend>
            {options.map(({ project: option, path, disabledReason }) => (
              <label key={option?.id ?? ""} className="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm hover:bg-accent has-disabled:text-muted-foreground">
                <input type="radio" name="project-parent" checked={selected === (option?.id ?? "")}
                  disabled={!!disabledReason} onChange={() => select(option?.id ?? "")} />
                <span className="min-w-0 wrap-anywhere">{path}</span>
                {disabledReason && <span className="text-xs text-muted-foreground">{disabledReason}</span>}
              </label>
            ))}
          </fieldset>
          <div aria-live="polite" className="grid gap-1 border-t border-border pt-3 text-[13px]">
            <p className="wrap-anywhere">{projectPath(graph, project)} → {destination?.project ? destination.path + " / " : ""}{nameOf(project)}</p>
            <p className="text-muted-foreground">Managing agent: {before?.id === after?.id ? "Unchanged"
              : <>{before ? <Avatar node={before} size="xs" full /> : "Unassigned"} → {after ? <Avatar node={after} size="xs" full /> : "Unassigned"}</>}</p>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={onClose}>Cancel</Button>
          <Button disabled={!valid || busy} onClick={() => void move()}>Move project</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface DeleteProjectDialogProps extends ProjectDialogProps {
  onDeleted?: (hash: string) => void;
}

function countLabel(count: number, noun: string) {
  return count.toLocaleString("en-US") + " " + noun + (count === 1 ? "" : "s");
}

export function DeleteProjectDialog({ project, onClose, onDeleted }: DeleteProjectDialogProps) {
  const { client, graph, session, run } = useWork();
  const [acknowledged, acknowledge] = useState<ProjectContents>();
  const [review, setReview] = useState<ProjectContents>();
  const [attempt, reload] = useState(0);
  const [error, setError] = useState("");
  const [selection, select] = useState<string>();
  const [busy, setBusy] = useState(false);
  // A background shell refresh must not replace the counts being confirmed.
  const graphCache = useRef(graph);
  graphCache.current = graph;
  useEffect(() => {
    let active = true;
    setReview(undefined);
    setError("");
    readProjectContents(client, graphCache.current, project.id).then(contents => {
      if (active) setReview(contents);
    }).catch(() => {
      if (active) setError("The project contents could not be read. Refresh the counts or archive the project.");
    });
    return () => { active = false; };
  }, [client, project.id, attempt]);

  const counts = review && projectContentCounts(review);
  const populated = !!counts && counts.subprojects + counts.milestones + counts.tasks + counts.surfaces > 0;
  const choices = review ? contentDestinations(graph, review) : [];
  const available = choices.filter(d => !d.disabledReason);
  const fallback = available.find(d => d.project && d.project.id === review?.parentId)
    ?? available.find(d => d.project) ?? available[0];
  const destination = selection ?? fallback?.project?.id ?? "";
  const valid = !populated || available.some(d => (d.project?.id ?? "") === destination);
  const blocker = review && deleteBlocker(session, review, !!client.demo);
  const tooLarge = review && oversizedDelete(review, populated ? destination || null : null);
  const archived = (review?.project ?? project).fields.archived === true;

  const losesDiscussion = !!review && review.threads.length + review.comments.length > 0;
  const needsAcknowledgement = losesDiscussion && review !== acknowledged;

  async function archive() {
    if (busy) return;
    setBusy(true);
    try {
      if (await run(() => setProjectArchived(client, review?.project ?? project, true))) onClose();
    } finally { setBusy(false); }
  }
  async function remove() {
    if (!review || !valid || blocker || tooLarge || busy || error || needsAcknowledgement) return;
    setBusy(true);
    let target: string | undefined;
    try {
      const ok = await run(async () => {
        try { target = await deleteProject(client, graph, session, review, populated ? destination || null : null); }
        catch (e) {
          setError(e instanceof Error && !("code" in e) ? e.message : "The project changed or contains protected items. Refresh the counts to review its current contents.");
          // A completed archive survives a failed move/delete. Reflect it and
          // keep confirmation disabled until the operator requests fresh counts.
          const latest = await readProjectContents(client, graphCache.current, project.id).catch(() => undefined);
          if (latest) setReview(latest);
        }
      });
      if (ok && target) {
        onClose();
        if (onDeleted) onDeleted(target);
        else window.location.hash = target;
      }
    } finally { setBusy(false); }
  }

  return (
    <Dialog open onOpenChange={open => { if (!open && !busy) onClose(); }}>
      <DialogContent hideClose={busy}>
        <DialogHeader>
          <DialogTitle>Delete {nameOf(project)}?</DialogTitle>
          <DialogDescription>{archived ? "This project is archived." : "Archiving keeps the contents in place and preserves their history. You can restore the project later."}</DialogDescription>
        </DialogHeader>
        <DialogBody className="grid gap-4 text-sm">
          {!archived && <Button className="justify-self-start" disabled={busy} onClick={() => void archive()}>Archive project</Button>}
          <section aria-label="Permanent deletion" className="grid gap-3 border-t border-border pt-4">
            {!review && !error && <p role="status">Checking project contents…</p>}
            {counts && <p className="text-subtle-foreground tabular-nums">
              {[countLabel(counts.subprojects, "subproject"), countLabel(counts.milestones, "milestone"),
                countLabel(counts.tasks, typeLabel(graph.ontology, "task").toLowerCase()), countLabel(counts.surfaces, "scoped surface"), countLabel(counts.obligations, "obligation")].join(" · ")}
            </p>}
            {blocker && <p role="note">{blocker}</p>}
            {!blocker && tooLarge && <div role="note">
              <p>{tooLarge.guidance}</p>
              <details className="mt-1 text-xs text-muted-foreground">
                <summary>Change size</summary>
                {countLabel(tooLarge.required, "operation")} required (limit {tooLarge.limit.toLocaleString("en-US")}).
              </details>
            </div>}
            {review && <p className="text-muted-foreground">
              {review.threads.length || review.comments.length
                ? `Deleting this project permanently removes ${countLabel(review.threads.length, "discussion thread")} and ${countLabel(review.comments.length, "comment")}. This cannot be undone.`
                : "This project has 0 discussion threads and 0 comments. Permanent deletion cannot be undone."}
            </p>}
            {review && !blocker && !tooLarge && losesDiscussion && <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1" checked={acknowledged === review} disabled={busy}
                onChange={e => acknowledge(e.target.checked ? review : undefined)} />
              I understand this permanently deletes {countLabel(review.threads.length, "discussion thread")} and {countLabel(review.comments.length, "comment")}.
            </label>}
            {review && !blocker && <>
              {populated && <Label>Move contents before deletion
                <NativeSelect value={destination} onChange={e => select(e.target.value)} disabled={busy}>
                  {choices.map(d => <option key={d.project?.id ?? ""} value={d.project?.id ?? ""} disabled={!!d.disabledReason}>
                    {d.path}{d.disabledReason && " — " + d.disabledReason}
                  </option>)}
                </NativeSelect>
              </Label>}
              {!valid && <p role="note">Create or restore a destination project to receive these items.</p>}
              {populated && valid && !destination && <p>Subprojects move to the top level. Scoped surfaces become unscoped.</p>}
            </>}
            {error && <div role="alert" className="grid justify-items-start gap-2">{error}
              <Button size="sm" variant="outline" disabled={busy} onClick={() => reload(n => n + 1)}>Refresh counts</Button>
            </div>}
          </section>
        </DialogBody>
        <DialogFooter>
          <Button variant="ghost" disabled={busy} onClick={onClose}>Cancel</Button>
          {review && !blocker && <Button variant="destructive-outline" disabled={busy || !valid || !!tooLarge || !!error || needsAcknowledgement} onClick={() => void remove()}>
            {populated ? "Move contents, then delete" : "Delete project"}
          </Button>}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

import { useEffect, useState, type DragEvent, type KeyboardEvent } from "react";
import { Ellipsis } from "lucide-react";
import type { GraphNode } from "../api/types";
import { Button } from "../components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "../components/ui/dropdown-menu";
import { nameOf } from "../model";
import { useWork } from "../workspace";
import { DeleteProjectDialog, MoveProjectDialog } from "./ProjectDialogs";
import { dropProject, projectSiblings, reorderProject, setProjectArchived, type DropZone, type MoveDirection, type UndoProjectMove } from "./move";
import { parentOf } from "./rank";

export function handleProjectShortcut(event: KeyboardEvent, move: (direction: MoveDirection) => void) {
  if (event.defaultPrevented || !event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
  event.preventDefault();
  event.stopPropagation();
  move(event.key === "ArrowUp" ? "up" : "down");
}

export function projectDropZone(clientY: number, rect: Pick<DOMRect, "top" | "height">): DropZone {
  const fraction = (clientY - rect.top) / rect.height;
  return fraction < 0.25 ? "above" : fraction >= 0.75 ? "below" : "inside";
}

/** Install once on the tree. Spread rowProps on the row, not its nested children. */
export function useProjectDrag(onMoved: (undo: UndoProjectMove) => void, onExpand?: (id: string) => void) {
  const { client, graph, run } = useWork();
  const [draggingId, setDragging] = useState<string | null>(null);
  const [targetId, setTarget] = useState<string | null>(null);
  const [zone, setZone] = useState<DropZone>("inside");
  useEffect(() => {
    if (!draggingId || !targetId || targetId === draggingId || zone !== "inside" || !onExpand) return;
    const timer = window.setTimeout(() => onExpand(targetId), 600);
    return () => window.clearTimeout(timer);
  }, [draggingId, targetId, zone, onExpand]);
  const reset = () => { setDragging(null); setTarget(null); };
  function targetProps(target: GraphNode | null) {
    const position = (e: DragEvent<HTMLElement>) => target ? projectDropZone(e.clientY, e.currentTarget.getBoundingClientRect()) : "inside";
    return {
      "data-drop-zone": draggingId && targetId === (target?.id ?? "") ? zone : undefined,
      onDragOver(e: DragEvent<HTMLElement>) {
        if (!draggingId || draggingId === target?.id) return;
        e.preventDefault();
        e.stopPropagation();
        e.dataTransfer.dropEffect = "move";
        setTarget(target?.id ?? "");
        setZone(position(e));
      },
      onDragLeave(e: DragEvent<HTMLElement>) {
        if (!e.currentTarget.contains(e.relatedTarget instanceof Node ? e.relatedTarget : null)) setTarget(null);
      },
      onDrop(e: DragEvent<HTMLElement>) {
        if (!draggingId) return;
        e.preventDefault();
        e.stopPropagation();
        const source = graph.byId.get(draggingId);
        const where = position(e);
        reset();
        if (source && source.id !== target?.id) void run(async () => onMoved(await dropProject(client, graph, source, target, where)));
      },
    };
  }
  return {
    draggingId,
    showTopLevel: !!draggingId && !!graph.byId.get(draggingId) && !!parentOf(graph, graph.byId.get(draggingId)!),
    topLevelProps: targetProps(null),
    rowProps: (node: GraphNode) => ({
      ...targetProps(node),
      draggable: true,
      onDragStart(e: DragEvent<HTMLElement>) {
        e.stopPropagation();
        e.dataTransfer.setData("text/plain", node.id);
        e.dataTransfer.effectAllowed = "move";
        setDragging(node.id);
      },
      onDragEnd: reset,
    }),
  };
}

export interface ProjectMenuProps {
  project: GraphNode;
  className?: string;
  onMoved?: (undo: UndoProjectMove) => void;
  onDeleted?: (hash: string) => void;
}

export function ProjectMenu({ project, className, onMoved, onDeleted }: ProjectMenuProps) {
  const { client, graph, run, inspect } = useWork();
  const [dialog, open] = useState<"move" | "delete" | null>(null);
  const [undo, setUndo] = useState<UndoProjectMove>();
  const archived = project.fields.archived === true;
  const siblings = projectSiblings(graph, parentOf(graph, project)?.id ?? null, archived);
  const index = siblings.findIndex(n => n.id === project.id);
  const moved = (action: UndoProjectMove) => onMoved ? onMoved(action) : setUndo(() => action);
  const reorder = (direction: MoveDirection) => void run(async () => {
    const action = await reorderProject(client, graph, project, direction);
    if (action) moved(action);
  });
  return <>
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon-sm" className={className} aria-label={"Project actions for " + nameOf(project)}
          onKeyDown={e => handleProjectShortcut(e, reorder)}><Ellipsis /></Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem disabled={index <= 0} onSelect={() => reorder("up")}>Move up</DropdownMenuItem>
        <DropdownMenuItem disabled={index < 0 || index >= siblings.length - 1} onSelect={() => reorder("down")}>Move down</DropdownMenuItem>
        <DropdownMenuItem onSelect={() => open("move")}>Move to project…</DropdownMenuItem>
        <DropdownMenuItem onSelect={() => inspect(project)}>Edit details</DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => void run(() => setProjectArchived(client, project, !archived))}>
          {archived ? "Restore project" : "Archive project"}
        </DropdownMenuItem>
        <DropdownMenuItem tone="destructive" onSelect={() => open("delete")}>Delete project…</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
    {dialog === "move" && <MoveProjectDialog project={project} onClose={() => open(null)} onMoved={moved} />}
    {dialog === "delete" && <DeleteProjectDialog project={project} onClose={() => open(null)} onDeleted={onDeleted} />}
    {undo && <div role="status" className="fixed right-4 bottom-4 z-50 flex items-center gap-3 rounded-md border border-border bg-popover px-3 py-2 text-sm shadow-elevation">
      Project moved <Button size="xs" variant="outline" onClick={async () => { if (await run(undo)) setUndo(undefined); }}>Undo</Button>
      <Button size="xs" variant="ghost" onClick={() => setUndo(undefined)}>Dismiss</Button>
    </div>}
  </>;
}

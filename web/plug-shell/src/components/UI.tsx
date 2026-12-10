import { kindName } from "../model";
import { useWork } from "../workspace";
import {
  Bot,
  Check,
  Circle,
  CircleDashed,
  CircleDot,
  CircleOff,
  CirclePause,
  CircleSlash,
  Diamond,
  Flag,
  Hand,
  Layers,
  MoonStar,
  UserRound,
} from "lucide-react";
import type { GraphNode } from "../api/types";
import { cn } from "../lib/utils";
import { field, humanize, nameOf } from "../model";
import { Badge } from "./ui/badge";

const stateIcon: Record<string, typeof Circle> = {
  open: CircleDashed,
  in_progress: CircleDot,
  in_review: CirclePause,
  blocked: CircleOff,
  deferred: MoonStar,
  done: Check,
  completed: Check,
  cancelled: CircleSlash,
};
const stateColor: Record<string, string> = {
  open: "text-state-open",
  in_progress: "text-state-progress",
  in_review: "text-state-review",
  blocked: "text-state-blocked",
  deferred: "text-state-deferred",
  done: "text-state-done",
  completed: "text-state-done",
  cancelled: "text-state-cancelled",
};
export function StatusIcon({ state, className }: { state: string; className?: string }) {
  const Icon = stateIcon[state] ?? Circle;
  return (
    <Icon
      className={cn("size-3.5 shrink-0", stateColor[state] ?? "text-muted-foreground", className)}
      aria-label={humanize(state) || "No state"}
      role="img"
    />
  );
}
/** State as icon + label, compact. */
export function StateBadge({ state, className }: { state: string; className?: string }) {
  if (!state) return null;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 text-xs font-medium whitespace-nowrap text-subtle-foreground",
        className,
      )}
    >
      <StatusIcon state={state} />
      {humanize(state)}
    </span>
  );
}
export function Avatar({ node, full = false }: { node?: GraphNode; full?: boolean }) {
  if (!node) return null;
  const agent = node.node_type === "agent";
  const name = nameOf(node);
  return (
    <span
      className="inline-flex min-w-0 items-center gap-1.5 text-[13px] text-subtle-foreground"
      title={name + " · " + node.node_type}
    >
      <span
        className={cn(
          "inline-flex size-5 shrink-0 items-center justify-center rounded-full text-[10px] font-semibold",
          agent ? "bg-state-review/15 text-state-review" : "bg-secondary text-foreground",
        )}
      >
        {agent ? <Bot className="size-3" /> : name.slice(0, 1).toUpperCase()}
      </span>
      {full && <span className="truncate">{name}</span>}
    </span>
  );
}
const priorityTone = ["text-destructive", "text-attention", "text-warning", "text-subtle-foreground", "text-muted-foreground"];
/** Urgency pill: P0 loud, P4 quiet. */
export function PriorityPill({
  priority,
  className,
}: {
  priority: number | string | undefined;
  className?: string;
}) {
  const p =
    priority === undefined || priority === null || priority === ""
      ? undefined
      : Number(priority);
  const label = p === undefined || !Number.isFinite(p) ? "—" : "P" + p;
  return (
    <span
      title={p === undefined ? "No priority" : "Priority " + p}
      className={cn(
        "inline-flex h-5 shrink-0 items-center rounded-[5px] border px-1.5 font-mono text-[11px] font-semibold tabular-nums",
        p === 0
          ? "border-destructive/40 bg-destructive/12 text-destructive"
          : p === 1
            ? "border-attention/35 bg-attention/10 text-attention"
            : "border-border bg-muted " + (p === undefined ? "text-faint-foreground" : priorityTone[p] ?? "text-muted-foreground"),
        className,
      )}
    >
      {label}
    </span>
  );
}
export function Priority({ node }: { node: GraphNode }) {
  return <PriorityPill priority={node.fields.priority as number | undefined} />;
}
export function Kind({ node }: { node: GraphNode }) {
  const kind = field(node, "kind");
  const { graph } = useWork();
  return (
    <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
      <span
        aria-hidden
        className={cn(
          "size-1.5 rounded-full",
          kind === "bug" ? "bg-destructive" : kind === "decision" ? "bg-attention" : "bg-faint-foreground",
        )}
      />
      {kindName(graph.ontology.node_types[node.node_type], kind)}
    </span>
  );
}
export function Milestone({ name }: { name: string }) {
  return (
    <Badge tone="outline" className="max-w-40">
      <Flag />
      <span className="truncate">{name}</span>
    </Badge>
  );
}
export function ProjectLabel({ node, className }: { node?: GraphNode; className?: string }) {
  return (
    <span className={cn("inline-flex min-w-0 items-center gap-1 text-xs text-muted-foreground", className)}>
      <Layers className="size-3 shrink-0" />
      <span className="truncate">{node ? nameOf(node) : "No project"}</span>
    </span>
  );
}
/** Marks work that is waiting on the signed-in human's decision. */
export function NeedsYouBadge({
  onClick,
  className,
}: {
  onClick?: () => void;
  className?: string;
}) {
  const body = (
    <>
      <Hand />
      Needs you
    </>
  );
  return onClick ? (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onClick();
      }}
      className={cn(
        "inline-flex h-5 shrink-0 items-center gap-1 rounded-[5px] border border-attention/40 bg-attention/14 px-1.5 text-[11px] font-semibold text-attention transition-colors hover:bg-attention/22 [&_svg]:size-3",
        className,
      )}
    >
      {body}
    </button>
  ) : (
    <Badge tone="attention" className={className}>
      {body}
    </Badge>
  );
}
export function Empty({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-2 px-6 py-12 text-center text-[13px] text-muted-foreground",
        className,
      )}
    >
      <Diamond className="size-4 text-faint-foreground" />
      {children}
    </div>
  );
}
export function Principal({
  node,
  id,
  provider,
}: {
  node?: GraphNode;
  id: string;
  provider: string;
}) {
  return (
    <div className="flex min-w-0 items-center gap-2">
      {node ? (
        <Avatar node={node} />
      ) : (
        <UserRound className="size-4 text-muted-foreground" />
      )}
      <div className="grid min-w-0 leading-tight">
        <strong className="truncate text-[13px] font-medium text-foreground">
          {node ? nameOf(node) : id}
        </strong>
        <small className="truncate text-[11px] text-muted-foreground">
          {node
            ? node.node_type + (field(node, "role") ? " · " + field(node, "role") : "")
            : provider === "builtin.anonymous_loopback"
              ? "Loopback session"
              : "Authenticated session"}
        </small>
      </div>
    </div>
  );
}
/** Mono, never-truncated readable ID. */
export function Ticket({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <span className={cn("font-mono text-[11.5px] whitespace-nowrap text-muted-foreground tabular-nums", className)}>
      {children}
    </span>
  );
}
/** Small uppercase section label. */
export function SectionLabel({ children, className, ...props }: React.HTMLAttributes<HTMLHeadingElement>) {
  return (
    <h3
      className={cn(
        "flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase [&_svg]:size-3.5",
        className,
      )}
      {...props}
    >
      {children}
    </h3>
  );
}

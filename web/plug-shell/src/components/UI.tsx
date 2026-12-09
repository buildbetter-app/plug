import {
  Bot,
  Check,
  Circle,
  CircleDashed,
  CircleDot,
  CircleOff,
  CirclePause,
  Diamond,
  Flag,
  Signal,
  UserRound,
} from "lucide-react";
import type { GraphNode } from "../api/types";
import { field, humanize, nameOf } from "../model";
export function StatusIcon({ state }: { state: string }) {
  const Icon =
    (
      {
        open: CircleDashed,
        in_progress: CircleDot,
        in_review: CirclePause,
        blocked: CircleOff,
        done: Check,
      } as Record<string, typeof Circle>
    )[state] ?? Circle;
  return (
    <Icon
      className={"status s-" + state}
      aria-label={humanize(state)}
      size={14}
    />
  );
}
export function Avatar({
  node,
  full = false,
}: {
  node?: GraphNode;
  full?: boolean;
}) {
  if (!node) return null;
  const agent = node.node_type === "agent";
  const name = nameOf(node);
  return (
    <span
      className={"person " + (agent ? "agent" : "human")}
      title={name + " · " + node.node_type}
    >
      <span className="avatar">
        {agent ? <Bot size={12} /> : name.slice(0, 1).toUpperCase()}
      </span>
      {full && name}
    </span>
  );
}
export function Priority({ node }: { node: GraphNode }) {
  return (
    <span
      className={"priority p" + field(node, "priority")}
      title={"Priority " + field(node, "priority")}
    >
      <Signal size={13} />P{field(node, "priority") || "—"}
    </span>
  );
}
export function Kind({ node }: { node: GraphNode }) {
  return (
    <span className={"kind k-" + field(node, "kind")}>
      <i />
      {field(node, "kind") || humanize(node.node_type)}
    </span>
  );
}
export function Milestone({ name }: { name: string }) {
  return (
    <span className="tag">
      <Flag size={11} />
      {name}
    </span>
  );
}
export function Empty({ children }: { children: React.ReactNode }) {
  return (
    <div className="empty">
      <Diamond size={17} />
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
    <div className="principal">
      {node ? <Avatar node={node} /> : <UserRound size={15} />}
      <div>
        <strong>{node ? nameOf(node) : id}</strong>
        <small>
          {node
            ? node.node_type + " / " + field(node, "role")
            : provider === "builtin.anonymous_loopback"
              ? "Loopback session"
              : "Authenticated session"}
        </small>
      </div>
    </div>
  );
}

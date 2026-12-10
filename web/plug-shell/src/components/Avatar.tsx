import { useState, type CSSProperties } from "react";
import type { GraphNode } from "../api/types";
import { cn } from "../lib/utils";
import { field, nameOf, principalFor } from "../model";
import { useWork } from "../workspace";

interface AvatarProps {
  node?: GraphNode;
  fallback?: string;
  identity?: string;
  full?: boolean;
  size?: "xs" | "sm" | "md";
  decorative?: boolean;
  title?: string;
}

export function Avatar({ node, fallback, identity, full, size = "sm", decorative, title }: AvatarProps) {
  const name = node ? nameOf(node) : fallback;
  const photo = field(node, "avatar_url");
  const [failed, setFailed] = useState("");
  if (!name) return null;
  const words = name
    .trim()
    .split(/[\s_./:-]+/u)
    .filter(Boolean);
  const first = (s = "") => Array.from(s)[0] ?? "";
  const initials =
    (first(words[0]) + (words.length > 1 ? first(words.at(-1)) : "")).toLocaleUpperCase() || "?";
  const id = node?.id ?? identity ?? name;
  let hash = 0;
  for (const c of id) hash = (Math.imul(hash, 31) + c.charCodeAt(0)) >>> 0;
  const description = title ?? (node ? name + " · " + node.node_type : name);
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5 align-middle" title={description}>
      <span
        className={cn("principal-avatar", "principal-avatar-" + size)}
        style={{ "--avatar-hue": (hash % 12) * 30 } as CSSProperties}
        role={full || decorative ? undefined : "img"}
        aria-label={full || decorative ? undefined : description}
        aria-hidden={full || decorative || undefined}
      >
        {photo && photo !== failed && /^(https?:\/\/|\/(?!\/))/.test(photo) ? (
          <img src={photo} alt="" referrerPolicy="no-referrer" onError={() => setFailed(photo)} />
        ) : (
          initials
        )}
      </span>
      {full && <span className="truncate">{name}</span>}
    </span>
  );
}

export function ActorAvatar({
  actor,
  ...props
}: Omit<AvatarProps, "node" | "fallback"> & { actor?: string }) {
  const { graph } = useWork();
  return <Avatar {...props} node={principalFor(graph, actor)} fallback={actor || "Unknown"} />;
}

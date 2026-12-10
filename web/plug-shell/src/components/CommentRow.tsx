import type { ReactNode } from "react";
import type { GraphNode } from "../api/types";
import { authorName, principalFor, relTime } from "../model";
import { useWork } from "../workspace";
import { ActorAvatar } from "./Avatar";

export function CommentRow({
  comment,
  detail,
  action,
  children,
  reply,
  replies,
}: {
  comment: GraphNode;
  detail?: string;
  action?: ReactNode;
  children: ReactNode;
  reply?: ReactNode;
  replies?: ReactNode;
}) {
  const { graph } = useWork();
  const time = comment.created_at_ms;
  return (
    <li className="comment-row">
      <span className="comment-portrait">
        <ActorAvatar actor={comment.created_by} size="md" decorative />
      </span>
      <div className="comment-card">
        <div className="comment-content">
          <div className="comment-byline">
            <strong>{authorName(graph, comment.created_by)}{principalFor(graph, comment.created_by)?.node_type === "agent" && <span className="sr-only"> (agent)</span>}</strong>
            {time != null && Number.isFinite(time) && (
              <time dateTime={new Date(time).toISOString()} title={new Date(time).toLocaleString()}>
                {relTime(time)}
              </time>
            )}
            {detail && (
              <span className="comment-detail" title={detail}>
                {detail}
              </span>
            )}
            {action}
          </div>
          {children}
        </div>
        {replies}
        {reply}
      </div>
    </li>
  );
}

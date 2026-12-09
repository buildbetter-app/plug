import { useCallback, useEffect, useRef, useState } from "react";
import type { PlugClient } from "../api/plugClient";
import type { GraphNode } from "../api/types";
import { field, touchedAt } from "../model";

export interface Discussion {
  /** Threads on the target, most recently active first. */
  threads: GraphNode[];
  /** Comments per thread ID, newest first. */
  byThread: Map<string, GraphNode[]>;
  /** Every comment on the target, newest first. */
  latest: { comment: GraphNode; thread: GraphNode }[];
}

export type DiscussionState =
  | { status: "loading"; data?: Discussion }
  | { status: "ready"; data: Discussion }
  | { status: "error"; error: string; data?: Discussion };

const newestFirst = (a: GraphNode, b: GraphNode) =>
  (b.created_at_ms ?? 0) - (a.created_at_ms ?? 0);

/**
 * Threads and comments are lazy node types (not part of the loaded graph), so
 * fetch them for one target on demand: thread edges, then thread nodes and
 * comment edges in parallel, then comment nodes in parallel.
 */
export async function fetchDiscussion(
  client: PlugClient,
  targetId: string,
): Promise<Discussion> {
  const { edges } = await client.rpc("edge.list", {
    node_id: targetId,
    direction: "in",
    kind: "discusses",
  });
  const threadIds = [...new Set(edges.map((e) => e.from))];
  if (!threadIds.length) return { threads: [], byThread: new Map(), latest: [] };
  const [threads, { edges: commentEdges }] = await Promise.all([
    Promise.all(threadIds.map((node_id) => client.rpc("node.get", { node_id }))),
    client.rpc("edge.list_batch", {
      node_ids: threadIds,
      direction: "in",
      kind: "in_thread",
    }),
  ]);
  const commentIds = [...new Set(commentEdges.map((e) => e.from))];
  const comments = await Promise.all(
    commentIds.map((node_id) => client.rpc("node.get", { node_id })),
  );
  const commentById = new Map(comments.map((c) => [c.id, c]));
  const threadById = new Map(threads.map((t) => [t.id, t]));
  const byThread = new Map<string, GraphNode[]>();
  const latest: Discussion["latest"] = [];
  for (const e of commentEdges) {
    if (e.to.kind !== "local") continue;
    const comment = commentById.get(e.from);
    const thread = threadById.get(e.to.value);
    if (!comment || !thread) continue;
    byThread.set(thread.id, [...(byThread.get(thread.id) ?? []), comment]);
    latest.push({ comment, thread });
  }
  for (const list of byThread.values()) list.sort(newestFirst);
  latest.sort((a, b) => newestFirst(a.comment, b.comment));
  const activity = (t: GraphNode) =>
    Math.max(touchedAt(t), touchedAt(byThread.get(t.id)?.[0]));
  threads.sort((a, b) => activity(b) - activity(a));
  return { threads, byThread, latest };
}

/**
 * Lazily load the discussion for one target with explicit loading and error
 * states. Keeps the last good data visible while refreshing.
 */
export function useDiscussion(
  client: PlugClient,
  targetId: string | undefined,
  refreshKey?: unknown,
) {
  const [state, setState] = useState<DiscussionState>({ status: "loading" });
  const [tick, setTick] = useState(0);
  const last = useRef<{ id?: string; data?: Discussion }>({});
  useEffect(() => {
    if (!targetId) return;
    let active = true;
    const keep = last.current.id === targetId ? last.current.data : undefined;
    setState({ status: "loading", data: keep });
    fetchDiscussion(client, targetId)
      .then((data) => {
        if (!active) return;
        last.current = { id: targetId, data };
        setState({ status: "ready", data });
      })
      .catch((e: unknown) => {
        if (!active) return;
        setState({
          status: "error",
          error: e instanceof Error ? e.message : String(e),
          data: keep,
        });
      });
    return () => {
      active = false;
    };
  }, [client, targetId, tick, refreshKey]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { ...state, reload };
}

/**
 * Post a comment on a target: reply to its most recently active open thread,
 * or open a new thread. Never touches obligations.
 */
export async function postComment(
  client: PlugClient,
  targetId: string,
  body: string,
  threads: GraphNode[] = [],
  title = "Question for the agent",
) {
  const open = threads.find((t) => field(t, "status") === "open");
  if (open)
    return client.command("std.threads", "thread.reply", {
      thread_id: open.id,
      body,
    });
  return client.command("std.threads", "thread.open", {
    target_id: targetId,
    title,
    initial_body: body,
  });
}

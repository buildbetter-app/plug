import { useCallback, useEffect, useRef, useState } from "react";
import type { PlugClient } from "../api/plugClient";
import type { CommittedEntry, GraphNode } from "../api/types";
import { useWork } from "../workspace";
import { field, touchedAt } from "../model";

export interface Discussion {
  /** Threads on the target, most recently active first. */
  threads: GraphNode[];
  /** Comments per thread ID, newest first. */
  byThread: Map<string, GraphNode[]>;
  attachments: Map<string, GraphNode[]>;
  replyParents: Map<string, string>;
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
  knownNodes?: ReadonlyMap<string, GraphNode>,
): Promise<Discussion> {
  const { edges } = await client.rpc("edge.list", {
    node_id: targetId,
    direction: "in",
    kind: "discusses",
  });
  const threadIds = [...new Set(edges.map((e) => e.from))];
  if (!threadIds.length) return { threads: [], byThread: new Map(), attachments: new Map(), replyParents: new Map(), latest: [] };
  const [threads, { edges: commentEdges }] = await Promise.all([
    Promise.all(threadIds.map((node_id) => client.rpc("node.get", { node_id }))),
    client.rpc("edge.list_batch", {
      node_ids: threadIds,
      direction: "in",
      kind: "in_thread",
    }),
  ]);
  const commentIds = [...new Set(commentEdges.map((e) => e.from))];
  const [comments, incoming] = await Promise.all([
    Promise.all(commentIds.map((node_id) => client.rpc("node.get", { node_id }))),
    commentIds.length ? client.rpc("edge.list_batch", {
      node_ids: commentIds, direction: "in",
    }) : { edges: [] },
  ]);
  const attached = incoming.edges.filter(e => e.kind === "attached_to");
  const replyParents = new Map(incoming.edges.filter(e => e.kind === "replies_to" && e.to.kind === "local").map(e => [e.from, e.to.value]));
  const artifacts = new Map(await Promise.all([...new Set(attached.map(e => e.from))]
    .map(async node_id => [node_id, knownNodes?.get(node_id) ?? await client.rpc("node.get", { node_id })] as const)));
  const attachments = new Map<string, GraphNode[]>();
  for (const edge of attached) {
    const artifact = artifacts.get(edge.from);
    if (artifact && edge.to.kind === "local")
      attachments.set(edge.to.value, [...(attachments.get(edge.to.value) ?? []), artifact]);
  }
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
  return { threads, byThread, latest, attachments, replyParents };
}

const subscriptions = new WeakMap<PlugClient, Set<(ids?: Set<string>) => void>>();

export function invalidateDiscussions(client: PlugClient, entries?: CommittedEntry[]) {
  const ids = new Set<string>();
  for (const entry of entries ?? []) {
    for (const { before, after } of entry.node_diffs) {
      for (const node of [before, after]) {
        if (node && ["thread", "comment", "artifact"].includes(node.node_type)) {
          ids.add(node.id);
          if (node.fields.thread_id) ids.add(String(node.fields.thread_id));
        }
      }
    }
    for (const { before, after } of entry.edge_diffs) {
      for (const edge of [before, after]) {
        if (edge?.to.kind === "local" && ["discusses", "in_thread", "attached_to", "replies_to"].includes(edge.kind)) {
          ids.add(edge.from);
          ids.add(edge.to.value);
        }
      }
    }
  }
  if (!entries || ids.size)
    subscriptions.get(client)?.forEach(notify => notify(entries ? ids : undefined));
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
  const { graph } = useWork();
  const knownNodes = useRef(graph.byId);
  knownNodes.current = graph.byId;
  const last = useRef<{ id?: string; data?: Discussion }>({});
  useEffect(() => {
    if (!targetId) return;
    let active = true;
    const keep = last.current.id === targetId ? last.current.data : undefined;
    setState({ status: "loading", data: keep });
    fetchDiscussion(client, targetId, knownNodes.current)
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
  useEffect(() => {
    if (!targetId) return;
    const listeners = subscriptions.get(client) ?? new Set();
    subscriptions.set(client, listeners);
    const notify = (ids?: Set<string>) => {
      const data = last.current.id === targetId && last.current.data;
      if (!ids || !data || ids.has(targetId) || data.threads.some(t => ids.has(t.id))
        || data.latest.some(({ comment }) => ids.has(comment.id)
          || data.attachments.get(comment.id)?.some(a => ids.has(a.id)))) reload();
    };
    listeners.add(notify);
    return () => { listeners.delete(notify); };
  }, [client, targetId, reload]);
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
  to?: string[],
) {
  const open = threads.find((t) => field(t, "status") === "open");
  if (open)
    return client.command("std.threads", "thread.reply", {
      thread_id: open.id,
      ...(to !== undefined ? { to } : {}),
      body,
    });
  return client.command("std.threads", "thread.open", {
    target_id: targetId,
    title,
    initial_body: body,
    ...(to !== undefined ? { to } : {}),
  });
}

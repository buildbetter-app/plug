import { useEffect, useRef, useState } from "react";
import * as Popover from "@radix-ui/react-popover";
import { ArrowUp, Paperclip } from "lucide-react";
import { PlugError, randomId } from "../api/plugClient";
import type { GraphNode } from "../api/types";
import { useAttachments } from "../hooks/useAttachments";
import type { useDiscussion } from "../hooks/useDiscussion";
import { authorName, field, nameOf, related, relTime } from "../model";
import { useDiscussionChannel, useThreadDeliveries, MessageDeliveryStrip } from "../plugins/agents";
import { useWork } from "../workspace";
import { AttachmentQueue } from "./AttachmentQueue";
import { Button } from "./ui/button";
import { NativeSelect } from "./ui/input";
import { BlobImage, Markdown } from "./ui/markdown";
import { Textarea } from "./ui/textarea";

type DiscussionResult = ReturnType<typeof useDiscussion>;

function Artifact({ node, inline = false }: { node: GraphNode; inline?: boolean }) {
  const { client, run } = useWork();
  const digest = field(node, "blob_digest");
  const label = field(node, "summary") || field(node, "uri") || node.id;
  if (!digest) return <span className="break-all">{label}</span>;
  return (
    <div className="min-w-0">
      {inline && field(node, "media_type").startsWith("image/") && <BlobImage digest={digest} alt={label} />}
      <Button
        variant="outline"
        size="xs"
        className="max-w-full"
        onClick={() =>
          void run(async () => {
            const url = URL.createObjectURL(await client.download(digest));
            const a = document.createElement("a");
            a.href = url;
            a.download = label;
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
          })
        }
      >
        <Paperclip />
        <span className="truncate">{label}</span>
      </Button>
    </div>
  );
}

export function FilesPopover({ files }: { files: GraphNode[] }) {
  return (
    <Popover.Root>
      <Popover.Trigger asChild>
        <Button variant="ghost" size="xs">
          <Paperclip />
          Files ({files.length})
        </Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          sideOffset={6}
          collisionPadding={12}
          className="z-50 grid max-h-64 max-w-[80vw] gap-2 overflow-y-auto rounded-lg border border-border bg-popover p-3 shadow-elevation"
        >
          {files.length ? files.map((f) => <Artifact key={f.id} node={f} />) : "No files yet."}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

export function DiscussionTimeline({
  node,
  discussion,
  managerChat = false,
  canAttach,
  canComment = true,
}: {
  node: GraphNode;
  discussion: DiscussionResult;
  managerChat?: boolean;
  canAttach: boolean;
  canComment?: boolean;
}) {
  const { graph, client, run, refresh, session } = useWork();
  const queue = useAttachments(client, canAttach ? node.id : undefined);
  const delivery = useDiscussionChannel(node, managerChat);
  const [body, setBody] = useState("");
  const [busy, setBusy] = useState(false);
  const [posted, setPosted] = useState(false);
  const [threadId, setThreadId] = useState<string>();
  const [error, setError] = useState("");
  const pending = useRef<{ signature: string; key: string; thread?: string } | undefined>(undefined);
  const threads = (discussion.data?.threads ?? []).filter((t) => {
    const manager = (t.fields.anchor as { role?: string } | undefined)?.role === "manager_chat";
    return manager === managerChat;
  });
  const receipts = useThreadDeliveries(threads.map(t => t.id));
  const open = threads.filter((t) => field(t, "status") === "open");
  const thread = threadId === undefined ? open[0] : open.find((t) => t.id === threadId);
  const ids = new Set(threads.map((t) => t.id));
  const comments = (discussion.data?.latest ?? []).filter(({ thread: t }) => ids.has(t.id));
  const legacy = managerChat ? [] : related(graph, node, "attached_to", "in");
  const events = [
    ...comments.map(({ comment, thread }) => ({ node: comment, thread })),
    ...legacy.map((node) => ({ node, thread: undefined })),
  ].sort((a, b) => (managerChat ? 1 : -1) * ((a.node.created_at_ms ?? 0) - (b.node.created_at_ms ?? 0)));
  const feed = useRef<HTMLOListElement>(null);
  useEffect(() => {
    if (managerChat && feed.current) feed.current.scrollTop = feed.current.scrollHeight;
  }, [managerChat, events.length]);
  useEffect(() => {
    if (posted && queue.files.every((f) => f.attached)) {
      queue.clear();
      setPosted(false);
      setError("");
      discussion.reload();
      refresh?.();
    }
  }, [posted, queue.files, queue.clear, discussion.reload, refresh]);
  async function submit() {
    if (busy || posted || !queue.ready || (canComment && discussion.status !== "ready")) return;
    const message = body.trim() || queue.names;
    if (!message) return;
    setBusy(true);
    setError("");
    try {
      let destination = node.id;
      if (canComment) {
        const signature = JSON.stringify([node.id, threadId, message, delivery.to]);
        if (pending.current?.signature !== signature) {
          pending.current = { signature, key: randomId(), thread: thread?.id };
        }
        const attempt = pending.current;
        const params = attempt.thread
          ? { thread_id: attempt.thread, body: message }
          : {
              target_id: node.id,
              title: managerChat ? "Manager chat" : "Discussion",
              initial_body: message,
              ...(managerChat ? { anchor: { role: "manager_chat" } } : {}),
            };
        const result = await client.command(
          "std.threads",
          attempt.thread ? "thread.reply" : "thread.open",
          { ...params, ...(delivery.to !== undefined ? { to: delivery.to } : {}) },
          undefined,
          attempt.key,
        );
        const commentId = result.results.find((r) => r.temp_key === "$comment")?.node_id;
        const commentType = graph.ontology.node_types.comment;
        const attachedTo = graph.ontology.edge_types?.attached_to as
          | { to_types?: string[]; to_traits?: string[] }
          | undefined;
        if (
          commentId &&
          (commentType?.compose?.some((t) => t.trait === "std.attachable") ||
            attachedTo?.to_types?.includes("comment"))
        )
          destination = commentId;
        pending.current = undefined;
        setBody("");
        setThreadId(undefined);
        discussion.reload();
      }
      if (queue.files.length) {
        setPosted(true);
        await queue.attach(destination);
      }
      refresh?.();
    } catch (err) {
      if (err instanceof PlugError && err.code !== "invalid_response") pending.current = undefined;
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section
      aria-label={managerChat ? "Project discussion" : "Discussion"}
      className={managerChat ? "chat-layout" : "grid min-w-0 gap-3"}
    >
      {!managerChat && <h3 className="text-sm font-medium">Discussion</h3>}
      {discussion.status === "error" && canComment && (
        <p
          role="alert"
          className={`min-w-0 break-words rounded-md bg-destructive/10 px-3 py-2 text-xs text-destructive${managerChat ? " mx-4 mt-3" : ""}`}
        >
          {discussion.error}{" "}
          <Button size="xs" variant="link" onClick={discussion.reload}>
            Try again
          </Button>
        </p>
      )}
      <ol
        ref={feed}
        className={managerChat ? "rail-thread" : "grid min-w-0 gap-4"}
        aria-label={managerChat ? "Chat messages" : "Comments, newest first"}
      >
        {events.map(({ node: item, thread: t }) => (
          <li
            key={item.id}
            className={
              managerChat
                ? item.created_by === session.actor?.id
                  ? "msg user"
                  : "msg"
                : "grid min-w-0 gap-1"
            }
          >
            <div className="flex flex-wrap items-baseline gap-2 text-xs text-muted-foreground">
              <span className="font-medium text-subtle-foreground">{authorName(graph, item.created_by)}</span>
              {!t && "attached"} <span>{relTime(item.created_at_ms)}</span>
              {t && !managerChat && threads.length > 1 && (
                <span>
                  {field(t, "title") || "Discussion"} · {field(t, "status")}
                </span>
              )}
            </div>
            {t ? (
              <>
                <Markdown>{field(item, "body")}</Markdown>
                {(discussion.data?.attachments.get(item.id) ?? []).map((f) => (
                  <Artifact
                    key={f.id}
                    node={f}
                    inline={!field(item, "body").includes("plug:blob/" + field(f, "blob_digest"))}
                  />
                ))}
                <MessageDeliveryStrip receipts={receipts.filter(r => r.thread_id === t.id && r.node_ids.includes(item.id))} />
              </>
            ) : (
              <Artifact node={item} />
            )}
          </li>
        ))}
        {!events.length && (
          <li className="text-xs text-muted-foreground">
            {canComment && discussion.status === "loading" ? "Loading discussion…" : "No messages yet."}
          </li>
        )}
      </ol>
      <form
        className={
          managerChat
            ? "rail-composer grid gap-2"
            : "grid min-w-0 gap-2 rounded-lg border border-border bg-card p-3"
        }
        onDragOver={(e) => {
          if (canAttach && e.dataTransfer.types.includes("Files")) e.preventDefault();
        }}
        onDrop={(e) => {
          if (!canAttach || !e.dataTransfer.files.length) return;
          e.preventDefault();
          if (!busy && !posted) queue.add(Array.from(e.dataTransfer.files));
        }}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {!managerChat && open.length > 0 && (
          <div className="flex min-w-0 gap-2">
            <NativeSelect
              aria-label="Reply in thread"
              value={thread?.id ?? ""}
              wrapperClassName="min-w-0 flex-1"
              onChange={(e) => setThreadId(e.target.value)}
            >
              <option value="">New thread</option>
              {open.map((t) => (
                <option key={t.id} value={t.id}>
                  {field(t, "title") || nameOf(t)}
                </option>
              ))}
            </NativeSelect>
            {thread && (
              <Button
                variant="ghost"
                size="xs"
                onClick={async () => {
                  if (
                    await run(() => client.command("std.threads", "thread.resolve", { thread_id: thread.id }))
                  ) {
                    setThreadId(undefined);
                    discussion.reload();
                  }
                }}
              >
                Resolve thread
              </Button>
            )}
          </div>
        )}
        {canComment && delivery.panel}
        <div className={managerChat ? "composer-box" : "grid min-w-0 gap-2"}>
          {canComment && (
            <Textarea
              rows={managerChat ? 1 : 3}
              className={
                managerChat
                  ? "min-h-0 resize-none border-0 bg-transparent py-1 pl-1.5 shadow-none focus-visible:ring-0 desk:text-[12.5px]"
                  : undefined
              }
              aria-label={managerChat ? "Project message" : "Comment"}
              placeholder={
                managerChat
                  ? delivery.recipient
                    ? "Message " + delivery.recipient + "…"
                    : "Post to project discussion…"
                  : "Leave a comment…"
              }
              value={body}
              disabled={busy || posted}
              onChange={(e) => setBody(e.target.value)}
              onPaste={queue.paste}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                  e.preventDefault();
                  void submit();
                }
              }}
            />
          )}
          <div className="flex min-w-0 items-end justify-between gap-2">
            {canAttach && <AttachmentQueue compact queue={queue} disabled={busy} locked={posted} />}
            {!posted && (
              <Button
                type="submit"
                size={managerChat ? "icon-sm" : "sm"}
                variant={managerChat ? "secondary" : "default"}
                aria-label={canComment ? "Send" : "Attach"}
                className={
                  managerChat
                    ? "size-[26px] border-transparent hover:bg-primary hover:text-primary-foreground"
                    : "ml-auto"
                }
                disabled={
                  busy ||
                  !queue.ready ||
                  (!body.trim() && !queue.files.length) ||
                  (canComment && discussion.status !== "ready")
                }
              >
                <ArrowUp />
                {!managerChat && (canComment ? "Send" : "Attach")}
              </Button>
            )}
          </div>
        </div>
        {error && (
          <p role="alert" className="text-xs text-destructive">
            {posted ? "File attachment failed. " : ""}
            {error}
          </p>
        )}
      </form>
    </section>
  );
}

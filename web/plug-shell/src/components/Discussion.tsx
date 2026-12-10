import { Avatar } from "./Avatar";
import { CommentRow } from "./CommentRow";
import { useEffect, useRef, useState } from "react";
import * as Popover from "@radix-ui/react-popover";
import { AtSign, ArrowUp, Paperclip, Reply } from "lucide-react";
import { PlugError, randomId } from "../api/plugClient";
import type { GraphNode } from "../api/types";
import { useAttachments } from "../hooks/useAttachments";
import type { useDiscussion } from "../hooks/useDiscussion";
import { authorName, field, nameOf, related } from "../model";
import { useDiscussionChannel, useThreadDeliveries, MessageDeliveryStrip } from "../plugins/agents";
import { useWork } from "../workspace";
import { AttachmentQueue } from "./AttachmentQueue";
import { Button } from "./ui/button";
import { NativeSelect } from "./ui/input";
import { BlobImage, Markdown } from "./ui/markdown";
import { MentionTextarea } from "./MentionTextarea";
import { emptyDraft, messageBody, type Draft } from "../mentions";
import { mentionSettings } from "../shellManifest";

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
  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const [busy, setBusy] = useState(false);
  const [posted, setPosted] = useState(false);
  const [replyTo, setReplyTo] = useState<string>();
  const draftId = replyTo ?? "";
  const draft = drafts[draftId] ?? emptyDraft;
  const body = draft.text;
  const settings = mentionSettings(graph.ontology);
  const recipients = settings.addressPrincipals ? draft.mentions.filter(m =>
    (!settings.types || settings.types.has(m.type)) && graph.ontology.node_types[m.type]?.compose?.some(t => t.trait === "std.principal")
  ).map(m => m.id) : [];
  const delivery = useDiscussionChannel(node, managerChat, recipients);
  const setDraft = (value: Draft) => setDrafts((current) => ({ ...current, [draftId]: value }));
  const input = useRef<HTMLTextAreaElement>(null);
  const mentionAction = useRef<() => void>(null);
  useEffect(() => {
    if (replyTo) input.current?.focus();
  }, [replyTo]);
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
  ].sort((a, b) => (a.node.created_at_ms ?? 0) - (b.node.created_at_ms ?? 0));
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
    if (
      (replyTo && !thread) ||
      busy ||
      posted ||
      !queue.ready ||
      (canComment && discussion.status !== "ready")
    )
      return;
    const message = messageBody(draft) || queue.names;
    if (!message) return;
    if ((delivery.to?.length ?? 0) > 16) { setError("Choose up to 16 message recipients."); return; }
    setBusy(true);
    setError("");
    try {
      let destination = node.id;
      if (canComment) {
        const signature = JSON.stringify([node.id, threadId, replyTo, message, delivery.to]);
        if (pending.current?.signature !== signature) {
          pending.current = { signature, key: randomId(), thread: thread?.id };
        }
        const attempt = pending.current;
        const params = attempt.thread
          ? { thread_id: attempt.thread, body: message, ...(replyTo ? { reply_to_comment_id: replyTo } : {}) }
          : {
              target_id: node.id,
              title: managerChat ? "Manager chat" : "Discussion",
              initial_body: message,
              ...(managerChat ? { anchor: { role: "manager_chat" } } : {}),
            };
        const result = await client.command(
          "std.threads",
          attempt.thread ? "thread.reply" : "thread.open",
          { ...params, ...(delivery.to !== undefined ? {to: delivery.to} : {}) },
          undefined,
          attempt.key,
        );
        const commentId = result.results.find((r) => r.temp_key === "$comment")?.node_id;
        const commentType = graph.ontology.node_types.comment;
        const attachedTo = graph.ontology.edge_types?.attached_to as
          { to_types?: string[]; to_traits?: string[] } | undefined;
        if (
          commentId &&
          (commentType?.compose?.some((t) => t.trait === "std.attachable") ||
            attachedTo?.to_types?.includes("comment"))
        )
          destination = commentId;
        pending.current = undefined;
        setDraft(emptyDraft);
        setReplyTo(undefined);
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
  const composer = (
    <form
      className="thread-composer"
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
      {!replyTo && !managerChat && open.length > 0 && (
        <details className="composer-thread-options">
          <summary>Thread options</summary>
          <div className="mt-1 flex min-w-0 gap-2">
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
        </details>
      )}
      {canComment && delivery.panel}
      <div className="grid min-w-0 gap-1">
        <div
          className={replyTo ? "grid min-w-0 grid-cols-[20px_minmax(0,1fr)] items-start gap-2" : undefined}
        >
          {replyTo && (
            <Avatar node={session.principal_node} fallback={session.actor?.id || "You"} size="sm" />
          )}
          {canComment && (
            <MentionTextarea
              input={input}
              mentionAction={mentionAction}
              draft={draft}
              onDraft={setDraft}
              rows={2}
              className="min-h-0 resize-y rounded-none border-0 bg-transparent p-0 shadow-none focus-visible:ring-0 desk:text-[13px]"
              aria-label={managerChat ? "Project message" : "Comment"}
              aria-description={settings.types?.size === 0 ? undefined : "Type @ to mention a person or graph node."}
              placeholder={
                managerChat
                  ? delivery.recipient
                    ? "Message " + delivery.recipient + "…"
                    : "Post to project discussion…"
                  : replyTo
                    ? "Write a reply…"
                    : "Leave a comment…"
              }
              disabled={busy || posted}
              onPaste={queue.paste}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                  e.preventDefault();
                  void submit();
                }
              }}
            />
          )}
        </div>
        <div className="flex min-w-0 items-end justify-between gap-2">
          {managerChat && canComment && settings.types?.size !== 0 && (
            <Button type="button" size="icon-sm" variant="ghost" aria-label="Mention a graph node" title="Mention a graph node"
              disabled={busy || posted} onClick={() => mentionAction.current?.()}><AtSign /></Button>
          )}
          {canAttach && <AttachmentQueue compact queue={queue} disabled={busy} locked={posted} />}
          <div className="ml-auto flex items-center gap-2">
            {replyTo && (
              <Button
                type="button"
                variant="ghost"
                size="xs"
                disabled={busy || posted || queue.files.length > 0}
                onClick={() => {
                  setReplyTo(undefined);
                  setThreadId(undefined);
                }}
              >
                Cancel reply
              </Button>
            )}
            {!posted && (
              <Button
                type="submit"
                size="sm"
                variant="secondary"
                aria-label={canComment ? "Send" : "Attach"}
                className="min-h-8"
                disabled={
                  busy ||
                  (Boolean(replyTo) && !thread) ||
                  !queue.ready ||
                  (!body.trim() && !queue.files.length) ||
                  (canComment && discussion.status !== "ready")
                }
              >
                {managerChat ? <ArrowUp /> : !canComment ? "Attach" : replyTo ? "Reply" : "Comment"}
              </Button>
            )}
          </div>
        </div>
      </div>
      {error && (
        <p role="alert" className="text-xs text-destructive">
          {posted ? "File attachment failed. " : ""}
          {error}
        </p>
      )}
    </form>
  );
  // Keep each reply chain inside its original comment card, at one readable indent.
  const parents = new Map<string, string>();
  const replies = new Map<string, typeof events>();
  if (!managerChat && discussion.data?.replyParents.size) {
    const byId = new Map(events.map((e) => [e.node.id, e]));
    for (const event of events) {
      let root = event;
      const seen = new Set([event.node.id]);
      for (;;) {
        const id = discussion.data.replyParents.get(root.node.id);
        const parent = id && byId.get(id);
        if (!parent || parent.thread?.id !== event.thread?.id || seen.has(parent.node.id)) break;
        seen.add(parent.node.id);
        root = parent;
      }
      if (root !== event && !discussion.data.replyParents.has(root.node.id)) {
        parents.set(event.node.id, root.node.id);
        const children = replies.get(root.node.id) ?? [];
        children.push(event);
        replies.set(root.node.id, children);
      }
    }
  }
  function renderComment(
    { node: item, thread: t }: (typeof events)[number],
    children: typeof events = [],
  ): React.ReactNode {
    return (
      <CommentRow
        key={item.id}
        comment={item}
        detail={!t ? "Attachment" : !managerChat && threads.length > 1 ? field(t, "title") : undefined}
        action={
          t &&
          canComment &&
          !managerChat &&
          field(t, "status") === "open" && (
            <Button
              type="button"
              size="icon-sm"
              variant="ghost"
              className="comment-reply"
              disabled={busy || posted || queue.files.length > 0}
              title="Reply"
              aria-label={"Reply to " + authorName(graph, item.created_by)}
              onClick={() => {
                setThreadId(t.id);
                setReplyTo(item.id);
              }}
            >
              <Reply />
            </Button>
          )
        }
        replies={
          children.length > 0 && (
            <ol className="comment-replies" aria-label="Replies">
              {children.map((child) => renderComment(child))}
            </ol>
          )
        }
        reply={replyTo === item.id ? composer : undefined}
      >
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
      </CommentRow>
    );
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
        className={managerChat ? "comment-list rail-thread" : "comment-list"}
        aria-label={managerChat ? "Chat messages" : "Comments, oldest first"}
      >
        {events.filter((e) => !parents.has(e.node.id)).map((e) => renderComment(e, replies.get(e.node.id)))}
        {!events.length && (
          <li className="text-xs text-muted-foreground">
            {canComment && discussion.status === "loading" ? "Loading discussion…" : "No messages yet."}
          </li>
        )}
      </ol>
      {!events.some((event) => event.node.id === replyTo) && (
        <div className={managerChat ? "rail-composer" : "composer-row"}>
          {!managerChat && <Avatar node={session.principal_node} fallback={session.actor?.id || "You"} size="md" />}
          {composer}
        </div>
      )}
    </section>
  );
}

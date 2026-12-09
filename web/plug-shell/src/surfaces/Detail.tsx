import { useEffect, useRef, useState } from "react";
import * as Y from "yjs";
import {
  ArrowRight,
  Bold,
  CircleAlert,
  Code,
  Download,
  Hand,
  Italic,
  MessageSquare,
  Paperclip,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Timer,
  X,
} from "lucide-react";
import type { Fields, GraphNode, Op } from "../api/types";
import { formatResponse, isPending, responseSchema } from "../decisions";
import { useDiscussion } from "../hooks/useDiscussion";
import { cn } from "../lib/utils";
import {
  apply,
  authorName,
  field,
  humanize,
  indexedAliases,
  linkOp,
  nameOf,
  related,
  relTime,
  ticket,
} from "../model";
import {
  Avatar,
  Empty,
  Kind,
  Priority,
  SectionLabel,
  StateBadge,
  Ticket,
} from "../components/UI";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Callout } from "../components/ui/callout";
import { Input, Label, NativeSelect } from "../components/ui/input";
import { Markdown } from "../components/ui/markdown";
import { Textarea } from "../components/ui/textarea";
import { useWork } from "../workspace";
import SchemaForm from "./SchemaForm";

function editText(room: Y.Doc, next: string) {
  const text = room.getText("text"),
    old = [...text.toString()],
    value = [...next];
  let start = 0,
    end = 0;
  while (
    start < old.length &&
    start < value.length &&
    old[start] === value[start]
  )
    start++;
  while (
    end < old.length - start &&
    end < value.length - start &&
    old[old.length - end - 1] === value[value.length - end - 1]
  )
    end++;
  const offset = old.slice(0, start).join("").length,
    removed = old.slice(start, old.length - end).join("").length,
    inserted = value.slice(start, value.length - end).join("");
  room.transact(() => {
    if (removed) text.delete(offset, removed);
    if (inserted) text.insert(offset, inserted);
  });
}
/** Wrap the textarea selection in a Markdown marker (e.g. ** for bold). */
function wrapSelection(area: HTMLTextAreaElement, value: string, marker: string) {
  const { selectionStart: a, selectionEnd: b } = area;
  if (a === b) return null;
  return {
    next: value.slice(0, a) + marker + value.slice(a, b) + marker + value.slice(b),
    cursor: [a + marker.length, b + marker.length] as const,
  };
}

function Description({
  node,
  fieldKey,
  rich,
}: {
  node: GraphNode;
  fieldKey: string;
  rich: boolean;
}) {
  const { client, run } = useWork();
  const [edit, setEdit] = useState(false),
    [busy, setBusy] = useState(false),
    [draft, setDraft] = useState("");
  const area = useRef<HTMLTextAreaElement>(null),
    room = useRef<Y.Doc | null>(null),
    vector = useRef<Uint8Array | null>(null),
    base = useRef(node);
  useEffect(
    () => () => {
      room.current?.destroy();
    },
    [],
  );
  const [saved, setSaved] = useState<string | null>(null);
  useEffect(() => {
    if (edit || !rich) return;
    let active = true;
    const doc = new Y.Doc();
    client
      .rpc("crdt.snapshot", { node_id: node.id, field: fieldKey })
      .then(({ snapshot }) => {
        if (!active) return;
        Y.applyUpdate(doc, Uint8Array.from(snapshot));
        setSaved(doc.getText("text").toString());
      })
      .catch(() => {
        if (active) setSaved(null);
      });
    return () => {
      active = false;
      doc.destroy();
    };
  }, [client, node.id, node.rev, edit, rich, fieldKey]);
  async function begin() {
    setBusy(true);
    await run(async () => {
      base.current = node;
      if (rich) {
        const { snapshot } = await client.rpc("crdt.snapshot", {
          node_id: node.id,
          field: fieldKey,
        });
        room.current?.destroy();
        room.current = new Y.Doc();
        Y.applyUpdate(room.current, Uint8Array.from(snapshot));
        vector.current = Y.encodeStateVector(room.current);
        setDraft(room.current.getText("text").toString());
      } else setDraft(field(node, fieldKey));
      setEdit(true);
    });
    setBusy(false);
  }
  function change(next: string) {
    setDraft(next);
    if (room.current) editText(room.current, next);
  }
  function format(marker: string) {
    if (!area.current) return;
    const result = wrapSelection(area.current, draft, marker);
    if (!result) return;
    change(result.next);
    const el = area.current;
    requestAnimationFrame(() => {
      el.focus();
      el.setSelectionRange(...result.cursor);
    });
  }
  const text = (rich && saved !== null ? saved : field(node, fieldKey)).trim();
  return (
    <section className="grid min-w-0 grid-cols-1 gap-2.5">
      <div className="flex items-center gap-2">
        <SectionLabel>{humanize(fieldKey)}</SectionLabel>
        {!edit && (
          <Button variant="ghost" size="xs" className="ml-auto" onClick={() => void begin()} disabled={busy}>
            <Pencil className="size-3.5" />
            Edit
          </Button>
        )}
      </div>
      {edit ? (
        <div className="grid gap-2">
          <div className="flex gap-1" role="toolbar" aria-label="Formatting">
            <Button variant="ghost" size="icon-sm" aria-label="Bold selected text" onClick={() => format("**")}>
              <Bold className="size-3.5" />
            </Button>
            <Button variant="ghost" size="icon-sm" aria-label="Italicize selected text" onClick={() => format("_")}>
              <Italic className="size-3.5" />
            </Button>
            <Button variant="ghost" size="icon-sm" aria-label="Format selection as code" onClick={() => format("`")}>
              <Code className="size-3.5" />
            </Button>
            <span className="ml-auto self-center text-xs text-muted-foreground">Markdown</span>
          </div>
          <Textarea
            aria-label={humanize(fieldKey)}
            ref={area}
            value={draft}
            onChange={(e) => change(e.target.value)}
            rows={8}
            className="font-mono text-[13px] desk:text-[13px]"
          />
          {draft.trim() && (
            <div className="rounded-md border border-dashed border-border px-3 py-2.5">
              <span className="mb-1.5 block text-[11px] font-medium text-muted-foreground uppercase">
                Preview
              </span>
              <Markdown className="text-[13.5px]">{draft}</Markdown>
            </div>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setEdit(false)}>
              Cancel
            </Button>
            <Button
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                const ok = await run(() =>
                  rich
                    ? client.command("std.crdt", "crdt.apply_update", {
                        node_id: node.id,
                        field: fieldKey,
                        update: Array.from(
                          Y.encodeStateAsUpdate(room.current!, vector.current!),
                        ),
                      })
                    : apply(
                        client,
                        [
                          {
                            op: "patch_node",
                            target: node.id,
                            fields: { [fieldKey]: draft },
                          },
                        ],
                        base.current,
                      ),
                );
                setBusy(false);
                if (ok) setEdit(false);
              }}
            >
              Save text
            </Button>
          </div>
        </div>
      ) : text ? (
        <Markdown className="text-[15px] desk:text-sm">{text}</Markdown>
      ) : (
        <p className="text-[13px] text-muted-foreground">No {fieldKey} yet.</p>
      )}
    </section>
  );
}
function Relations({ node }: { node: GraphNode }) {
  const { graph, client, run } = useWork();
  const allowed: Record<string, string[]> = {
    owned_by: ["human", "agent"],
    in_milestone: ["milestone"],
    blocks: ["task"],
    parent_project: ["project"],
    in_project: ["project"],
    human_manager: ["human"],
    agent_manager: ["agent"],
  };
  const kinds =
    node.node_type === "task"
      ? ["owned_by", "in_milestone", "blocks"]
      : node.node_type === "project"
        ? ["parent_project", "human_manager", "agent_manager"]
        : node.node_type === "milestone"
          ? ["in_project"]
          : ["owned_by"];
  const [kind, setKind] = useState(kinds[0]),
    [target, setTarget] = useState("");
  const current = related(graph, node, kind);
  const links = kinds.flatMap((k) => related(graph, node, k).map((n) => [k, n] as const));
  return (
    <section className="grid min-w-0 grid-cols-1 gap-2.5">
      <SectionLabel>Relationships</SectionLabel>
      {links.length > 0 && (
        <ul className="grid gap-1">
          {links.map(([k, n]) => (
            <li key={k + n.id} className="flex min-h-9 items-center gap-2 rounded-md px-1 text-[13px]">
              <span className="w-24 shrink-0 text-muted-foreground">{humanize(k)}</span>
              <strong className="min-w-0 flex-1 truncate font-medium text-foreground">{nameOf(n)}</strong>
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={"Remove " + k + " " + nameOf(n)}
                onClick={() => void run(() => apply(client, [linkOp(node.id, k, n.id, true)]))}
              >
                <X className="size-3.5" />
              </Button>
            </li>
          ))}
        </ul>
      )}
      <form
        className="flex flex-wrap gap-2"
        onSubmit={async (e) => {
          e.preventDefault();
          if (!target) return;
          const ops: Op[] =
            kind === "blocks" ? [] : current.map((n) => linkOp(node.id, kind, n.id, true));
          ops.push(linkOp(node.id, kind, target));
          if (await run(() => apply(client, ops))) setTarget("");
        }}
      >
        <NativeSelect
          aria-label="Relationship type"
          wrapperClassName="w-36"
          value={kind}
          onChange={(e) => {
            setKind(e.target.value);
            setTarget("");
          }}
        >
          {kinds.map((k) => (
            <option key={k} value={k}>
              {humanize(k)}
            </option>
          ))}
        </NativeSelect>
        <NativeSelect
          aria-label="Related node"
          wrapperClassName="min-w-40 flex-1"
          required
          value={target}
          onChange={(e) => setTarget(e.target.value)}
        >
          <option value="">Select node…</option>
          {graph.nodes
            .filter(
              (n) =>
                allowed[kind].includes(n.node_type) &&
                n.id !== node.id &&
                !current.some((c) => c.id === n.id),
            )
            .map((n) => (
              <option value={n.id} key={n.id}>
                {nameOf(n)}
              </option>
            ))}
        </NativeSelect>
        <Button type="submit" variant="secondary" size="icon" className="size-10 desk:size-9" aria-label="Add relationship">
          <Plus className="size-4" />
        </Button>
      </form>
    </section>
  );
}
function ThreadInput({
  submit,
  label,
  placeholder,
}: {
  submit: (value: string) => Promise<boolean>;
  label: string;
  placeholder?: string;
}) {
  const [value, setValue] = useState(""),
    [busy, setBusy] = useState(false);
  return (
    <form
      className="flex gap-2"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        if (await submit(value.trim())) setValue("");
        setBusy(false);
      }}
    >
      <Input
        aria-label={label}
        placeholder={placeholder ?? label + "…"}
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      <Button type="submit" variant="secondary" className="h-10 desk:h-9" disabled={busy || !value.trim()}>
        {label}
      </Button>
    </form>
  );
}
function Threads({ node }: { node: GraphNode }) {
  const { graph, client, run } = useWork();
  const discussion = useDiscussion(client, node.id, node.rev);
  const threads = discussion.data?.threads ?? [];
  const after = (ok: boolean) => {
    if (ok) discussion.reload();
    return ok;
  };
  return (
    <section className="grid min-w-0 grid-cols-1 gap-3">
      <div className="flex items-center gap-2">
        <SectionLabel>
          <MessageSquare />
          Discussion
        </SectionLabel>
        <Button
          variant="ghost"
          size="icon-sm"
          className="ml-auto size-7"
          aria-label="Refresh discussion"
          onClick={discussion.reload}
        >
          <RefreshCw className={cn("size-3.5", discussion.status === "loading" && "animate-spin")} />
        </Button>
      </div>
      {discussion.status === "error" && (
        <Callout tone="danger" icon={<CircleAlert />} role="alert">
          <span>Couldn't load the discussion: {discussion.error}</span>
          <Button variant="link" size="sm" className="justify-self-start" onClick={discussion.reload}>
            Try again
          </Button>
        </Callout>
      )}
      {discussion.status === "loading" && !discussion.data && (
        <p className="text-[13px] text-muted-foreground" aria-busy="true">
          Loading discussion…
        </p>
      )}
      {threads.map((t) => {
        const comments = discussion.data?.byThread.get(t.id) ?? [];
        const open = field(t, "status") === "open";
        return (
          <div key={t.id} className="grid min-w-0 grid-cols-1 gap-2.5 rounded-lg border border-border bg-card p-3">
            <div className="flex items-center gap-2">
              <strong className="min-w-0 flex-1 truncate text-[13.5px] font-medium">
                {field(t, "title") || "Thread"}
              </strong>
              <Badge tone={open ? "primary" : "neutral"} size="sm">
                {humanize(field(t, "status")) || "Open"}
              </Badge>
            </div>
            {comments.length > 0 && (
              <ol className="grid min-w-0 grid-cols-1 gap-3" aria-label="Comments, newest first">
                {comments.map((c) => (
                  <li key={c.id} className="grid min-w-0 grid-cols-1 gap-1">
                    <div className="flex items-center gap-2 text-xs text-muted-foreground">
                      <Avatar node={graph.byId.get(c.created_by ?? "")} />
                      <span className="font-medium text-foreground">{authorName(graph, c.created_by)}</span>
                      <span>{relTime(c.created_at_ms)}</span>
                    </div>
                    <Markdown className="text-[13.5px]">{field(c, "body")}</Markdown>
                  </li>
                ))}
              </ol>
            )}
            {open && (
              <div className="grid gap-1.5 border-t border-border pt-2.5">
                <ThreadInput
                  label="Reply"
                  submit={async (body) =>
                    after(
                      await run(() =>
                        client.command("std.threads", "thread.reply", { thread_id: t.id, body }),
                      ),
                    )
                  }
                />
                <Button
                  variant="ghost"
                  size="xs"
                  className="justify-self-start text-muted-foreground"
                  onClick={async () =>
                    after(
                      await run(() =>
                        client.command("std.threads", "thread.resolve", { thread_id: t.id }),
                      ),
                    )
                  }
                >
                  Resolve thread
                </Button>
              </div>
            )}
          </div>
        );
      })}
      {discussion.data && threads.length === 0 && (
        <p className="text-[13px] text-muted-foreground">No discussion yet.</p>
      )}
      <ThreadInput
        label="Start thread"
        placeholder="Start a new thread…"
        submit={async (initial_body) =>
          after(
            await run(() =>
              client.command("std.threads", "thread.open", { target_id: node.id, initial_body }),
            ),
          )
        }
      />
    </section>
  );
}
function Artifacts({ node }: { node: GraphNode }) {
  const { client, graph, run } = useWork();
  const [busy, setBusy] = useState(false);
  const files = related(graph, node, "attached_to", "in");
  return (
    <section className="grid min-w-0 grid-cols-1 gap-2.5">
      <SectionLabel>
        <Paperclip />
        Attachments
      </SectionLabel>
      {files.length > 0 && (
        <ul className="grid gap-1">
          {files.map((n) => (
            <li key={n.id} className="flex min-h-9 items-center gap-2 text-[13px]">
              <span className="min-w-0 flex-1 truncate text-subtle-foreground">
                {field(n, "summary") || field(n, "uri") || n.id}
              </span>
              {n.fields.blob_digest != null && (
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label={"Download " + nameOf(n)}
                  onClick={() =>
                    void run(async () => {
                      const url = URL.createObjectURL(await client.download(field(n, "blob_digest")));
                      const a = document.createElement("a");
                      a.href = url;
                      a.download = field(n, "summary") || "attachment";
                      a.click();
                      setTimeout(() => URL.revokeObjectURL(url), 1000);
                    })
                  }
                >
                  <Download className="size-3.5" />
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      <label className="inline-flex min-h-10 w-fit cursor-pointer items-center gap-2 rounded-md border border-dashed border-border-strong px-3 text-[13px] text-subtle-foreground transition-colors hover:text-foreground desk:min-h-9">
        <Paperclip className="size-3.5" />
        {busy ? "Uploading…" : "Attach file"}
        <input
          type="file"
          className="sr-only"
          disabled={busy}
          onChange={async (e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (!file) return;
            setBusy(true);
            await run(async () => {
              const blob = await client.upload(file);
              await client.command("std.artifacts", "artifact.attach", {
                target_id: node.id,
                kind: "file",
                summary: file.name,
                media_type: file.type || "application/octet-stream",
                blob_digest: blob.digest,
                size_bytes: blob.size_bytes,
              });
            });
            setBusy(false);
          }}
        />
      </label>
    </section>
  );
}
export default function Detail({ node }: { node: GraphNode }) {
  const { graph, client, run, session, openDecision } = useWork();
  const [editing, setEditing] = useState(false);
  const type = graph.ontology.node_types[node.node_type],
    traits = type?.compose?.map((c) => c.trait) ?? [];
  const richFields = (type?.compose?.find((c) => c.trait === "std.rich_text")?.config.fields ??
    []) as string[];
  const lease = graph.leases.get(node.id),
    active = lease && lease.expires_at_ms > Date.now();
  const obligations = graph.nodes.filter(
    (n) => n.node_type === "_obligation" && field(n, "target_node_id") === node.id,
  );
  const pending = obligations.filter(isPending);
  const resolved = obligations.filter((n) => !isPending(n));
  const policies = graph.ontology.plugins?.["std.obligations"]?.policies as
    | Record<string, Fields>
    | undefined;
  return (
    <div className="grid min-w-0 w-full grid-cols-1 gap-6">
      {pending.map((o) => (
        <Callout key={o.id} tone="attention" icon={<Hand />} role="note">
          <strong className="font-semibold">Decision needed</strong>
          <span className="text-subtle-foreground">
            {field(o, "prompt") || "A gate on this work is waiting for your decision."}
          </span>
          {openDecision && (
            <Button
              size="sm"
              className="mt-1 justify-self-start"
              onClick={() => openDecision(o.id)}
            >
              Open in Decisions
              <ArrowRight className="size-3.5" />
            </Button>
          )}
        </Callout>
      ))}
      <header className="grid min-w-0 grid-cols-1 gap-2.5">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
          <Ticket>{ticket(node)}</Ticket>
          <span>· {humanize(node.node_type)}</span>
          {indexedAliases(graph, node).map(([k, v]) => (
            <span key={k} className="break-all">
              · {humanize(k)} {v}
            </span>
          ))}
          <Button variant="ghost" size="xs" className="ml-auto" onClick={() => setEditing(!editing)}>
            <Pencil className="size-3.5" />
            {editing ? "Close fields" : "Edit fields"}
          </Button>
        </div>
        <h2 className="break-words text-[20px] leading-tight font-semibold tracking-[-0.015em] desk:text-[21px]">
          {nameOf(node)}
        </h2>
        <div className="flex flex-wrap items-center gap-3">
          <StateBadge state={field(node, "state")} className="text-[13px]" />
          {node.node_type === "task" && (
            <>
              <Priority node={node} />
              <Kind node={node} />
            </>
          )}
        </div>
      </header>
      {editing && (
        <div className="min-w-0 rounded-lg border border-border bg-card p-4">
          <SchemaForm node={node} type={node.node_type} done={() => setEditing(false)} />
        </div>
      )}
      {richFields.map((k) => (
        <Description key={k} node={node} rich fieldKey={k} />
      ))}
      {!richFields.includes("description") &&
        ("description" in (type?.fields_schema.properties ?? {}) || "description" in node.fields) && (
          <Description node={node} rich={false} fieldKey="description" />
        )}
      {["task", "release", "project", "milestone"].includes(node.node_type) && <Relations node={node} />}
      {traits.includes("std.claimable") && (
        <section className="grid gap-2.5">
          <SectionLabel>
            <Timer />
            Work lease
          </SectionLabel>
          <div className="flex min-h-9 items-center gap-3 text-[13px]">
            <span className="min-w-0 flex-1 text-subtle-foreground">
              {active
                ? lease.holder + " · until " + new Date(lease.expires_at_ms).toLocaleTimeString()
                : "Available to claim"}
            </span>
            <Button
              variant="secondary"
              size="sm"
              disabled={!!active && lease.holder !== session.actor?.id}
              onClick={() =>
                void run(() =>
                  client.command("std.work_lease", active ? "lease.release" : "lease.claim", {
                    node_id: node.id,
                  }),
                )
              }
            >
              {active ? "Release" : "Claim"}
            </Button>
          </div>
        </section>
      )}
      {resolved.length > 0 && (
        <section className="grid gap-2.5">
          <SectionLabel>
            <ShieldCheck />
            Past decisions
          </SectionLabel>
          <ul className="grid gap-2">
            {resolved.map((n) => {
              const response = n.fields.resolved_response;
              return (
                <li key={n.id} className="grid gap-1 text-[13px]">
                  <span className="flex items-center gap-2">
                    <Badge tone={field(n, "status") === "vetoed" ? "danger" : "success"} size="sm">
                      {field(n, "status")}
                    </Badge>
                    <span className="font-mono text-xs text-muted-foreground">{field(n, "policy_key")}</span>
                  </span>
                  {field(n, "prompt") && <span className="text-subtle-foreground">{field(n, "prompt")}</span>}
                  {response != null && typeof response === "object" && (
                    <span className="text-muted-foreground">
                      {formatResponse(response, responseSchema(n, policies?.[field(n, "policy_key")]))}
                    </span>
                  )}
                </li>
              );
            })}
          </ul>
        </section>
      )}
      {traits.includes("std.attachable") && <Artifacts node={node} />}
      {traits.includes("std.commentable") && <Threads node={node} />}
    </div>
  );
}
export function DetailView({ type, target }: { type: string; target?: string }) {
  const { graph } = useWork();
  const nodes = graph.nodes.filter((n) => n.node_type === type);
  const [id, setId] = useState(target ?? nodes[0]?.id ?? "");
  const node = graph.byId.get(id);
  return (
    <div className="mx-auto grid w-full max-w-[760px] gap-5 px-4 py-5 desk:px-8">
      <Label>
        Inspect {type}
        <NativeSelect value={id} onChange={(e) => setId(e.target.value)}>
          {nodes.map((n) => (
            <option key={n.id} value={n.id}>
              {nameOf(n)}
            </option>
          ))}
        </NativeSelect>
      </Label>
      {node ? <Detail node={node} key={id} /> : <Empty>No items to inspect</Empty>}
    </div>
  );
}

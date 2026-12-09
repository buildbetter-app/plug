import { useEffect, useRef, useState } from "react";
import * as Y from "yjs";
import {
  Bold,
  Download,
  Italic,
  MessageSquare,
  Paperclip,
  Pencil,
  Plus,
  ShieldCheck,
  Timer,
  X,
} from "lucide-react";
import type { Fields, GraphNode, Op } from "../api/types";
import {
  apply,
  field,
  humanize,
  indexedAliases,
  linkOp,
  nameOf,
  related,
  ticket,
} from "../model";
import { Empty, Kind, Priority, StatusIcon } from "../components/UI";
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
type TextRun = {
  insert: string;
  attributes?: { bold?: boolean; italic?: boolean };
};
function RichText({ runs }: { runs: TextRun[] }) {
  return (
    <>
      {runs.map((run, index) => (
        <span
          key={index}
          className={
            (run.attributes?.bold ? "bold " : "") +
            (run.attributes?.italic ? "italic" : "")
          }
        >
          {run.insert}
        </span>
      ))}
    </>
  );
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
    [draft, setDraft] = useState(""),
    [marks, repaint] = useState(0);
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
  const [saved, setSaved] = useState<TextRun[]>([]);
  useEffect(() => {
    if (edit || !rich) return;
    let active = true;
    const doc = new Y.Doc();
    client
      .rpc("crdt.snapshot", { node_id: node.id, field: fieldKey })
      .then(({ snapshot }) => {
        if (!active) return;
        Y.applyUpdate(doc, Uint8Array.from(snapshot));
        setSaved(doc.getText("text").toDelta());
      })
      .catch(() => {
        if (active) setSaved([]);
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
  function format(key: string) {
    if (!area.current || !room.current) return;
    const { selectionStart: start, selectionEnd: end } = area.current;
    if (end === start) return;
    room.current.getText("text").format(start, end - start, { [key]: true });
    repaint(marks + 1);
  }
  return (
    <section>
      <div className="sectionHead">
        <h3>{humanize(fieldKey)}</h3>
        {!edit && (
          <button className="bare" onClick={() => void begin()} disabled={busy}>
            <Pencil size={13} />
            Edit
          </button>
        )}
      </div>
      {edit ? (
        <>
          <textarea
            aria-label={humanize(fieldKey)}
            ref={area}
            value={draft}
            onChange={(e) => {
              setDraft(e.target.value);
              if (room.current) editText(room.current, e.target.value);
            }}
            rows={5}
          />
          {rich && (
            <>
              <div className="inline">
                <button
                  aria-label="Bold selected text"
                  onClick={() => format("bold")}
                >
                  <Bold size={13} />
                </button>
                <button
                  aria-label="Italicize selected text"
                  onClick={() => format("italic")}
                >
                  <Italic size={13} />
                </button>
              </div>
              <div className="formatted">
                <RichText
                  runs={room.current?.getText("text").toDelta() ?? []}
                />
              </div>
            </>
          )}
          <div className="formActions">
            <button onClick={() => setEdit(false)}>Cancel</button>
            <button
              className="primary"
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
            </button>
          </div>
        </>
      ) : (
        <p className="prose">
          {rich && saved.length ? (
            <RichText runs={saved} />
          ) : (
            field(node, fieldKey) || "No " + fieldKey + " yet."
          )}
        </p>
      )}
    </section>
  );
}
function Relations({ node }: { node: GraphNode }) {
  const { graph, client, run } = useWork();
  const [kind, setKind] = useState("owned_by"),
    [target, setTarget] = useState("");
  const allowed: Record<string, string[]> = {
    owned_by: ["human", "agent"],
    in_milestone: ["milestone"],
    blocks: ["task"],
  };
  const kinds = node.node_type === "task" ? Object.keys(allowed) : ["owned_by"];
  const current = related(graph, node, kind);
  return (
    <section>
      <h3>Relationships</h3>
      {kinds.flatMap((k) =>
        related(graph, node, k).map((n) => (
          <div className="lineItem" key={k + n.id}>
            <span className="muted">{humanize(k)}</span>
            <strong>{nameOf(n)}</strong>
            <button
              className="icon"
              aria-label={"Remove " + k + " " + nameOf(n)}
              onClick={() =>
                void run(() => apply(client, [linkOp(node.id, k, n.id, true)]))
              }
            >
              <X size={13} />
            </button>
          </div>
        )),
      )}
      <form
        className="compact"
        onSubmit={async (e) => {
          e.preventDefault();
          if (!target) return;
          const ops: Op[] =
            kind === "blocks"
              ? []
              : current.map((n) => linkOp(node.id, kind, n.id, true));
          ops.push(linkOp(node.id, kind, target));
          if (await run(() => apply(client, ops))) setTarget("");
        }}
      >
        <select
          aria-label="Relationship type"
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
        </select>
        <select
          aria-label="Related node"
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
        </select>
        <button aria-label="Add relationship">
          <Plus size={15} />
        </button>
      </form>
    </section>
  );
}
function ThreadInput({
  submit,
  label,
}: {
  submit: (value: string) => Promise<boolean>;
  label: string;
}) {
  const [value, setValue] = useState(""),
    [busy, setBusy] = useState(false);
  return (
    <form
      className="compact"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        if (await submit(value.trim())) setValue("");
        setBusy(false);
      }}
    >
      <input
        aria-label={label}
        placeholder={label + "…"}
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      <button disabled={busy || !value.trim()}>{label}</button>
    </form>
  );
}
function Threads({ node }: { node: GraphNode }) {
  const { graph, client, run } = useWork();
  const [loaded, setLoaded] = useState<{
    threads: GraphNode[];
    commentsByThread: Map<string, GraphNode[]>;
  } | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    if (client.demo) {
      setLoaded(null);
      return;
    }
    let active = true;
    async function fetchDiscussion() {
      try {
        const { edges: discEdges } = await client.rpc("edge.list", {
          node_id: node.id,
          direction: "in",
          kind: "discusses",
        });
        const threadIds = [...new Set(discEdges.map((e) => e.from))];
        if (!threadIds.length) {
          if (active)
            setLoaded({ threads: [], commentsByThread: new Map() });
          return;
        }
        const [threads, { edges: commentEdges }] = await Promise.all([
          Promise.all(
            threadIds.map((node_id) => client.rpc("node.get", { node_id })),
          ),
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
        const byId = new Map(comments.map((c) => [c.id, c]));
        const commentsByThread = new Map<string, GraphNode[]>();
        for (const e of commentEdges) {
          if (e.to.kind !== "local") continue;
          const c = byId.get(e.from);
          if (!c) continue;
          const list = commentsByThread.get(e.to.value) ?? [];
          list.push(c);
          commentsByThread.set(e.to.value, list);
        }
        if (active) setLoaded({ threads, commentsByThread });
      } catch {
        // Keep existing graph threads if lazy fetch fails.
      }
    }
    void fetchDiscussion();
    return () => {
      active = false;
    };
  }, [client, node.id, reloadTick, graph]);

  const threads = loaded ? loaded.threads : related(graph, node, "discusses", "in");
  const commentsFor = (t: GraphNode) =>
    (loaded
      ? (loaded.commentsByThread.get(t.id) ?? [])
      : related(graph, t, "in_thread", "in")
    ).sort((a, b) => (a.created_at_ms ?? 0) - (b.created_at_ms ?? 0));

  return (
    <section>
      <h3>
        <MessageSquare />
        Discussion
      </h3>
      {threads.map((t) => (
        <div className="thread" key={t.id}>
          <div className="sectionHead">
            <strong>{field(t, "title") || "Thread"}</strong>
            <small>{field(t, "status")}</small>
          </div>
          {commentsFor(t).map((c) => (
            <div className="comment" key={c.id}>
              <small>{c.created_by}</small>
              <p>{field(c, "body")}</p>
            </div>
          ))}
          {field(t, "status") === "open" && (
            <>
              <ThreadInput
                label="Reply"
                submit={async (body) => {
                  const ok = await run(() =>
                    client.command("std.threads", "thread.reply", {
                      thread_id: t.id,
                      body,
                    }),
                  );
                  if (ok) setReloadTick((v) => v + 1);
                  return ok;
                }}
              />
              <button
                className="bare"
                onClick={async () => {
                  const ok = await run(() =>
                    client.command("std.threads", "thread.resolve", {
                      thread_id: t.id,
                    }),
                  );
                  if (ok) setReloadTick((v) => v + 1);
                }}
              >
                Resolve thread
              </button>
            </>
          )}
        </div>
      ))}
      <ThreadInput
        label="Start thread"
        submit={async (initial_body) => {
          const ok = await run(() =>
            client.command("std.threads", "thread.open", {
              target_id: node.id,
              initial_body,
            }),
          );
          if (ok) setReloadTick((v) => v + 1);
          return ok;
        }}
      />
    </section>
  );
}
function Artifacts({ node }: { node: GraphNode }) {
  const { client, graph, run } = useWork();
  const [busy, setBusy] = useState(false);
  return (
    <section>
      <h3>
        <Paperclip />
        Attachments
      </h3>
      {related(graph, node, "attached_to", "in").map((n) => (
        <div className="lineItem" key={n.id}>
          <span>{field(n, "summary") || field(n, "uri") || n.id}</span>
          {n.fields.blob_digest != null && (
            <button
              aria-label={"Download " + nameOf(n)}
              onClick={() =>
                void run(async () => {
                  const url = URL.createObjectURL(
                    await client.download(field(n, "blob_digest")),
                  );
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = field(n, "summary") || "attachment";
                  a.click();
                  setTimeout(() => URL.revokeObjectURL(url), 1000);
                })
              }
            >
              <Download size={14} />
            </button>
          )}
        </div>
      ))}
      <label className="fileInput">
        {busy ? "Uploading…" : "Attach file"}
        <input
          type="file"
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
  const { graph, client, run, session } = useWork();
  const [editing, setEditing] = useState(false);
  const type = graph.ontology.node_types[node.node_type],
    traits = type?.compose?.map((c) => c.trait) ?? [];
  const richFields = (type?.compose?.find((c) => c.trait === "std.rich_text")
    ?.config.fields ?? []) as string[];
  const lease = graph.leases.get(node.id),
    active = lease && lease.expires_at_ms > Date.now();
  const obligations = graph.nodes.filter(
    (n) =>
      n.node_type === "_obligation" && field(n, "target_node_id") === node.id,
  );
  return (
    <div className="detail">
      <div className="sectionHead">
        <span className="ticket">
          {ticket(node)} · {humanize(node.node_type)}
          {indexedAliases(graph, node).map(([k, v]) => (
            <span key={k}>
              {" "}
              · {humanize(k)} {v}
            </span>
          ))}
        </span>
        <button className="bare" onClick={() => setEditing(!editing)}>
          <Pencil size={13} />
          {editing ? "Close fields" : "Edit fields"}
        </button>
      </div>
      <h2>{nameOf(node)}</h2>
      <div className="inline">
        <StatusIcon state={field(node, "state")} />
        {humanize(field(node, "state"))}
        {node.node_type === "task" && (
          <>
            <Priority node={node} />
            <Kind node={node} />
          </>
        )}
      </div>
      {editing && (
        <SchemaForm
          node={node}
          type={node.node_type}
          done={() => setEditing(false)}
        />
      )}
      {richFields.map((k) => (
        <Description key={k} node={node} rich fieldKey={k} />
      ))}
      {!richFields.includes("description") &&
        ("description" in (type?.fields_schema.properties ?? {}) ||
          "description" in node.fields) && (
          <Description node={node} rich={false} fieldKey="description" />
        )}
      {["task", "release"].includes(node.node_type) && (
        <Relations node={node} />
      )}
      {traits.includes("std.claimable") && (
        <section>
          <h3>
            <Timer />
            Work lease
          </h3>
          <div className="lineItem">
            <span>
              {active
                ? lease.holder +
                  " · until " +
                  new Date(lease.expires_at_ms).toLocaleTimeString()
                : "Available to claim"}
            </span>
            <button
              disabled={!!active && lease.holder !== session.actor?.id}
              onClick={() =>
                void run(() =>
                  client.command(
                    "std.work_lease",
                    active ? "lease.release" : "lease.claim",
                    { node_id: node.id },
                  ),
                )
              }
            >
              {active ? "Release" : "Claim"}
            </button>
          </div>
        </section>
      )}
      {obligations.length > 0 && (
        <section>
          <h3>
            <ShieldCheck />
            Obligations
          </h3>
          <div className="obligationList">
            {obligations.map((n) => {
              const resolved = n.fields.resolved_response as Fields | undefined;
              return (
                <div className="obligationRow" key={n.id}>
                  <span className="tag">
                    {field(n, "policy_key")} · {field(n, "status")}
                  </span>
                  {field(n, "prompt") && (
                    <span className="muted">{field(n, "prompt")}</span>
                  )}
                  {resolved && typeof resolved === "object" && (
                    <code className="digest">
                      {Object.entries(resolved)
                        .map(
                          ([k, v]) =>
                            `${humanize(k)}: ${Array.isArray(v) ? v.join(", ") : String(v)}`,
                        )
                        .join(" · ")}
                    </code>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
      {traits.includes("std.attachable") && <Artifacts node={node} />}
      {traits.includes("std.commentable") && <Threads node={node} />}
    </div>
  );
}
export function DetailView({
  type,
  target,
}: {
  type: string;
  target?: string;
}) {
  const { graph } = useWork();
  const nodes = graph.nodes.filter((n) => n.node_type === type);
  const [id, setId] = useState(target ?? nodes[0]?.id ?? "");
  const node = graph.byId.get(id);
  return (
    <div className="detailView">
      <label>
        Inspect {type}
        <select value={id} onChange={(e) => setId(e.target.value)}>
          {nodes.map((n) => (
            <option key={n.id} value={n.id}>
              {nameOf(n)}
            </option>
          ))}
        </select>
      </label>
      {node ? (
        <Detail node={node} key={id} />
      ) : (
        <Empty>No items to inspect</Empty>
      )}
    </div>
  );
}

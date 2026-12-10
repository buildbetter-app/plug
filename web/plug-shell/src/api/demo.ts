import * as Y from "yjs";
import { randomId } from "./plugClient";
import { seed } from "./demoData";
import type {
  Attestation,
  ChangeSet,
  Commit,
  DemoTransport,
  Edge,
  Fields,
  GraphNode,
  Lease,
  Ontology,
  Plan,
} from "./types";

export class Demo implements DemoTransport {
  constructor(private readonly space = "demo") {}
  private data = seed();
  private listeners = new Set<(rev: number) => void>();
  private blobs = new Map<string, Blob>();
  private rooms = new Map<string, Y.Doc>();
  private commandReceipts = new Map<string, { params: string; commit: Commit }>();
  private signedIn = true;
  private rev = 1;
  private leases: Lease[] = [
    {
      node_id: "issue-145",
      holder: "astra",
      expires_at_ms: Date.now() + 3600000,
    },
  ];
  session() {
    return this.signedIn
      ? {
          authenticated: true,
          actor: { id: "nikhil", authentication_plugin: "preview" },
          principal_node: this.get("nikhil"),
        }
      : { authenticated: false };
  }
  previewLogin() {
    this.signedIn = true;
    return this.session();
  }
  logout() {
    this.signedIn = false;
  }
  subscribe(cb: (rev: number) => void) {
    this.listeners.add(cb);
    return () => {
      this.listeners.delete(cb);
    };
  }
  private commit(id?: string) {
    ++this.rev;
    this.listeners.forEach((cb) => cb(this.rev));
    return { revision: this.rev, results: id ? [{ node_id: id }] : [] };
  }
  private get(id: string) {
    const node = this.data.nodes.find((n) => n.id === id);
    if (!node) throw new Error("Node unavailable");
    return node;
  }
  private add(type: string, fields: Fields) {
    const id = randomId();
    this.data.nodes.push({
      id,
      node_type: type,
      fields,
      rev: this.rev + 1,
      created_by: "nikhil",
      created_at_ms: Date.now(),
    });
    return id;
  }
  private link(from: string, kind: string, id: string, props: Fields = {}) {
    this.data.edges.push({
      from,
      kind,
      to: { kind: "local", value: id },
      props,
    });
  }
  private room(node: GraphNode, field: string) {
    const key = node.id + "/" + field;
    if (!this.rooms.has(key)) {
      const room = new Y.Doc();
      room.getText("text").insert(0, String(node.fields[field] ?? ""));
      this.rooms.set(key, room);
    }
    return this.rooms.get(key)!;
  }
  async upload(blob: Blob) {
    const bytes = new Uint8Array(
      await crypto.subtle.digest("SHA-256", await blob.arrayBuffer()),
    );
    const digest = Array.from(bytes, (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
    this.blobs.set(digest, blob);
    return { digest, size_bytes: blob.size };
  }
  async download(digest: string) {
    const blob = this.blobs.get(digest);
    if (!blob) throw new Error("Preview blob missing");
    return blob;
  }
  async rpc(method: string, p: Fields): Promise<unknown> {
    if (!this.signedIn) throw new Error("Sign in to preview");
    switch (method) {
      case "space.meta":
        return {
          space_id: this.space,
          head_rev: this.rev,
          ontology_rev: this.data.ontology.version,
        };
      case "space.ontology":
        return structuredClone(this.data.ontology);
      case "node.query":
        return {
          nodes: structuredClone(
            this.data.nodes.filter(
              (n) => !p.node_type || n.node_type === p.node_type,
            ),
          ),
          next_cursor: null,
        };
      case "node.get":
        return structuredClone(this.get(String(p.node_id)));
      case "edge.list":
        return {
          edges: structuredClone(
            this.data.edges.filter(
              (e) =>
                (!p.kind || e.kind === p.kind) &&
                (p.direction === "in" ? e.to.value : e.from) === p.node_id,
            ),
          ),
        };
      case "edge.list_batch": {
        const ids = new Set(Array.isArray(p.node_ids) ? p.node_ids : []);
        return {
          edges: structuredClone(
            this.data.edges.filter(
              (e) =>
                (!p.kind || e.kind === p.kind) &&
                ids.has(p.direction === "in" ? e.to.value : e.from),
            ),
          ),
        };
      }
      case "lease.list":
        return {
          leases: structuredClone(
            this.leases.filter((l) => l.expires_at_ms > Date.now()),
          ),
        };
      case "crdt.snapshot":
        return {
          snapshot: Array.from(
            Y.encodeStateAsUpdate(
              this.room(this.get(String(p.node_id)), String(p.field)),
            ),
          ),
        };
      case "tx.apply":
        return this.transaction(p.changeset as ChangeSet);
      case "plugin.command": {
        if (!p.idempotency_key) return this.command(String(p.name), p.params as Fields);
        const key = JSON.stringify([p.plugin_id, p.name, p.idempotency_key]);
        const params = JSON.stringify(p.params);
        const previous = this.commandReceipts.get(key);
        if (previous) {
          if (previous.params !== params) throw new Error("Idempotency key already used with different parameters");
          return previous.commit;
        }
        const commit = this.command(String(p.name), p.params as Fields);
        this.commandReceipts.set(key, { params, commit });
        return commit;
      }
      case "rail.plan": {
        const candidate = p.candidate_ontology as Ontology;
        const bytes = new Uint8Array(
          await crypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode(JSON.stringify(candidate)),
          ),
        );
        const changed = (kind: string) =>
          JSON.stringify(candidate.node_types?.[kind]) !==
          JSON.stringify(this.data.ontology.node_types[kind]);
        return {
          valid:
            candidate.format === "plug.ontology/2" && !!candidate.node_types,
          plan_rev: this.rev,
          base_ontology_rev: this.data.ontology.version,
          candidate_ontology: candidate,
          affected_nodes: this.data.nodes.filter((n) => changed(n.node_type))
            .length,
          affected_edges: 0,
          warnings: [],
          plan_digest: Array.from(bytes, (b) =>
            b.toString(16).padStart(2, "0"),
          ).join(""),
        };
      }
      case "rail.apply": {
        const plan = p.plan as Plan;
        if (!plan.valid || plan.plan_rev !== this.rev)
          throw new Error("Replan against the latest revision");
        this.data.ontology = plan.candidate_ontology;
        return this.commit();
      }
      default:
        throw new Error("Unsupported preview method: " + method);
    }
  }
  private transaction(tx: ChangeSet) {
    const previous = structuredClone(this.data);
    const results: Commit["results"] = [];
    const refs = new Map<string, string>();
    try {
      for (const pre of tx.expect ?? [])
        if (this.get(pre.target).rev !== pre.rev)
          throw new Error("This item changed. Reopen the editor.");
      for (const op of tx.ops) {
        if (op.op === "create_node") {
          const created = this.add(op.node_type, {
            ...(op.node_type === "task" ? { state: "open" } : {}),
            ...op.fields,
          });
          if (op.temp_key) refs.set(op.temp_key, created);
          results.push({ node_id: created, temp_key: op.temp_key });
        } else if (op.op === "patch_node") {
          const node = this.get(op.target);
          Object.assign(node.fields, op.fields);
          node.rev = this.rev + 1;
        } else {
          const from = refs.get(op.from) ?? op.from;
          const to = refs.get(op.to.value) ?? op.to.value;
          this.get(from);
          this.get(to);
          this.data.edges = this.data.edges.filter(
            (e) =>
              !(e.from === from && e.kind === op.kind && e.to.value === to),
          );
          if (op.op === "link_edge") this.link(from, op.kind, to);
        }
      }
    } catch (error) {
      this.data = previous;
      throw error;
    }
    return { ...this.commit(), results };
  }
  private command(name: string, p: Fields) {
    const id = String(
      p.node_id ?? p.thread_id ?? p.obligation_id ?? p.target_id,
    );
    let created: string | undefined;
    switch (name) {
      case "transition": {
        const n = this.get(id);
        const config = this.data.ontology.node_types[n.node_type].compose?.find(
          (c) => c.trait === "std.stateful",
        )?.config;
        const t = (
          config?.transitions as {
            from: string[];
            action: string;
            to: string;
          }[]
        )?.find(
          (t) =>
            t.from.includes(String(n.fields.state)) && t.action === p.action,
        );
        if (!t) throw new Error("Transition unavailable");
        n.fields.state = t.to;
        break;
      }
      case "surface.upsert": {
        const { scope_id, ...record } = p;
        created = this.add("_surface", record);
        if (scope_id) this.link(created, "surface_scope", String(scope_id));
        break;
      }
      case "thread.open": {
        const thread = this.add("thread", {
          status: "open", title: p.title ?? "Discussion", ...(p.anchor ? { anchor: p.anchor } : {}),
        });
        this.link(thread, "discusses", id);
        const results = [{ node_id: thread, temp_key: "$thread" }];
        if (p.initial_body) {
          const comment = this.add("comment", { body: p.initial_body, thread_id: thread });
          this.link(comment, "in_thread", thread);
          results.push({ node_id: comment, temp_key: "$comment" });
        }
        return { ...this.commit(), results };
      }
      case "thread.reply": {
        const comment = this.add("comment", { body: p.body, thread_id: id });
        this.link(comment, "in_thread", id);
        if (typeof p.reply_to_comment_id === "string") this.link(comment, "replies_to", p.reply_to_comment_id);
        return { ...this.commit(), results: [{ node_id: comment, temp_key: "$comment" }] };
      }
      case "thread.resolve":
        this.get(id).fields.status = "resolved";
        break;
      case "artifact.attach":
        created = this.add("artifact", { ...p });
        this.link(created, "attached_to", id);
        break;
      case "lease.claim":
        if (
          this.leases.some(
            (l) => l.node_id === id && l.expires_at_ms > Date.now(),
          )
        )
          throw new Error("Lease already held");
        this.leases.push({
          node_id: id,
          holder: "nikhil",
          expires_at_ms: Date.now() + 300000,
        });
        break;
      case "lease.release":
        this.leases = this.leases.filter(
          (l) => l.node_id !== id || l.holder !== "nikhil",
        );
        break;
      case "obligation.open": {
        this.get(id);
        const obligation = this.add("_obligation", {
          target_node_id: id, policy_key: p.policy_key, status: "pending", epoch: 1,
          ...(p.prompt !== undefined ? { prompt: p.prompt } : {}),
          ...(p.response_schema !== undefined ? { response_schema: p.response_schema } : {}),
        });
        this.link(id, "_requires", obligation);
        return { ...this.commit(), results: [{ node_id: obligation, temp_key: "$obligation" }] };
      }
      case "obligation.attest": {
        const vote = p as unknown as Attestation;
        const n = this.get(id);
        if (
          n.fields.epoch !== vote.expected_epoch ||
          n.fields.status !== "pending"
        )
          throw new Error("This obligation has changed");
        this.link("nikhil", "_attests", id, {
          outcome: vote.outcome,
          epoch: vote.expected_epoch,
          ...(vote.response !== undefined ? { response: vote.response } : {}),
          ...(vote.note ? { note: vote.note } : {}),
        });
        n.fields.status = vote.outcome === "approve" ? "satisfied" : "vetoed";
        if (vote.outcome === "approve" && vote.response !== undefined)
          n.fields.resolved_response = vote.response;
        else delete n.fields.resolved_response;
        break;
      }
      case "crdt.apply_update": {
        const node = this.get(id);
        const room = this.room(node, String(p.field));
        Y.applyUpdate(room, Uint8Array.from(p.update as number[]));
        node.fields[String(p.field)] = room.getText("text").toString();
        break;
      }
      default:
        throw new Error("Unsupported preview command: " + name);
    }
    if (this.data.nodes.some((n) => n.id === id))
      this.get(id).rev = this.rev + 1;
    return this.commit(created);
  }
}

import * as Y from "yjs";
import { randomId } from "./plugClient";
import type { ActivityChange, ActivityQuery } from "./types";
import { seed } from "./demoData";
import type {
  Attestation,
  ChangeSet,
  Commit,
  CommittedEntry,
  DemoTransport,
  Edge,
  Fields,
  GraphNode,
  Lease,
  Ontology,
  Plan,
} from "./types";

export class Demo implements DemoTransport {
  constructor(private readonly space = "demo") { this.recordHistory(); }
  private history: CommittedEntry[] = [];
  private previous: Pick<ReturnType<typeof seed>, "nodes" | "edges"> = {nodes: [], edges: []};
  private rules = new Map<string, Fields>([["demo-task-watch", {
    id: "demo-task-watch", label: "Task updates", watch: {events: ["patch_node"], node_types: ["task"]},
    sink: "pull", subscriber_id: "nikhil", coalesce_ms: 30000, max_per_hour: 20, paused: false,
  }]]);
  private deliveries: Fields[] = [];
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
  private recordHistory() {
    const edgeKey = (e: Edge) => JSON.stringify([e.from, e.kind, e.to.kind, e.to.value]);
    function diffs<T>(before: T[], after: T[], key: (value: T) => string) {
      const old = new Map(before.map(value => [key(value), value]));
      const next = new Map(after.map(value => [key(value), value]));
      return [...new Set([...old.keys(), ...next.keys()])].flatMap(id => {
        const a = old.get(id) ?? null, b = next.get(id) ?? null;
        return JSON.stringify(a) === JSON.stringify(b) ? [] : [{before: a, after: structuredClone(b)}];
      });
    }
    this.history.push({rev: this.rev, actor_id: "nikhil", ontology_rev: this.data.ontology.version, timestamp_ms: Date.now(),
      node_diffs: diffs(this.previous.nodes, this.data.nodes, n => n.id).map(d => ({...d, node_id: (d.after ?? d.before)!.id})),
      edge_diffs: diffs(this.previous.edges, this.data.edges, edgeKey)});
    this.previous = structuredClone({nodes: this.data.nodes, edges: this.data.edges});
  }
  private activity(p: ActivityQuery) {
    const within = p.within;
    const scope = new Set(within ? [within.root] : []);
    if (within) for (let i = 0; i < within.max_depth; i++) {
      const next = this.data.edges.filter(e => scope.has(e.to.value) && within.edges.includes(e.kind));
      const count = scope.size;
      next.forEach(e => scope.add(e.from));
      if (count === scope.size) break;
    }
    const entries = this.history.slice().reverse().filter(e => e.rev < (p.before_rev ?? Infinity) && (!p.actor_ids?.length || p.actor_ids.includes(e.actor_id))).flatMap(e => {
      const changes: ActivityChange[] = [];
      for (const {before, after, node_id} of e.node_diffs) {
        const {node_type} = (after ?? before)!;
        const op = !before ? "created" : !after ? "deleted" : "updated";
        const fields = Object.keys({...before?.fields, ...after?.fields}).filter(k => JSON.stringify(before?.fields[k]) !== JSON.stringify(after?.fields[k]));
        for (const kind of op === "updated" && fields.length ? fields.map(k => "field:" + k) : [op])
          changes.push({kind: "node:" + node_type + ":" + kind, op, node_id, node_type, changed_fields: fields});
      }
      for (const {before, after} of e.edge_diffs) {
        const edge = (after ?? before)!, op = after ? "linked" : "unlinked";
        changes.push({kind: "edge:" + edge.kind + ":" + op, op, from: edge.from, to: edge.to, edge_kind: edge.kind, changed_props: []});
      }
      const visible = changes.filter(c => {
        const ids = "node_id" in c ? [c.node_id] : [c.from, c.to.value];
        return (!within || ids.some(id => scope.has(id))) && (!p.node_ids?.length || ids.some(id => p.node_ids!.includes(id)))
          && (!p.kinds?.length || p.kinds.some(k => c.kind === k || c.kind.startsWith(k + ":")));
      });
      return visible.length || (!changes.length && p.include_empty) ? [{rev: e.rev, actor_id: e.actor_id, timestamp_ms: e.timestamp_ms,
        ontology_rev: e.ontology_rev, changes: visible, changes_truncated: 0}] : [];
    });
    const page = entries.slice(0, p.limit ?? 50);
    return {incarnation: this.space, head_rev: this.rev, entries: page, next_before_rev: entries.length > page.length ? page.at(-1)?.rev : null, scan_limit_reached: false};
  }
  private commit(id?: string) {
    ++this.rev;
    this.recordHistory();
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
  private previewRule(rule: Fields, limit: number, targetId?: string) {
    const watch = rule.watch as {events: string[]; node_types: string[]};
    const route = rule.route as {along: string[]; recipient_edges: string[]} | undefined;
    const placement = this.data.ontology.plugins?.["plug.subscriptions"]?.anchor_edges as string[] ?? [];
    const edgesFrom = (ids: Set<string>, kinds: string[]) => this.data.edges.filter(e => ids.has(e.from) && kinds.includes(e.kind)).map(e => e.to.value);
    return this.history.slice(-limit).reverse().flatMap(entry => {
      const author = this.data.nodes.find(n => n.id === entry.actor_id);
      const events = [
        ...entry.node_diffs.map(d => ({id: d.node_id, type: (d.after ?? d.before)!.node_type, event: !d.before ? "create_node" : !d.after ? "delete_node" : "patch_node"})),
        ...entry.edge_diffs.map(d => { const edge = (d.after ?? d.before)!; return {id: edge.from,
          type: this.data.nodes.find(n => n.id === edge.from)?.node_type, event: d.after ? "link_edge" : "unlink_edge"}; }),
      ];
      return events.filter(e => !targetId || targetId === e.id).map(e => {
        const seen = new Set([e.id]);
        let parents = new Set([e.id]), recipients: string[] = [];
        for (let depth = 0; depth <= 16 && parents.size; depth++) {
          if (route && !recipients.length && depth) recipients = edgesFrom(parents, route.recipient_edges);
          parents = new Set(edgesFrom(parents, route?.along ?? placement).filter(id => !seen.has(id)));
          parents.forEach(id => seen.add(id));
        }
        const expr = String(rule.expr ?? "true");
        const match = !rule.paused && (!watch.events.length || watch.events.includes(e.event))
          && (!watch.node_types.length || watch.node_types.includes(e.type ?? ""))
          && (!rule.anchor_id || (expr.includes("node.id ==") ? rule.anchor_id === e.id : seen.has(String(rule.anchor_id))))
          && (!expr.includes('p.type == "agent"') || author?.node_type === "agent")
          && (!expr.includes('p.type == "human"') || author?.node_type === "human");
        return {rev: entry.rev, matched: match, targets: match ? [route ? recipients : [String(rule.subscriber_id)]] : []};
      });
    });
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
      case "history.list":
        return {entries: structuredClone(this.history.filter(e => e.rev > Number(p.after_rev ?? 0)).slice(0, Number(p.limit ?? 50)))};
      case "history.query": return this.activity(p);
      case "plugin.query": {
        const params = p.params as Fields;
        if (p.plugin_id === "plug.agents") {
          if (p.name === "providers") return {providers: [{id: "preview", display_name: "Demo provider"}]};
          const agents = this.data.nodes.filter(n => n.node_type === "agent" && n.fields.active !== false);
          if (p.name === "directory") return {agents: agents.map(n => ({principal_id: n.id, provider: "preview"}))};
          if (p.name === "presence") return {presence: agents.filter(n => (params.principal_ids as string[])?.includes(n.id))
            .map(n => ({principal_id: n.id, provider: "preview", presence: "idle"}))};
        }
        if (p.plugin_id === "plug.subscriptions") {
          const rows = [...this.rules.values()];
          if (p.name === "list") return {subscriptions: rows.filter(r => params.include_paused !== false || !r.paused)};
          if (p.name === "rules") return {rules: rows};
          if (p.name === "deliveries") return {deliveries: this.deliveries.filter(r => !params.thread_id || r.thread_id === params.thread_id)};
          if (p.name === "test") return {results: this.previewRule(params.draft as Fields, Number(params.limit ?? 25))};
          if (p.name === "explain") return {rules: rows.map(rule => {
            const sample = this.previewRule(rule, this.history.length, String(params.target_id))[0];
            return {label: rule.label, paused: rule.paused, matched: !!sample?.matched, recipients: (sample?.targets.flat() ?? [])
              .map(id => ({principal_id: id, authorized: true, bound: this.data.nodes.some(n => n.id === id && n.node_type === "agent"), active_credential: true}))};
          })};
        }
        throw new Error("Unknown preview query: " + p.name);
      }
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
        } else if (op.op === "delete_node") {
          throw new Error("Archive this project in demo mode.");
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
  private addComment(thread: string, body: unknown, to: unknown) {
    const id = this.add("comment", {body, thread_id: thread, ...(Array.isArray(to) ? {addressed_to: to} : {})});
    this.link(id, "in_thread", thread);
    const target = this.data.edges.find(e => e.from === thread && e.kind === "discusses")?.to.value;
    const manager = this.data.edges.find(e => e.from === target && e.kind === "agent_manager")?.to.value;
    const managerChat = (this.get(thread).fields.anchor as Fields | undefined)?.role === "manager_chat";
    const recipients = Array.isArray(to) ? to : managerChat && manager ? [manager] : [];
    for (const recipient of recipients) this.deliveries.push({delivery_id: randomId(), subscription_id: "demo-discussion",
      subscriber_id: recipient, thread_id: thread, node_ids: [id], at: Date.now(), status: "queued_in_sink", reason: "Preview delivery"});
    return id;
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
          const comment = this.addComment(thread, p.initial_body, p.to);
          results.push({ node_id: comment, temp_key: "$comment" });
        }
        return { ...this.commit(), results };
      }
      case "thread.reply": {
        const comment = this.addComment(id, p.body, p.to);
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
      case "subscribe":
        this.rules.set(String(p.id), {watch: {events: [], node_types: []}, coalesce_ms: 30000, max_per_hour: 20, ...p, source: "runtime", paused: false});
        break;
      case "unsubscribe": this.rules.delete(String(p.id)); break;
      case "pause": case "resume": {
        const rule = this.rules.get(String(p.id));
        if (!rule) throw new Error("Rule unavailable");
        rule.paused = name === "pause";
        break;
      }
      case "obligation.dismiss": {
        const items: Fields[] = Array.isArray(p.items) ? p.items : [p];
        if (!items.length || items.length > 50 || new Set(items.map(i => i.obligation_id)).size !== items.length) throw new Error("Invalid dismissal batch");
        const obligations = items.map(item => {
          const n = this.get(String(item.obligation_id));
          const policies = this.data.ontology.plugins?.["std.obligations"]?.policies as Record<string, Fields>;
          const reasons = policies[String(n.fields.policy_key)]?.dismiss_reasons;
          if (n.node_type !== "_obligation" || n.fields.status !== "pending" || n.fields.epoch !== item.expected_epoch
            || !Array.isArray(reasons) || !reasons.includes(item.reason)) throw new Error("Decision changed or dismissal unavailable");
          if (item.reason === "superseded") {
            const successor = this.get(String(item.superseded_by));
            if (successor.id === n.id || successor.fields.policy_key !== n.fields.policy_key || successor.fields.target_node_id !== n.fields.target_node_id
              || successor.fields.status !== "pending" || (successor.created_at_ms ?? 0) <= (n.created_at_ms ?? 0)) throw new Error("Choose a newer pending decision on the same target");
          }
          return n;
        });
        obligations.forEach((n, i) => {
          const item = items[i];
          Object.assign(n.fields, {status: "dismissed", dismiss_reason: item.reason, dismiss_note: item.note,
            dismissed_by: "nikhil", dismissed_at_ms: Date.now(), superseded_by: item.superseded_by});
          n.rev = this.rev + 1;
        });
        break;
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

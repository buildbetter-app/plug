import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { z } from "zod";
import { nodeId, role } from "../../shared/settings";

export const sponsor = "01J00000000000000000000001";
export const project = "01J00000000000000000000002";
const space = "buildbetter-eng";
const fields = z.record(z.string(), z.json());
const endpoint = z.strictObject({ kind: z.literal("local"), value: nodeId });
const edge = z.object({ from: z.string(), kind: z.enum(["delegated_by", "assigned_to"]), to: endpoint });
const ops = z.discriminatedUnion("op", [
  z.strictObject({ op: z.literal("create_node"), temp_key: z.literal("$agent"), node_type: z.literal("agent"),
    fields: z.strictObject({ name: z.string(), role, paseo_agent_id: z.string(), provider: z.string().optional(),
      model: z.string().optional(), active: z.literal(true) }) }),
  z.strictObject({ op: z.literal("patch_node"), target: nodeId, fields }),
  edge.extend({ op: z.literal("link_edge"), props: fields }).strict(),
  edge.extend({ op: z.literal("patch_edge"), props: fields }).strict(),
  edge.extend({ op: z.literal("unlink_edge") }).strict(),
]);
const mint = z.strictObject({
  actor_id: z.string().startsWith("paseo:"), principal_node_id: nodeId,
  caveats: z.strictObject({ allowed_spaces: z.tuple([z.literal(space)]), allowed_actions: z.array(z.string()), expires_at_ms: z.number().int() }),
});
type Mint = z.infer<typeof mint>;
type Fields = z.infer<typeof fields>;
type Edge = z.infer<typeof edge> & { props: Fields; rev: number; space_id: string; created_at_ms: number };
const makeNode = (id: string, node_type: string, fields: Fields, rev: number) => ({
  id, node_type, fields, rev, space_id: space, created_at_ms: 1000, updated_at_ms: 1000, created_by: "provisioner",
});

export async function mockPlug() {
  const provisioner = randomBytes(32).toString("hex");
  const nodes = new Map([
    [sponsor, makeNode(sponsor, "human", { active: true }, 1)],
    [project, makeNode(project, "project", {}, 1)],
  ]);
  const edges: Edge[] = [];
  const keys = new Map<string, Mint>();
  const ledger = new Map<string, { params: string; result: object }>();
  const calls: string[] = [];
  const faults = { dropMintReply: false, dropTxReply: false, rejectDeactivate: false, rejectRevoke: false };
  const events: { onMint?: () => void } = {};
  let rev = 1;

  function rpc(method: string, raw: unknown) {
    calls.push(method);
    if (method === "node.get") {
      const { node_id } = z.strictObject({ node_id: nodeId }).parse(raw);
      const n = nodes.get(node_id);
      assert.ok(n);
      return n;
    }
    if (method === "node.query") {
      const { cursor } = z.strictObject({
        node_type: z.literal("agent"), cursor: z.object({ node: nodeId }).optional(), limit: z.number().int().positive(),
      }).parse(raw);
      const agents = Array.from(nodes.values()).filter(n => n.node_type === "agent");
      const start = cursor ? agents.findIndex(n => n.id === cursor.node) + 1 : 0;
      const page = agents.slice(start, start + 1);
      return { nodes: page, count: page.length, next_cursor: start + 1 < agents.length ? { node: page[0].id } : null,
        scan_limit_reached: false };
    }
    if (method === "edge.list") {
      const { node_id } = z.strictObject({ direction: z.literal("out"), node_id: nodeId }).parse(raw);
      return { edges: edges.filter(e => e.from === node_id) };
    }
    if (method === "auth.api_key.mint") {
      const params = mint.parse(raw);
      const n = nodes.get(params.principal_node_id);
      assert.equal(n?.fields.active, true);
      assert.equal(params.actor_id, "paseo:" + n.fields.paseo_agent_id);
      const prefix = randomBytes(12).toString("hex");
      keys.set(prefix, params);
      events.onMint?.();
      return { prefix, token: prefix + "." + randomBytes(32).toString("hex") };
    }
    if (method === "auth.api_key.revoke") {
      const { prefix } = z.strictObject({ prefix: z.string() }).parse(raw);
      if (faults.rejectRevoke) throw new Error("simulated revoke failure");
      keys.delete(prefix);
      return { revoked: true };
    }
    assert.equal(method, "tx.apply");
    const params = z.strictObject({
      changeset: z.strictObject({ ops: z.array(ops).nonempty() }), idempotency_key: z.string().min(8).max(128),
    }).parse(raw);
    const prior = ledger.get(params.idempotency_key);
    if (prior) {
      assert.equal(prior.params, JSON.stringify(params));
      return { ...prior.result, replayed: true };
    }
    // Stage the changeset atomically, including its temporary node reference.
    const staged = structuredClone(nodes);
    const links = structuredClone(edges);
    let created: string | null = null;
    const results = params.changeset.ops.map(op => {
      let id: string;
      if (op.op === "create_node") {
        assert.ok(!Array.from(staged.values()).some(n => n.fields.paseo_agent_id === op.fields.paseo_agent_id));
        created = "01J1000000000000" + String(rev).padStart(10, "0");
        id = created;
        staged.set(id, makeNode(id, op.node_type, op.fields, rev + 1));
      } else if (op.op === "patch_node") {
        if (op.fields.active === false && faults.rejectDeactivate) throw new Error("simulated patch failure");
        id = op.target;
        const n = staged.get(id)!;
        Object.assign(n.fields, op.fields);
        n.rev = rev + 1;
      } else {
        id = op.from === "$agent" ? created! : op.from;
        assert.equal(staged.get(id)?.node_type, "agent");
        const type = staged.get(op.to.value)?.node_type;
        if (op.kind === "delegated_by") assert.ok(type === "human" || type === "agent");
        else assert.equal(type, "project");
        const index = links.findIndex(e => e.from === id && e.kind === op.kind && e.to.value === op.to.value);
        if (op.op === "unlink_edge") {
          assert.ok(index >= 0);
          links.splice(index, 1);
        } else {
          if (op.props.role != null) assert.ok(["lead", "worker", "reviewer"].includes(String(op.props.role)));
          if (op.op === "link_edge") {
            assert.equal(index, -1);
            if (op.kind === "delegated_by") assert.ok(!links.some(e => e.from === id && e.kind === op.kind));
            links.push({ from: id, kind: op.kind, to: op.to, props: op.props, rev: rev + 1, space_id: space, created_at_ms: 1000 });
          } else {
            assert.ok(index >= 0);
            const e = links[index];
            for (const [k, v] of Object.entries(op.props)) {
              if (v === null) delete e.props[k];
              else e.props[k] = v;
            }
            e.rev = rev + 1;
          }
        }
      }
      return { node_id: id, temp_key: op.op === "create_node" ? "$agent" : null, rev: rev + 1, node: null };
    });
    nodes.clear();
    staged.forEach((value, key) => nodes.set(key, value));
    edges.splice(0, edges.length, ...links);
    const result = { revision: ++rev, incarnation: sponsor, results, warnings: [], replayed: false };
    ledger.set(params.idempotency_key, { params: JSON.stringify(params), result });
    return result;
  }

  const server = createServer(async (req, res) => {
    try {
      assert.equal(req.method, "POST");
      assert.equal(req.url, "/v1/spaces/" + space + "/rpc");
      assert.equal(req.headers["plug-rpc"], "1");
      assert.equal(req.headers["content-type"], "application/json");
      assert.ok(req.headers.authorization === "Bearer " + provisioner);
      let data = "";
      for await (const chunk of req) data += chunk;
      const { method, id, params } = z.strictObject({
        jsonrpc: z.literal("2.0"), id: z.number(), method: z.string(), params: z.object({}).passthrough(),
      }).parse(JSON.parse(data));
      const result = rpc(method, params);
      if ((method === "auth.api_key.mint" && faults.dropMintReply) || (method === "tx.apply" && faults.dropTxReply)) {
        res.destroy();
        return;
      }
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    } catch {
      // Include a credential to verify that upstream RPC errors never reach the client verbatim.
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: provisioner } }));
    }
  });
  await new Promise<void>((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  return { url: "http://127.0.0.1:" + (server.address() as AddressInfo).port, provisioner, keys,
    nodes, edges, calls, events, faults, ledger, close: () => new Promise<void>((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve()); server.closeAllConnections();
    }) };
}

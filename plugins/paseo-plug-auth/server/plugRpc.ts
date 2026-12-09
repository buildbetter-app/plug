import { z } from "zod";
import { nodeId, type Settings } from "../shared/settings";
import { hash, privateFile } from "./state";

type Connection = Pick<Settings, "plugServerUrl" | "spaceId" | "provisionerTokenFile">;
const node = z.object({
  id: nodeId, node_type: z.string(), rev: z.number().int(), fields: z.record(z.string(), z.unknown()),
});
const edge = z.object({
  kind: z.string(), rev: z.number().int(), to: z.object({ kind: z.enum(["local", "external"]), value: z.string() }),
  props: z.record(z.string(), z.unknown()),
});
const page = z.object({ nodes: z.array(node), next_cursor: z.json().nullable() });
const commit = z.object({ results: z.array(z.object({ node_id: nodeId.nullable(), temp_key: z.string().nullable() })) });
export type GraphNode = z.infer<typeof node>;
export type Op = Record<string, unknown>;

export class PlugRpc {
  private constructor(private readonly url: string, private readonly credential: string) {}

  static async connect(config: Connection) {
    const credential = (await privateFile(config.provisionerTokenFile)).trim();
    if (!/^[A-Za-z0-9._~+/-]+=*$/.test(credential)) throw new Error("Invalid provisioner credential file.");
    const url = config.plugServerUrl.replace(/\/+$/, "") + "/v1/spaces/" + encodeURIComponent(config.spaceId) + "/rpc";
    return new PlugRpc(url, credential);
  }

  async call<T>(method: string, params: object, schema: z.ZodType<T>): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      return await this.request(method, params, schema, controller.signal);
    } finally {
      clearTimeout(timer);
    }
  }

  private async request<T>(method: string, params: object, schema: z.ZodType<T>, signal: AbortSignal): Promise<T> {
    const response = await fetch(this.url, {
      method: "POST", redirect: "error", signal,
      headers: { "Content-Type": "application/json", "Plug-RPC": "1", Authorization: "Bearer " + this.credential },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    // Upstream error bodies may echo the request or include a freshly minted secret.
    if (!response.ok) throw new Error(method + " failed (HTTP " + response.status + ").");
    const body = await response.json().catch(() => null);
    if (body?.jsonrpc !== "2.0" || body.id !== 1 || body.error || !("result" in body)) {
      throw new Error(method + " returned a Plug RPC error.");
    }
    const parsed = schema.safeParse(body.result);
    if (!parsed.success) throw new Error(method + " returned an invalid Plug RPC result.");
    return parsed.data;
  }

  getNode(id: string) { return this.call("node.get", { node_id: id }, node); }

  async findAgent(id: string) {
    // The wire contract specifies uniqueness, but does not prescribe an index name.
    let cursor: z.infer<typeof page>["next_cursor"] = null;
    const seen = new Set<string>();
    do {
      const result: z.infer<typeof page> = await this.call("node.query", { node_type: "agent", limit: 256, ...(cursor !== null && { cursor }) }, page);
      const found = result.nodes.find(item => item.node_type === "agent" && item.fields.paseo_agent_id === id);
      if (found) return found;
      cursor = result.next_cursor;
      const key = JSON.stringify(cursor);
      if (cursor !== null && seen.has(key)) throw new Error("node.query returned a repeated cursor.");
      seen.add(key);
    } while (cursor !== null);
    return null;
  }

  async outgoing(id: string) {
    return (await this.call("edge.list", { node_id: id, direction: "out" }, z.object({ edges: z.array(edge) }))).edges;
  }

  apply(id: string, ops: Op[], observed: unknown) {
    const idempotency_key = hash(JSON.stringify([id, ops, observed]));
    return this.call("tx.apply", { changeset: { ops }, idempotency_key }, commit);
  }

  mint(actor: string, principalId: string, caveats: object) {
    return this.call("auth.api_key.mint", {
      actor_id: "paseo:" + actor, principal_node_id: principalId, caveats,
    }, z.object({ token: z.string().min(1), prefix: z.string().min(1) }));
  }

  revoke(prefix: string) {
    return this.call("auth.api_key.revoke", { prefix }, z.object({ revoked: z.literal(true) }));
  }
}

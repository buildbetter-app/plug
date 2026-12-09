import { principal, type Principal } from "../shared/rpc";
import { nodeId, type Role, type Settings } from "../shared/settings";
import { existingRole, readDelegation, reconcileGraph, type AgentInput } from "./graph";
import { PlugRpc } from "./plugRpc";
import { AgentStore, type AgentRecord } from "./state";

const reads = ["read_node", "read_edge", "read_blob"];
const writes = ["create_node", "patch_node", "link_edge", "patch_edge", "plugin_command"];
const actions: Record<Role, string[]> = {
  observer: reads,
  reviewer: [...reads, ...writes],
  worker: [...reads, ...writes, "unlink_edge"],
  coordinator: [...reads, ...writes, "unlink_edge", "delete_node"],
};

interface Options {
  force?: boolean;
  automatic?: boolean;
  signal?: AbortSignal;
  existingOnly?: boolean;
  // Resolve Paseo facts inside the same queue as close/archive and manual RPCs.
  resolve?: () => Promise<Partial<AgentInput>>;
}

export class PlugBroker {
  readonly store: AgentStore;
  private readonly pending = new Map<string, Promise<unknown>>();

  constructor(directory: string, private readonly settings: () => Promise<Settings>) {
    this.store = new AgentStore(directory);
  }

  private async ordered<T>(id: string, work: () => Promise<T>) {
    const previous = this.pending.get(id) ?? Promise.resolve();
    const next = previous.catch(() => undefined).then(work);
    this.pending.set(id, next);
    try { return await next; }
    finally { if (this.pending.get(id) === next) this.pending.delete(id); }
  }

  async drain() { await Promise.allSettled(this.pending.values()); }

  async getStatus(id: string) {
    const record = await this.ordered(id, () => this.store.load(id));
    if (!record) return null;
    const summary = principal.parse(record);
    try {
      const rpc = await PlugRpc.connect(await this.connectionFor(record));
      return { ...summary, chain: await readDelegation(rpc, record.agentNodeId) };
    } catch {
      return { ...summary, chain: { state: "unavailable" as const, nodes: [] } };
    }
  }

  private async deactivate(record: AgentRecord, rpc: PlugRpc) {
    const node = await rpc.getNode(record.agentNodeId);
    this.checkIdentity(record, node);
    if (node.fields.active !== false) {
      await rpc.apply(record.paseoAgentId, [
        { op: "patch_node", target: node.id, fields: { active: false } },
      ], node.rev);
    }
  }

  private checkIdentity(record: AgentRecord, node: Awaited<ReturnType<PlugRpc["getNode"]>>) {
    if (node.id !== record.agentNodeId || node.node_type !== "agent" || node.fields.paseo_agent_id !== record.paseoAgentId) {
      throw new Error("Stored Plug principal no longer matches this Paseo agent.");
    }
  }

  private async retire(record: AgentRecord, rpc: PlugRpc) {
    // A full disk must not prevent invalidating a known remote credential.
    // The existing durable record still carries its prefix or its expiry.
    await this.store.save({ ...record, phase: "revoking" }).catch(() => {});
    if (record.tokenPrefix) await rpc.revoke(record.tokenPrefix);
    await this.deactivate(record, rpc);
    await this.store.removeToken(record.paseoAgentId);
    if (!record.tokenPrefix && record.expiresAtMs > Date.now()) {
      // The API has no key lookup after a lost mint response. Reactivating the
      // principal before that key expires could make the untracked key usable.
      throw new Error("Mint outcome unknown. Principal disabled until the recorded key expiry.");
    }
    await this.store.removeRecord(record.paseoAgentId);
  }

  private async connectionFor(record: AgentRecord) {
    const config = await this.settings().catch(() => null);
    if (config?.plugServerUrl === record.plugServerUrl && config.spaceId === record.spaceId && config.provisionerTokenFile) {
      return config;
    }
    return record;
  }

  revokeAgentPrincipal(id: string) {
    return this.ordered(id, async () => {
      const record = await this.store.load(id);
      if (!record) return null;
      // Use the original server/space even if the operator edited the defaults.
      await this.retire(record, await PlugRpc.connect(await this.connectionFor(record)));
      return null;
    });
  }

  provisionAgentPrincipal(initial: AgentInput, options: Options = {}): Promise<Principal | null> {
    const id = initial.paseoAgentId;
    return this.ordered(id, async () => {
      if (options.signal?.aborted) throw new Error("Paseo cancelled the agent launch.");
      const config = await this.settings();
      if (!config.enabled) {
        if (options.automatic) return null;
        throw new Error("Enable the Plug broker in plugin settings first.");
      }
      let record = await this.store.load(id);
      if (options.existingOnly && record?.phase !== "active") return null;
      if (record && (config.plugServerUrl !== record.plugServerUrl || config.spaceId !== record.spaceId)) {
        throw new Error("Revoke the existing credential before switching its Plug server or space.");
      }
      const input = { ...initial, ...await options.resolve?.() };
      if (input.projectId) nodeId.parse(input.projectId);
      const rpc = await PlugRpc.connect(config);
      const node = record ? await rpc.getNode(record.agentNodeId) : await rpc.findAgent(id);
      if (record && node) this.checkIdentity(record, node);
      const role = input.role ?? record?.role ?? existingRole(node) ?? config.defaultAgentRole;
      const projectId = input.projectId ?? record?.projectId ?? null;
      const reusable = record?.phase === "active" && node?.fields.active === true &&
        record.role === role && record.expiresAtMs > Date.now() && !options.force &&
        await this.store.hasToken(record);
      if (record && !reusable) {
        await this.retire(record, rpc);
        record = null;
        // Revocation changed the graph revision and active flag.
        if (node) Object.assign(node, await rpc.getNode(node.id));
      }
      if (options.signal?.aborted) throw new Error("Paseo cancelled the agent launch.");
      const graph = await reconcileGraph(rpc, { ...input, projectId }, config, node, role);
      if (record) {
        const updated = { ...record, ...graph, projectId, provisionerTokenFile: config.provisionerTokenFile };
        await this.store.save(updated);
        return principal.parse(updated);
      }

      if (options.signal?.aborted) throw new Error("Paseo cancelled the agent launch.");
      const mintedAtMs = Date.now();
      const expiresAtMs = mintedAtMs + Math.ceil(config.tokenTtlHours * 3_600_000);
      let next: AgentRecord = {
        paseoAgentId: id, ...graph, role, projectId, mintedAtMs, expiresAtMs,
        phase: "minting", tokenPrefix: null, plugServerUrl: config.plugServerUrl,
        spaceId: config.spaceId, provisionerTokenFile: config.provisionerTokenFile,
      };
      await this.store.save(next);
      try {
        const key = await rpc.mint(id, graph.agentNodeId, {
          allowed_spaces: [config.spaceId], allowed_actions: actions[role], expires_at_ms: expiresAtMs,
        });
        next = { ...next, tokenPrefix: key.prefix };
        await this.store.save(next);
        // Obtain the mint response even if the open timed out so its prefix can be revoked.
        if (options.signal?.aborted) throw new Error("Paseo cancelled the agent launch.");
        if (!key.token.startsWith(key.prefix + ".")) throw new Error("Mint returned a mismatched token prefix.");
        await this.store.saveToken(id, key.token);
        next = { ...next, phase: "active" };
        await this.store.save(next);
        return principal.parse(next);
      } catch (error) {
        await this.retire(next, rpc);
        throw error;
      }
    });
  }
}

import { role as roleSchema, type Role, type Settings } from "../shared/settings";
import type { DelegationChain, Principal } from "../shared/rpc";
import { PlugRpc, type GraphNode, type Op } from "./plugRpc";

export interface AgentInput {
  paseoAgentId: string;
  name: string;
  role?: Role;
  provider?: string;
  model?: string;
  parentPaseoAgentId?: string | null;
  projectId?: string | null;
}

export async function reconcileGraph(
  rpc: PlugRpc, input: AgentInput, config: Settings, node: GraphNode | null, role: Role,
) {
  const { paseoAgentId, parentPaseoAgentId, projectId } = input;
  const parent = parentPaseoAgentId ? await rpc.findAgent(parentPaseoAgentId) : null;
  const delegatedBy: Principal["delegatedBy"] = parent && parent.fields.active === true
    ? { kind: "agent", nodeId: parent.id }
    : { kind: "human", nodeId: config.defaultHumanSponsorNodeId };
  if (delegatedBy.kind === "human") {
    const sponsor = await rpc.getNode(delegatedBy.nodeId);
    if (sponsor.node_type !== "human" || sponsor.fields.active !== true) {
      throw new Error("The configured root sponsor must be an active human.");
    }
  }
  const from = node?.id ?? "$agent";
  const fields = {
    name: input.name, role, paseo_agent_id: paseoAgentId, active: true,
    ...(input.provider && { provider: input.provider }), ...(input.model && { model: input.model }),
  };
  const ops: Op[] = [];
  if (!node) ops.push({ op: "create_node", node_type: "agent", temp_key: from, fields });
  else if (Object.entries(fields).some(([key, value]) => node.fields[key] !== value)) {
    ops.push({ op: "patch_node", target: from, fields });
  }
  const edges = node ? await rpc.outgoing(node.id) : [];
  const edgeOp = (op: string, kind: string, id: string, props?: object) =>
    ({ op, kind, from, to: { kind: "local", value: id }, ...(props && { props }) });
  const previous = edges.find(edge => edge.kind === "delegated_by");
  if (previous?.to.value !== delegatedBy.nodeId) {
    if (previous) ops.push(edgeOp("unlink_edge", "delegated_by", previous.to.value));
    ops.push(edgeOp("link_edge", "delegated_by", delegatedBy.nodeId, {}));
  }
  if (projectId) {
    const assignment = edges.find(edge => edge.kind === "assigned_to" && edge.to.value === projectId);
    const projectRole = role === "observer" ? undefined : role === "coordinator" ? "lead" : role;
    const props = projectRole ? { role: projectRole } : {};
    if (!assignment) ops.push(edgeOp("link_edge", "assigned_to", projectId, props));
    else if (assignment.props.role !== projectRole) {
      ops.push(edgeOp("patch_edge", "assigned_to", projectId, { role: projectRole ?? null }));
    }
  }
  let agentNodeId = node?.id;
  if (ops.length) {
    const commit = await rpc.apply(paseoAgentId, ops, [node?.rev, edges.map(edge => edge.rev).sort((a, b) => a - b)]);
    agentNodeId ??= commit.results.find(result => result.temp_key === "$agent")?.node_id ?? undefined;
  }
  if (!agentNodeId) throw new Error("Plug did not return the created agent node.");
  return { agentNodeId, delegatedBy };
}

export function existingRole(node: GraphNode | null) {
  return roleSchema.optional().parse(node?.fields.role);
}

export async function readDelegation(rpc: PlugRpc, principalId: string): Promise<DelegationChain> {
  const nodes: DelegationChain["nodes"] = [];
  const seen = new Set<string>();
  let id = principalId;
  for (;;) {
    if (seen.has(id)) return { state: "cycle", nodes };
    seen.add(id);
    const node = await rpc.getNode(id);
    if (node.node_type !== "agent" && node.node_type !== "human") return { state: "unlinked", nodes };
    nodes.push({ kind: node.node_type, nodeId: id });
    if (node.fields.active !== true) return { state: "inactive", nodes };
    if (node.node_type === "human") return { state: "complete", nodes };
    const parents = (await rpc.outgoing(id)).filter(e => e.kind === "delegated_by");
    if (parents.length !== 1 || parents[0].to.kind !== "local") return { state: "unlinked", nodes };
    id = parents[0].to.value;
  }
}

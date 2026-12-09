import { defineRpc } from "@getpaseo/plugin";
import { z } from "zod";
import { nodeId, role } from "./settings";

export const delegation = z.object({ kind: z.enum(["human", "agent"]), nodeId });
export const principal = z.object({
  paseoAgentId: z.string(),
  agentNodeId: nodeId,
  role,
  delegatedBy: delegation,
  projectId: nodeId.nullable(),
  mintedAtMs: z.number().int(),
  expiresAtMs: z.number().int(),
  phase: z.enum(["minting", "active", "revoking"]),
});
export type Principal = z.infer<typeof principal>;
const input = z.object({ paseoAgentId: z.string().min(1).max(240) });
export const delegationChain = z.object({
  state: z.enum(["complete", "inactive", "unlinked", "cycle", "unavailable"]),
  nodes: z.array(delegation),
});
export type DelegationChain = z.infer<typeof delegationChain>;
const output = principal.extend({ chain: delegationChain }).nullable();

// Paseo 0.18.2 validates RPC names against [a-z][a-z0-9._-]*.
export const plugAuth = {
  getStatus: defineRpc({ name: "plug-auth.get-status", input, output }),
  provisionAgent: defineRpc({ name: "plug-auth.provision-agent", input: input.extend({ force: z.boolean().optional() }), output: principal }),
  revokeAgent: defineRpc({ name: "plug-auth.revoke-agent", input, output: z.null() }),
  setAgentRole: defineRpc({
    name: "plug-auth.set-agent-role", input: input.extend({ role }), output: principal,
  }),
};

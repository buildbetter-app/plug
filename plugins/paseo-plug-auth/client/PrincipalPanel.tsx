import { useAgent, useRpc, type PluginAgentPanelProps } from "@getpaseo/plugin/client";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ScrollView, Text, View } from "react-native";
import { plugAuth } from "../shared/rpc";
import { type Role } from "../shared/settings";
import { Button, Roles } from "./Controls";

export function PrincipalPanel({ params, host, theme, layout }: PluginAgentPanelProps) {
  const paseoAgentId = params.agentId;
  const name = useAgent(paseoAgentId, agent => agent.title);
  const queryKey = ["paseo-plug-auth", host.id, paseoAgentId];
  const cache = useQueryClient();
  const get = useRpc(plugAuth.getStatus);
  const mint = useRpc(plugAuth.provisionAgent);
  const revoke = useRpc(plugAuth.revokeAgent);
  const setRole = useRpc(plugAuth.setAgentRole);
  const query = useQuery({ queryKey, queryFn: () => get({ paseoAgentId }), refetchInterval: 15000 });
  const mutation = useMutation({
    mutationFn: async (action: "mint" | "revoke" | Role) => {
      if (action === "mint") return mint({ paseoAgentId, force: true });
      if (action === "revoke") return revoke({ paseoAgentId });
      return setRole({ paseoAgentId, role: action });
    },
    onSettled: () => cache.invalidateQueries({ queryKey }),
  });
  const { colors } = theme;
  const record = query.data;
  const busy = mutation.isPending || query.isPending;
  const text = { color: colors.foreground };
  return <ScrollView style={{ backgroundColor: colors.surface0 }} contentContainerStyle={{ padding: layout.compact ? 16 : 24, gap: 12 }}>
    <Text style={{ ...text, fontWeight: "600", fontSize: 20 }}>{name || paseoAgentId}</Text>
    {query.isPending && <Text style={text}>Loading Plug identity…</Text>}
    {query.isError && <Text style={{ color: colors.statusDanger }}>{query.error.message}</Text>}
    {record === null && <Text style={{ color: colors.foregroundMuted }}>No provisioned credential.</Text>}
    {record && <>
      <Text selectable style={text}>Principal · {record.agentNodeId}</Text>
      <Text selectable style={text}>Delegated by {record.delegatedBy.kind} · {record.delegatedBy.nodeId}</Text>
      <Text style={{ color: record.chain.state === "complete" ? colors.statusSuccess : colors.statusWarning }}>
        Delegation chain · {record.chain.state}
      </Text>
      {record.chain.nodes.length > 2 && <Text selectable style={text}>
        {record.chain.nodes.map(node => node.kind + " " + node.nodeId).join(" → ")}
      </Text>}
      {record.projectId && <Text selectable style={text}>Project · {record.projectId}</Text>}
      <Text style={{ color: colors.foregroundMuted }}>Credential · {record.phase === "active" && record.expiresAtMs <= Date.now() ? "expired" : record.phase} · Expires {new Date(record.expiresAtMs).toLocaleString()}</Text>
      <Text style={text}>Agent role</Text>
      <Roles theme={theme} value={record.role} disabled={busy} onChange={choice => mutation.mutate(choice)} />
    </>}
    {mutation.isError && <Text style={{ color: colors.statusDanger }}>{mutation.error.message}</Text>}
    <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
      <Button label={record ? "Re-mint" : "Provision"} theme={theme} disabled={busy} onPress={() => mutation.mutate("mint")} />
      <Button label="Revoke" theme={theme} disabled={busy || !record} onPress={() => mutation.mutate("revoke")} />
    </View>
  </ScrollView>;
}

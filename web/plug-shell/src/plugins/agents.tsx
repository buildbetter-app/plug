import { Avatar } from "../components/Avatar";
import { PrincipalPicker } from "../components/PrincipalPicker";
import { useEffect, useRef, useState } from "react";
import { PlugError, type PlugClient } from "../api/plugClient";
import type { Fields, GraphNode } from "../api/types";
import { Badge } from "../components/ui/badge";
import { NativeSelect } from "../components/ui/input";
import { humanize, nameOf, projectManager } from "../model";
import { useWork } from "../workspace";

export interface AgentProvider {
  id: string;
  display_name: string;
}
interface Presence {
  principal_id: string;
  presence: string;
  provider: string | null;
}
interface DirectoryAgent {
  principal_id: string | null;
  provider: string;
}
export interface DeliveryReceipt {
  delivery_id: string;
  subscriber_id: string;
  subscription_id: string;
  rule_label?: string;
  node_ids: string[];
  thread_id?: string;
  anchor?: string;
  at: number;
  status: "waiting" | "queued_in_sink" | "acked" | "responded" | "unroutable" | "suppressed" | "failed";
  reason: string;
  responded_rev?: number | null;
}

export async function pluginQuery<T>(client: PlugClient, plugin_id: string, name: string, params: Fields = {}) {
  try {
    return (await client.rpc("plugin.query", { plugin_id, name, params })) as T;
  } catch (error) {
    const data =
      error instanceof PlugError
        ? (error.data as { details?: { unregistered_plugin?: string } } | undefined)
        : undefined;
    if (data?.details?.unregistered_plugin === plugin_id) client.extensionChanges.dispatchEvent(new Event("change"));
    throw error;
  }
}

// Commit catch-up replaces graph.nodes. Coalesce further commits while a read
// is in flight so a busy space cannot starve a slow presence or receipt query.
function useRefreshingQuery<T>(key: string | undefined, read: () => Promise<T>, tick: number, pollMs: number) {
  const { client, graph } = useWork();
  const latest = useRef(read);
  latest.current = read;
  const refresh = useRef<() => void>(undefined);
  const [result, setResult] = useState<{ client: PlugClient; key: string; data?: T; error?: string }>();
  useEffect(() => {
    if (key === undefined) {
      setResult(undefined);
      return;
    }
    const scope = key;
    let active = true;
    let running = false;
    let pending = false;
    let timer: ReturnType<typeof setTimeout>;
    async function run() {
      if (!active) return;
      clearTimeout(timer);
      if (running) {
        pending = true;
        return;
      }
      running = true;
      pending = false;
      try {
        const data = await latest.current();
        if (active) setResult({ client, key: scope, data });
      } catch (error) {
        if (active) setResult({ client, key: scope, error: error instanceof Error ? error.message : String(error) });
      } finally {
        running = false;
        if (active) timer = setTimeout(run, pending ? 0 : pollMs);
      }
    }
    refresh.current = run;
    return () => {
      active = false;
      clearTimeout(timer);
      refresh.current = undefined;
    };
  }, [client, key, pollMs]);
  useEffect(() => {
    refresh.current?.();
  }, [client, key, graph.nodes, tick]);
  return key !== undefined && result?.client === client && result.key === key ? result : undefined;
}

export function usePluginQuery<T>(plugin: string, name: string, params: Fields = {}, enabled = true, refreshKey = 0) {
  const { client, plugins } = useWork();
  const key = enabled && plugins.includes(plugin) ? JSON.stringify([plugin, name, params]) : undefined;
  return useRefreshingQuery(key, () => pluginQuery<T>(client, plugin, name, params), refreshKey, 30000);
}

export function useAgentProviders(enabled = true) {
  return usePluginQuery<{ providers: AgentProvider[] }>("plug.agents", "providers", {}, enabled)?.data?.providers ?? [];
}

export function AgentPresenceDot({ presence }: { presence?: string }) {
  const color = presence === "idle" ? "bg-success" : presence === "working" ? "bg-info" : "bg-muted-foreground";
  return <span aria-label={presenceLabel(presence)} className={"inline-block size-2 rounded-full " + color} />;
}
function presenceLabel(status?: string) {
  return status === "idle" ? "Ready" : status === "working" ? "Busy" : humanize(status || "unknown");
}

export function ChannelContractBar({
  agent,
  provider,
  presence,
}: {
  agent?: string;
  provider?: string;
  presence?: string;
}) {
  return (
    <div className="grid gap-1 text-xs text-muted-foreground" role="status">
      <p>
        {agent && provider
          ? `Replies appear here in Plug · Wakes ${agent} via ${provider}`
          : "Saved in Plug only · No agent will be woken"}
      </p>
      {agent && provider && presence === "working" && (
        <p>Currently working — your message will queue until its turn ends</p>
      )}
    </div>
  );
}

export function useDiscussionChannel(target: GraphNode, managerChat: boolean, mentions: string[] = []) {
  const { graph, plugins } = useWork();
  const enabled = plugins.includes("plug.subscriptions") && plugins.includes("plug.agents");
  const discovery = usePluginQuery<{ providers: AgentProvider[] }>("plug.agents", "providers", {}, enabled);
  const providers = discovery?.data?.providers ?? [];
  const directory = usePluginQuery<{ agents: DirectoryAgent[] }>(
    "plug.agents",
    "directory",
    {},
    enabled && providers.length > 0,
  );
  const manager = managerChat ? projectManager(graph, target)?.agent : undefined;
  const [selection, setSelection] = useState({ target: target.id, value: "" });
  const value = selection.target === target.id ? selection.value : "";
  const agents = (directory?.data?.agents ?? []).flatMap((row) => {
    const node = row.principal_id && graph.byId.get(row.principal_id);
    return node && node.fields.active !== false && providers.some((p) => p.id === row.provider) ? [node] : [];
  });
  const defaultRecipient = mentions.length ? graph.byId.get(mentions[0]) : manager;
  const selected = value === "" ? defaultRecipient : agents.find((n) => n.id === value);
  const lookup = usePluginQuery<{ presence: Presence[] }>(
    "plug.agents",
    "presence",
    { principal_ids: selected ? [selected.id] : [] },
    enabled && !!selected && providers.length > 0,
  );
  const presence = lookup?.data?.presence[0];
  const provider = providers.find((p) => p.id === presence?.provider);
  const recipient = selected && provider ? nameOf(selected) : undefined;
  const staleSelection = !!value && value !== "plug-only" && !selected;
  // A disappeared binding must never silently retarget an explicit message.
  const addressed = [...new Set([...(value && value !== "plug-only" ? [value] : []), ...mentions])];
  const to = value === "plug-only" || staleSelection ? [] : addressed.length ? addressed : undefined;
  const addressedNames = to?.map(id => graph.byId.has(id) ? nameOf(graph.byId.get(id)) : id).join(", ");
  const checking = enabled && (!discovery || (selected && providers.length > 0 && !lookup));
  const uncertain = discovery?.error || lookup?.error;
  const panel = (managerChat || enabled || mentions.length > 0) && (
    <div className="grid min-w-0 grid-cols-1 gap-1.5">
      {enabled && providers.length > 0 && (
        <div className="flex items-center gap-1.5">
          <PrincipalPicker accessory={provider && selected ? <AgentPresenceDot presence={presence?.presence} /> : undefined} label="Message target" className="shrink text-xs" value={staleSelection ? "plug-only" : value}
            onChange={id => setSelection({ target: target.id, value: id })} options={[
              { id: "", name: defaultRecipient ? nameOf(defaultRecipient) : "Default route", node: defaultRecipient, avatar: !!defaultRecipient,
                label: "To: " + (defaultRecipient ? nameOf(defaultRecipient) : "Default route") + (!value && presence ? " (" + presenceLabel(presence.presence) + ")" : "") },
              { id: "plug-only", name: "Plug discussion only", avatar: false },
              ...agents.map(n => ({ id: n.id, name: nameOf(n), node: n, label: "To: " + nameOf(n) + (value === n.id && presence ? " (" + presenceLabel(presence.presence) + ")" : "") })),
            ]} />
        </div>
      )}
      {mentions.length > 0 && to?.length ? (
        <p role="status" className="text-xs text-muted-foreground">
          {to.length === 1 && recipient && provider
            ? `Wakes ${recipient} via ${provider.display_name} · Replies appear here`
            : `Addressed to ${addressedNames} · ${enabled ? "Space rules determine delivery" : "Saved in Plug"}`}
        </p>
      ) : checking ? (
        <p className="text-xs text-muted-foreground">Checking agent availability…</p>
      ) : uncertain ? (
        <p className="text-xs text-muted-foreground">Agent availability is unknown. Replies appear here in Plug.</p>
      ) : !managerChat && enabled && providers.length > 0 && value !== "plug-only" && !staleSelection ? (
        <p className="text-xs text-muted-foreground">Replies appear here in Plug · Space rules determine delivery</p>
      ) : (
        <ChannelContractBar agent={recipient} provider={provider?.display_name} presence={presence?.presence} />
      )}
    </div>
  );
  return { to, recipient, panel };
}

export function deliveryLabel(receipt: DeliveryReceipt, now = Date.now()) {
  if (receipt.status === "responded" || receipt.responded_rev != null) return "Replied";
  if (receipt.status === "acked") return "Read";
  if (["failed", "suppressed", "unroutable"].includes(receipt.status)) return "Not delivered";
  return now - receipt.at > 120000 ? "Waiting >2m" : "Queued";
}

export function MessageDeliveryStrip({ receipts }: { receipts: DeliveryReceipt[] }) {
  const { graph } = useWork();
  return (
    <>
      {receipts.map((row) => {
        const label = deliveryLabel(row);
        const recipient = graph.byId.get(row.subscriber_id);
        return (
          <small
            key={row.delivery_id}
            role="status"
            className="flex flex-wrap items-center gap-1.5 text-muted-foreground"
          >
            <Badge
              size="sm"
              tone={label === "Not delivered" || label === "Waiting >2m" ? "warning" : "neutral"}
              title={row.reason}
            >
              {label}
            </Badge>
            {receipts.length > 1 && <Avatar node={recipient} fallback={row.subscriber_id} size="xs" full />}
            {label === "Not delivered" && row.reason}
          </small>
        );
      })}
    </>
  );
}

export function useThreadDeliveries(threadIds: string[]) {
  const { client, plugins } = useWork();
  const ids = [...new Set(threadIds)].sort();
  const key = plugins.includes("plug.subscriptions") && ids.length ? JSON.stringify(ids) : undefined;
  const result = useRefreshingQuery(
    key,
    async () => {
      const groups = await Promise.allSettled(
        ids.map((thread_id) =>
          pluginQuery<{ deliveries: DeliveryReceipt[] }>(client, "plug.subscriptions", "deliveries", {
            thread_id,
            limit: 200,
          }),
        ),
      );
      return groups.flatMap((g) => (g.status === "fulfilled" ? g.value.deliveries : []));
    },
    0,
    15000,
  );
  return result?.data ?? [];
}

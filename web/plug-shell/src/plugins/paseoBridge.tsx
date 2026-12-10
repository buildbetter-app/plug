import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, CircleAlert, Radio, RefreshCw } from "lucide-react";
import { PlugError } from "../api/plugClient";
import type { PaseoAgentInfo, PaseoDeliverPayload, PaseoDeliveryReceipt, PaseoRouteInfo } from "../api/types";
import { PrincipalPicker } from "../components/PrincipalPicker";
import { Avatar } from "../components/Avatar";
import type { GraphNode } from "../api/types";
import { field, nameOf, principalFor, projectManager, projectsFor, related } from "../model";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { cn } from "../lib/utils";
import { relTime } from "../model";
import { useWork } from "../workspace";

export interface PendingDelivery {
  recipient: string;
  /** Returns false if the plugin was removed after discovery. */
  send: () => Promise<boolean>;
}

const workspace = (agent: PaseoAgentInfo) =>
  agent.workspaceTitle || agent.cwd?.split("/").filter(Boolean).pop() || agent.workspaceId || "";
const agentName = (agent: PaseoAgentInfo) => agent.name || agent.shortId || agent.id;

function missingMount(err: unknown) {
  if (!(err instanceof PlugError) || err.status !== 404) return false;
  const body = err.data as { error?: { details?: { unregistered_plugin?: string } }; details?: { unregistered_plugin?: string } } | undefined;
  return (body?.error?.details ?? body?.details)?.unregistered_plugin === "paseo.bridge";
}

function optionSegment(name: string) {
  const chars = Array.from(name.trim());
  return chars.length > 60 ? chars.slice(0, 59).join("") + "…" : chars.join("");
}

export function usePaseoDelivery(
  obligationId: string,
  targetId: string | undefined,
  readOnly: boolean,
) {
  const { client, plugins, graph } = useWork();
  const installed = plugins.includes("paseo.bridge");
  const [paseoRoute, setRoute] = useState<PaseoRouteInfo | null>(null);
  const [paseoLoading, setLoading] = useState(false);
  const [manualSelection, setManualSelection] = useState<string | null>(null);
  const [receipts, setReceipts] = useState<PaseoDeliveryReceipt[]>([]);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    if (!installed) return;
    let active = true;
    setLoading(true);
    client
      .paseoRoute(obligationId)
      .then((route) => {
        if (active) {
          setRoute(route);
          setReceipts(route.deliveries);
        }
      })
      .catch(() => {
        if (active) setRoute(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [client, installed, obligationId, refresh]);

  const preferred = paseoRoute?.resolution;
  const selectedPaseoId =
    manualSelection ?? (preferred?.status === "live" ? (preferred.paseo_agent_id ?? "") : "");
  const selectedPaseoAgent = paseoRoute?.live_agents.find((agent) => agent.id === selectedPaseoId);
  const agents = useMemo(() => [...(paseoRoute?.live_agents ?? [])].sort((a, b) =>
    workspace(a).localeCompare(workspace(b)) || agentName(a).localeCompare(agentName(b)) || a.id.localeCompare(b.id)
  ), [paseoRoute]);
  // Shortening a label can also make two different names look identical.
  const suffixes = useMemo(() => {
    const key = (a: PaseoAgentInfo) => JSON.stringify([optionSegment(workspace(a)), optionSegment(agentName(a))]);
    const counts = new Map<string, number>();
    for (const a of agents) counts.set(key(a), (counts.get(key(a)) ?? 0) + 1);
    return new Map(agents.map((a) => [
      a.id, counts.get(key(a))! > 1 ? ` [${a.shortId || a.id}]` : "",
    ]));
  }, [agents]);
  const displayName = (a: PaseoAgentInfo, name = agentName(a)) => name + (suffixes.get(a.id) ?? "");
  const title = selectedPaseoAgent && workspace(selectedPaseoAgent);
  const recipient = installed && targetId && selectedPaseoAgent
    ? displayName(selectedPaseoAgent) + (title ? ` (${title})` : "")
    : undefined;
  function deliveryFor(
    action: Pick<PaseoDeliverPayload, "event_kind" | "decision_label" | "response" | "note" | "question">,
  ): PendingDelivery | undefined {
    if (!recipient || !selectedPaseoAgent || !targetId) return;
    const payload = {
      ...action,
      paseo_agent_id: selectedPaseoAgent.id,
      obligation_id: obligationId,
      target_node_id: targetId,
    };
    return {
      recipient,
      async send() {
        try {
          const { receipt } = await client.paseoDeliver(payload);
          setReceipts((prev) => [receipt, ...prev.filter((r) => r.id !== receipt.id)]);
          return true;
        } catch (err) {
          if (missingMount(err)) {
            setRoute(null);
            return false;
          }
          throw err;
        }
      },
    };
  }
  const offline = preferred?.status === "unreachable";
  const statusLabel = selectedPaseoAgent
    ? "Will notify " + [displayName(selectedPaseoAgent), workspace(selectedPaseoAgent)].filter(Boolean).join(" · ")
    : offline
      ? "Bound agent offline (" + [preferred.agent_name, preferred.workspace_title].filter(Boolean).join(" · ") + ")"
      : "Plug only — no Paseo agent selected";
  const panel = installed && paseoRoute && (
    <section
      aria-label="Paseo agent routing"
      className="grid min-w-0 grid-cols-1 gap-2.5 overflow-hidden rounded-lg border border-border bg-card px-3.5 py-3"
    >
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <span className="flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
          <Radio className="size-3.5" />
          Paseo delivery
        </span>
        <div className="flex min-w-0 flex-1">
          <Badge tone={selectedPaseoAgent ? "success" : offline ? "warning" : "outline"} size="sm" title={statusLabel}>
            {selectedPaseoAgent && <Avatar node={principalFor(graph, selectedPaseoAgent.id)} agent identity={selectedPaseoAgent.id} fallback={agentName(selectedPaseoAgent)} size="xs" decorative />}
            <span className="max-w-full truncate">{statusLabel}</span>
          </Badge>
        </div>
        <Button
          variant="ghost"
          size="icon-sm"
          className="ml-auto size-7"
          aria-label="Refresh Paseo agents"
          disabled={paseoLoading}
          onClick={() => setRefresh((n) => n + 1)}
        >
          <RefreshCw className={cn("size-3.5", paseoLoading && "animate-spin")} />
        </Button>
      </div>
      {paseoRoute.available ? (
        <div className="grid w-full min-w-0 max-w-full grid-cols-1 items-center gap-2 text-[13px] desk:grid-cols-[auto_minmax(0,1fr)]">
          <label htmlFor={obligationId + "-paseo-target"} className="text-muted-foreground">
            Notify on action:
          </label>
          <PrincipalPicker id={obligationId + "-paseo-target"} label="Notify on action:" value={selectedPaseoId}
            onChange={setManualSelection} empty="Record in Plug only (don't message Paseo)"
            options={agents.map(a => ({ id: a.id, name: agentName(a), agent: true, label:
              [optionSegment(workspace(a)), displayName(a, optionSegment(agentName(a))), a.status].filter(Boolean).join(" · ") + (a.provider ? " (" + a.provider + ")" : ""),
            }))} />
        </div>
      ) : (
        <p className="text-[12.5px] text-muted-foreground">
          Paseo bridge unavailable{paseoRoute.error ? ": " + paseoRoute.error : "."} Decisions will
          still be recorded in Plug.
        </p>
      )}
      {selectedPaseoAgent ? (
        <p className="text-[12px] text-muted-foreground">
          Clicking {readOnly ? "Ask agent" : "Confirm, Deny, or Ask agent"} will queue a live
          message to{" "}
          <span className="font-medium text-foreground">
            <Avatar node={principalFor(graph, selectedPaseoAgent.id)} agent identity={selectedPaseoAgent.id} fallback={agentName(selectedPaseoAgent)} size="xs" decorative /> {displayName(selectedPaseoAgent)}
          </span>{" "}
          in Paseo (
          {workspace(selectedPaseoAgent) || selectedPaseoAgent.shortId}).
        </p>
      ) : (
        <p className="text-[12px] text-muted-foreground">{paseoRoute.resolution.reason}</p>
      )}
      {receipts.length > 0 && (
        <ul className="grid min-w-0 grid-cols-1 gap-1 border-t border-border/70 pt-2 text-[12px]">
          {receipts.slice(0, 3).map((r) => (
            <li key={r.id} className="flex flex-wrap items-center gap-1.5 text-subtle-foreground">
              {r.status === "sent" ? (
                <CheckCircle2 className="size-3.5 shrink-0 text-success" />
              ) : (
                <CircleAlert className="size-3.5 shrink-0 text-destructive" />
              )}
              <Avatar node={principalFor(graph, r.paseo_agent_id)} agent identity={r.paseo_agent_id} fallback={r.agent_name} size="xs" decorative />
              <span className="font-medium text-foreground">{r.agent_name}</span>
              <span>· {r.status === "sent" ? "queued in Paseo" : (r.error ?? "failed")}</span>
              <span className="text-muted-foreground">· {relTime(r.delivered_at_ms)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
  return { panel, recipient, recipientAgent: selectedPaseoAgent, deliveryFor };
}

/** Project and issue discussions stay usable when discovery or live routing changes. */
export function useDiscussionDelivery(target: GraphNode) {
  const { client, graph, plugins } = useWork();
  const installed = plugins.includes("paseo.bridge");
  const isProject = target.node_type === "project";
  const project = projectsFor(graph, target)[0];
  const manager = projectManager(graph, project);
  const [route, setRoute] = useState<{ agents: PaseoAgentInfo[]; preferred?: string; bound?: string[]; inherited?: string | null }>();
  const [choice, setChoice] = useState<string>();
  const [deliveries, setDeliveries] = useState<Record<string, string>>({});
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    let active = true;
    setRoute(undefined);
    if (!installed) return;
    async function load() {
      if (["project", "task", "milestone"].includes(target.node_type)) {
        try {
          const result = await client.paseoTarget(target.id, isProject ? "project" : "target");
          if (Array.isArray(result.live_agents) && result.available) {
            if (active) setRoute({ agents: result.live_agents, preferred: result.resolution?.status === "live" ? result.resolution.paseo_agent_id ?? undefined : undefined,
              bound: result.project_agents?.flatMap(a => a.paseo_agent_id ? [a.paseo_agent_id] : []), inherited: result.inherited_from_project_name });
            return;
          }
        } catch (err) { if (missingMount(err)) return; /* Older mounts expose the directory only. */ }
      }
      if (!active) return;
      const directory = await client.paseoAgents();
      if (active && directory.available) setRoute({ agents: directory.agents.filter(a => ["running", "idle", "initializing"].includes(a.status)) });
    }
    void load().catch(() => { if (active) setRoute(undefined); });
    return () => { active = false; };
  }, [client, installed, target.id, target.node_type, isProject, refresh]);
  const bound = new Set([...(route?.bound ?? []), ...related(graph, target, "owned_by").map(n => field(n, "paseo_agent_id")).filter(Boolean)]);
  if (project && isProject) {
    for (const task of related(graph, project, "in_project", "in"))
      for (const owner of related(graph, task, "owned_by")) bound.add(field(owner, "paseo_agent_id"));
  }
  const managerId = manager && field(manager.agent, "paseo_agent_id");
  const preferred = isProject ? route?.preferred || managerId : "";
  const selected = route?.agents.find(a => a.id === (choice ?? preferred));
  const agents = [...(route?.agents ?? [])].sort((a, b) =>
    Number(bound.has(b.id)) - Number(bound.has(a.id)) || workspace(a).localeCompare(workspace(b)) || agentName(a).localeCompare(agentName(b)));
  const inherited = route?.inherited || (manager && manager.owner.id !== project?.id ? nameOf(manager.owner) : undefined);
  const panel = installed && route && <label className="grid min-w-0 gap-1 text-xs text-muted-foreground">
    {isProject ? "Message target" : "Notify agent in Paseo"}
    <PrincipalPicker label={isProject ? "Message target" : "Notify agent in Paseo"} value={selected?.id ?? ""}
      onChange={setChoice} empty="Plug discussion only" options={agents.map(a => ({
        id: a.id, name: agentName(a), agent: true, label: [optionSegment(agentName(a)), optionSegment(workspace(a)), a.id === managerId ? "Manager" : bound.has(a.id) ? "Assigned" : ""].filter(Boolean).join(" · "),
      }))} />
    {isProject && selected && selected.id === (route.preferred || managerId) && inherited && <span>Inherited from {inherited}</span>}
  </label>;
  function send(comment: string, body: string, threadId?: string) {
    if (!installed || !selected) return;
    const recipient = [agentName(selected), workspace(selected)].filter(Boolean).join(" · ");
    const report = (status: string) => setDeliveries(prev => ({ ...prev, [comment]: recipient + " · " + status }));
    report("Sending…");
    void client.paseoDeliver({
      event_kind: isProject ? "project_message" : "agent_message", target_node_id: target.id,
      paseo_agent_id: selected.id, message: body, thread_id: threadId,
    }).then(({ receipt }) => report(receipt.status === "sent" ? "Queued in Paseo" : receipt.error || receipt.status))
      .catch(err => { report("Delivery failed · " + (err instanceof Error ? err.message : String(err))); if (err instanceof PlugError && err.status === 404) setRefresh(n => n + 1); });
  }
  return { panel, send, deliveries, recipient: installed && selected ? agentName(selected) : undefined };
}

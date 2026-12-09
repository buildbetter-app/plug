import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, CircleAlert, Radio, RefreshCw, Send } from "lucide-react";
import { PlugError } from "../api/plugClient";
import type { PaseoAgentInfo, PaseoDeliverPayload, PaseoDeliveryReceipt, PaseoRouteInfo } from "../api/types";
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

export function usePaseoDelivery(
  obligationId: string,
  targetId: string | undefined,
  readOnly: boolean,
) {
  const { client, plugins } = useWork();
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
  // A workspace can itself have multiple coordinators with identical names.
  const displayNames = useMemo(() => {
    const key = (a: PaseoAgentInfo) => JSON.stringify([workspace(a), agentName(a)]);
    const counts = new Map<string, number>();
    for (const a of agents) counts.set(key(a), (counts.get(key(a)) ?? 0) + 1);
    return new Map(agents.map((a) => [
      a.id, counts.get(key(a))! > 1 ? `${agentName(a)} [${a.shortId || a.id}]` : agentName(a),
    ]));
  }, [agents]);
  function deliveryFor(
    action: Pick<PaseoDeliverPayload, "event_kind" | "decision_label" | "response" | "note" | "question">,
  ): PendingDelivery | undefined {
    if (!installed || !selectedPaseoAgent || !targetId) return;
    const title = workspace(selectedPaseoAgent);
    const recipient = displayNames.get(selectedPaseoAgent.id) + (title ? ` (${title})` : "");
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
          if (err instanceof PlugError && err.status === 404 &&
            (err.data as { details?: { unregistered_plugin?: string } } | null)?.details
              ?.unregistered_plugin === "paseo.bridge") {
            setRoute(null);
            return false;
          }
          throw err;
        }
      },
    };
  }
  const panel = installed && paseoRoute && (
    <section
      aria-label="Paseo agent routing"
      className="grid gap-2.5 rounded-lg border border-border bg-card px-3.5 py-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
          <Radio className="size-3.5" />
          Paseo delivery
        </span>
        {selectedPaseoAgent ? (
          <Badge tone="success" size="sm">
            Will notify {[displayNames.get(selectedPaseoAgent.id), workspace(selectedPaseoAgent)].filter(Boolean).join(" · ")}
          </Badge>
        ) : paseoRoute.resolution.status === "unreachable" ? (
          <Badge tone="warning" size="sm">
            Bound agent offline ({[paseoRoute.resolution.agent_name, paseoRoute.resolution.workspace_title].filter(Boolean).join(" · ")})
          </Badge>
        ) : (
          <Badge tone="outline" size="sm">
            Plug only — no Paseo agent selected
          </Badge>
        )}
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
        <div className="flex flex-wrap items-center gap-2 text-[13px]">
          <label htmlFor={obligationId + "-paseo-target"} className="text-muted-foreground">
            Notify on action:
          </label>
          <select
            id={obligationId + "-paseo-target"}
            value={selectedPaseoId}
            onChange={(e) => {
              setManualSelection(e.target.value);
            }}
            className="min-w-0 flex-1 rounded-md border border-border bg-background px-2.5 py-1.5 text-[13px] text-foreground focus:border-ring focus:outline-none"
          >
            <option value="">Record in Plug only (don't message Paseo)</option>
            {agents.map((a) => (
              <option key={a.id} value={a.id}>
                {[workspace(a), displayNames.get(a.id), a.status].filter(Boolean).join(" · ") + (a.provider ? " (" + a.provider + ")" : "")}
              </option>
            ))}
          </select>
        </div>
      ) : (
        <p className="text-[12.5px] text-muted-foreground">
          Paseo bridge unavailable{paseoRoute.error ? ": " + paseoRoute.error : "."} Decisions will
          still be recorded in Plug.
        </p>
      )}
      {selectedPaseoAgent ? (
        <p className="text-[12px] text-muted-foreground">
          Clicking {readOnly ? "Ask agent" : "Confirm, Veto, or Ask agent"} will queue a live
          message to{" "}
          <span className="font-medium text-foreground">
            {displayNames.get(selectedPaseoAgent.id)}
          </span>{" "}
          in Paseo (
          {workspace(selectedPaseoAgent) || selectedPaseoAgent.shortId}).
        </p>
      ) : (
        <p className="text-[12px] text-muted-foreground">{paseoRoute.resolution.reason}</p>
      )}
      {receipts.length > 0 && (
        <ul className="grid gap-1 border-t border-border/70 pt-2 text-[12px]">
          {receipts.slice(0, 3).map((r) => (
            <li key={r.id} className="flex flex-wrap items-center gap-1.5 text-subtle-foreground">
              {r.status === "sent" ? (
                <CheckCircle2 className="size-3.5 shrink-0 text-success" />
              ) : (
                <CircleAlert className="size-3.5 shrink-0 text-destructive" />
              )}
              <Send className="size-3 shrink-0 text-muted-foreground" />
              <span className="font-medium text-foreground">{r.agent_name}</span>
              <span>· {r.status === "sent" ? "queued in Paseo" : (r.error ?? "failed")}</span>
              <span className="text-muted-foreground">· {relTime(r.delivered_at_ms)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
  return { panel, deliveryFor };
}

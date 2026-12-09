import { useEffect, useState } from "react";
import { CheckCircle2, CircleAlert, Radio, RefreshCw, Send } from "lucide-react";
import { PlugError } from "../api/plugClient";
import type { Fields, PaseoDeliveryReceipt, PaseoRouteInfo } from "../api/types";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { errorText } from "../decisions";
import { cn } from "../lib/utils";
import { relTime } from "../model";
import { useWork } from "../workspace";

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
  async function notify(
    label: string,
    eventKind: "decision_attested" | "ask_agent",
    options: { decisionLabel?: string; response?: Fields; note?: string; question?: string },
  ) {
    if (!installed || !selectedPaseoAgent || !targetId) return label;
    try {
      const { receipt } = await client.paseoDeliver({
        paseo_agent_id: selectedPaseoAgent.id,
        event_kind: eventKind,
        obligation_id: obligationId,
        target_node_id: targetId,
        decision_label: options.decisionLabel,
        response: options.response,
        note: options.note,
        question: options.question,
      });
      setReceipts((prev) => [receipt, ...prev.filter((r) => r.id !== receipt.id)]);
      return label + " · notified " + receipt.agent_name + " in Paseo";
    } catch (err) {
      if (
        err instanceof PlugError &&
        err.status === 404 &&
        (err.data as { details?: { unregistered_plugin?: string } } | null)?.details
          ?.unregistered_plugin === "paseo.bridge"
      ) {
        setRoute(null);
        return label;
      }
      return label + " (Plug saved; Paseo notify failed: " + errorText(err) + ")";
    }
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
            Will notify {selectedPaseoAgent.name || selectedPaseoAgent.shortId} (
            {selectedPaseoAgent.status})
          </Badge>
        ) : paseoRoute.resolution.status === "unreachable" ? (
          <Badge tone="warning" size="sm">
            Bound agent offline ({paseoRoute.resolution.agent_name})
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
            {paseoRoute.live_agents.map((a) => (
              <option key={a.id} value={a.id}>
                {(a.name || a.shortId) + " · " + a.status + (a.provider ? " · " + a.provider : "")}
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
            {selectedPaseoAgent.name || selectedPaseoAgent.shortId}
          </span>{" "}
          in Paseo (
          {selectedPaseoAgent.cwd || selectedPaseoAgent.workspaceId || selectedPaseoAgent.shortId}).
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
  return { panel, notify };
}

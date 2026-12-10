import { usePluginQuery } from "./agents";
import { useState } from "react";
import { Info, FileText } from "lucide-react";
import { PlugError } from "../api/plugClient";
import type { DecisionExplanation } from "../api/types";
import { Button } from "../components/ui/button";
import { Callout } from "../components/ui/callout";
import { errorText } from "../decisions";
import { cn } from "../lib/utils";
import { useWork } from "../workspace";

export function useEditorialExplanation(id: string, inline: boolean) {
  const { client, plugins } = useWork();
  const [explain, setExplain] = useState<DecisionExplanation | null>(null);
  const [busy, setBusy] = useState(false);
  const [missing, setMissing] = useState(false);
  const [explainError, setExplainError] = useState("");

  async function request() {
    setBusy(true);
    setExplainError("");
    try {
      setExplain(await client.explainDecision(id, Boolean(explain)));
    } catch (err) {
      if (err instanceof PlugError && err.status === 404) setMissing(true);
      else setExplainError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  if (missing || !plugins.includes("editorial.guard")) return { button: null, summary: null };
  return {
    button: (
      <Button
        variant={inline ? "ghost" : "outline"}
        size="xs"
        disabled={busy}
        onClick={() => void request()}
      >
        <FileText className={cn("size-3.5 text-muted-foreground", busy && "animate-pulse")} />
        {busy ? "Explaining…" : explain ? "Refresh summary" : "Plain-English summary"}
      </Button>
    ),
    summary: (
      <>
        {explainError && (
          <Callout tone="info" icon={<Info />} role="note">
            <span className="text-[13px] text-subtle-foreground">{explainError}</span>
          </Callout>
        )}
        {explain && (
          <div className="grid min-w-0 grid-cols-1 gap-3 rounded-lg border border-border bg-card/80 px-4 py-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
                <FileText className="size-3.5 text-muted-foreground" />
                Plain-English brief
              </span>
              <span className="text-[11px] text-muted-foreground">
                {explain.model}
                {explain.cached ? " · cached" : ""}
              </span>
            </div>
            <p className="text-[14.5px] leading-relaxed text-foreground">{explain.summary}</p>
            {explain.why_now && (
              <div className="grid gap-0.5 text-[13.5px]">
                <span className="text-[11px] font-semibold tracking-[0.05em] text-muted-foreground uppercase">
                  Why now
                </span>
                <p className="text-subtle-foreground">{explain.why_now}</p>
              </div>
            )}
            {explain.options.length > 0 && (
              <div className="grid gap-1.5 text-[13.5px]">
                <span className="text-[11px] font-semibold tracking-[0.05em] text-muted-foreground uppercase">
                  Options & tradeoffs
                </span>
                <ul className="grid gap-1.5">
                  {explain.options.map((opt, idx) => (
                    <li
                      key={idx}
                      className="rounded-md border border-border/70 bg-background/60 px-3 py-2"
                    >
                      <span className="font-medium text-foreground">{opt.label}</span>
                      {opt.tradeoff && (
                        <span className="text-subtle-foreground"> — {opt.tradeoff}</span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {explain.recommendation && (
              <p className="text-[13.5px] text-subtle-foreground">
                <strong className="font-medium text-foreground">Recommendation:</strong>{" "}
                {explain.recommendation}
              </p>
            )}
            {explain.references_decoded.length > 0 && (
              <div className="grid gap-1 text-[12.5px]">
                <span className="text-[11px] font-semibold tracking-[0.05em] text-muted-foreground uppercase">
                  Decoded references
                </span>
                <ul className="grid gap-1">
                  {explain.references_decoded.map((r, idx) => (
                    <li key={idx} className="flex flex-wrap items-baseline gap-2">
                      <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11.5px] text-foreground">
                        {r.ref_id}
                      </code>
                      <span className="text-subtle-foreground">{r.meaning}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </>
    ),
  };
}

export function EditorialRejectionsNotice() {
  const { graph, inspect } = useWork();
  const data = usePluginQuery<{ rejections: { target_id: string; summary: string; at_ms: number }[] }>(
    "editorial.guard", "rejections",
  )?.data;
  if (!data?.rejections.length) return null;
  return <details className="border-b border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
    <summary className="cursor-pointer">Recent rejected decision requests ({data.rejections.length})</summary>
    <ul className="mt-2 grid gap-1">{data.rejections.map((row, i) => {
      const target = graph.byId.get(row.target_id);
      return <li key={row.at_ms + ":" + i}>{row.summary} {target &&
        <Button size="xs" variant="link" onClick={() => inspect(target)}>View target</Button>}</li>;
    })}</ul>
  </details>;
}

import { randomId } from "../api/plugClient";
import { dismissReasons, errorText, isPending, type DecisionItem } from "../decisions";
import { humanize, ticket } from "../model";
import { useWork } from "../workspace";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "../components/ui/dialog";
import { Label, NativeSelect } from "../components/ui/input";
import { Textarea } from "../components/ui/textarea";
import * as Popover from "@radix-ui/react-popover";
import { Fingerprint, LoaderCircle, ShieldCheck } from "lucide-react";
import { useId, useRef, useState } from "react";
import { Button } from "../components/ui/button";

export function DecisionConfirm({ summary, response, note, files, presence, focus, saving, disabled, onConfirm }: {
  summary: string;
  response: string;
  note: string;
  files: string[];
  presence: boolean;
  focus: boolean;
  saving: boolean;
  disabled: boolean;
  onConfirm: () => void;
}) {
  const heading = useId();
  const review = summary.length > 28;
  const label = review ? "Review & confirm" : summary ? "Confirm: " + summary : "Confirm response";
  const button = (
    <Button
      size={focus ? "touch" : "default"}
      className={focus ? "min-w-0 flex-1 whitespace-normal" : "h-auto min-h-9 max-w-full whitespace-normal py-1"}
      disabled={disabled}
      onClick={review ? undefined : onConfirm}
    >
      {saving ? <LoaderCircle className="animate-spin" /> : presence ? <Fingerprint /> : <ShieldCheck />}
      <span>{saving ? "Saving…" : label}</span>
    </Button>
  );
  if (!review) return button;
  return (
    <Popover.Root>
      <Popover.Trigger asChild>{button}</Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          side="top"
          align="end"
          sideOffset={8}
          collisionPadding={12}
          aria-labelledby={heading}
          className="z-50 flex max-h-[var(--radix-popover-content-available-height)] w-[min(24rem,var(--radix-popover-content-available-width))] flex-col gap-3 rounded-lg border border-border bg-popover p-4 text-sm text-popover-foreground shadow-elevation"
        >
          <h3 id={heading} className="font-semibold">Review your decision</h3>
          <dl className="grid min-h-0 grid-cols-1 gap-2.5 overflow-y-auto overscroll-contain wrap-anywhere">
            <div><dt className="text-xs text-muted-foreground">Response</dt><dd className="whitespace-pre-wrap">{response}</dd></div>
            {note && <div><dt className="text-xs text-muted-foreground">Note</dt><dd className="whitespace-pre-wrap">{note}</dd></div>}
            {files.length > 0 && (
              <div>
                <dt className="text-xs text-muted-foreground">Attachments</dt>
                <dd><ul>{files.map((name, index) => <li key={index}>{name}</li>)}</ul></dd>
              </div>
            )}
          </dl>
          <div className="flex justify-end gap-2">
            <Popover.Close asChild><Button variant="ghost" size={focus ? "touch" : "default"}>Cancel</Button></Popover.Close>
            <Popover.Close asChild>
              <Button size={focus ? "touch" : "default"} disabled={disabled} onClick={onConfirm}>Confirm</Button>
            </Popover.Close>
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

export function DismissDecisionDialog({ items, batch = false, onClose }: {
  items: DecisionItem[]; batch?: boolean; onClose: () => void;
}) {
  const { client, graph, refresh } = useWork();
  const policies = new Map(items.map(i => [String(i.obligation.fields.policy_key), dismissReasons(i)]));
  const [reasons, setReasons] = useState<Record<string, string>>(() => Object.fromEntries(
    [...policies].map(([key, options]) => [key, items.every(i => i.terminal) && options.includes("proceeded_without_answer")
      ? "proceeded_without_answer" : ""]),
  ));
  const reasonFor = (item: DecisionItem) => reasons[String(item.obligation.fields.policy_key)];
  const [note, setNote] = useState("");
  const [replacements, setReplacements] = useState<Record<string, string>>({});
  const [cancel, setCancel] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const attempt = useRef({ signature: "", key: "" });
  const [cancelKey] = useState(randomId);
  const target = !batch && !items[0].terminal ? items[0].target : undefined;
  const excluded = new Set(items.map(i => i.obligation.id));
  const used = new Set(graph.nodes.map(n => n.fields.superseded_by).filter(Boolean));
  const superseded = (item: DecisionItem) => graph.nodes.filter(n => isPending(n) && !excluded.has(n.id) &&
    !used.has(n.id) && !Object.entries(replacements).some(([id, next]) => id !== item.obligation.id && next === n.id) &&
    n.fields.target_node_id === item.obligation.fields.target_node_id && n.fields.policy_key === item.obligation.fields.policy_key &&
    (n.created_at_ms ?? 0) >= (item.obligation.created_at_ms ?? 0) &&
    graph.outgoing.get(String(n.fields.target_node_id))?.some(e => e.kind === "_requires" && e.to.kind === "local" && e.to.value === n.id));
  const ready = dismissed || items.every(i => dismissReasons(i).includes(reasonFor(i)) &&
    (reasonFor(i) !== "superseded" || superseded(i).some(n => n.id === replacements[i.obligation.id])));
  async function confirm() {
    if (busy || !ready || items.length > 50) return;
    setBusy(true);
    setError("");
    let closed = dismissed;
    try {
      if (!closed) {
        const rows = items.map(item => ({
          obligation_id: item.obligation.id,
          expected_epoch: Number(item.obligation.fields.epoch),
          reason: reasonFor(item),
          ...(note.trim() ? { note: note.trim() } : {}),
          ...(reasonFor(item) === "superseded" ? { superseded_by: replacements[item.obligation.id] } : {}),
        }));
        const params = batch ? { items: rows } : rows[0];
        const signature = JSON.stringify(params);
        if (attempt.current.signature !== signature) attempt.current = { signature, key: randomId() };
        await client.command("std.obligations", "obligation.dismiss", params, undefined, attempt.current.key);
        closed = true;
        setDismissed(true);
      }
      if (cancel && target) await client.command("std.state_machine", "transition", { node_id: target.id, action: "cancel" }, undefined, cancelKey);
      refresh?.();
      onClose();
    } catch (err) {
      setError((closed ? "Decision dismissed. Task cancellation failed. " : "") + errorText(err));
    } finally { setBusy(false); }
  }
  return <Dialog open onOpenChange={open => { if (!open && !busy) { if (dismissed) refresh?.(); onClose(); } }}>
    <DialogContent hideClose={busy}>
      <DialogHeader><DialogTitle>{batch ? `Dismiss ${items.length} decisions` : "Dismiss without approving"}</DialogTitle>
        <DialogDescription>Clears your queue without recording approval.</DialogDescription></DialogHeader>
      <DialogBody className="grid gap-3">
        <ul className="grid max-h-36 gap-1 overflow-y-auto text-sm">{items.map(i =>
          <li key={i.obligation.id}>{i.target && <strong>{ticket(i.target)} · </strong>}{i.subject}</li>)}</ul>
        {[...policies].map(([key, options]) => <Label key={key}>
          {policies.size === 1 ? "Reason" : "Reason for " + humanize(key)}
          <NativeSelect value={reasons[key]} disabled={busy || dismissed} onChange={e => setReasons({ ...reasons, [key]: e.target.value })}>
            <option value="">Select reason</option>{options.map(r => <option key={r} value={r}>{humanize(r)}</option>)}
          </NativeSelect>
        </Label>)}
        {items.filter(i => reasonFor(i) === "superseded").map(i => <Label key={i.obligation.id}>Replacement for {i.subject}
          <NativeSelect value={replacements[i.obligation.id] ?? ""} disabled={busy || dismissed} onChange={e => setReplacements({ ...replacements, [i.obligation.id]: e.target.value })}>
            <option value="">Select a newer pending gate</option>{superseded(i).map(n =>
              <option key={n.id} value={n.id}>{String(n.fields.prompt || n.id)}</option>)}
          </NativeSelect></Label>)}
        <Label>Note (optional)<Textarea value={note} disabled={busy || dismissed} onChange={e => setNote(e.target.value)} /></Label>
        {target && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={cancel}
          disabled={busy || dismissed} onChange={e => setCancel(e.target.checked)} />Also cancel task {ticket(target)}</label>}
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      </DialogBody>
      <DialogFooter><Button variant="ghost" disabled={busy} onClick={() => { if (dismissed) refresh?.(); onClose(); }}>Close</Button>
        <Button disabled={busy || !ready} onClick={() => void confirm()}>{dismissed ? "Retry task cancellation" : "Confirm dismissal"}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

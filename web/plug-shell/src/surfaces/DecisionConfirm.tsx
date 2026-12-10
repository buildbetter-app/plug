import type { ReactNode } from "react";
import * as Popover from "@radix-ui/react-popover";
import { Fingerprint, LoaderCircle, ShieldCheck } from "lucide-react";
import { useId } from "react";
import { Button } from "../components/ui/button";

export function DecisionConfirm({ summary, response, note, files, recipient, presence, focus, saving, disabled, onConfirm }: {
  summary: string;
  response: string;
  note: string;
  files: string[];
  recipient?: ReactNode;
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
            {recipient && <div><dt className="text-xs text-muted-foreground">Notify in Paseo</dt><dd>{recipient}</dd></div>}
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

import { useCallback, useEffect, useState, type ClipboardEvent, type DragEvent } from "react";
import { LoaderCircle, Paperclip, X } from "lucide-react";
import { randomId, type PlugClient } from "../api/plugClient";
import type { BlobInfo } from "../api/types";
import { Button } from "../components/ui/button";
import { errorText } from "../decisions";
import { cn } from "../lib/utils";

interface Entry {
  id: string;
  file: File;
  blob?: BlobInfo;
  error?: string;
  attached?: boolean;
}

function Preview({ file }: { file: File }) {
  const [url, setUrl] = useState("");
  useEffect(() => {
    if (!file.type.startsWith("image/") || !URL.createObjectURL) return;
    const src = URL.createObjectURL(file);
    setUrl(src);
    return () => URL.revokeObjectURL(src);
  }, [file]);
  return url ? <img src={url} alt="" className="size-7 rounded object-cover" /> : <Paperclip className="size-3.5" />;
}

export function useDecisionAttachments(client: PlugClient, targetId?: string) {
  const [files, setFiles] = useState<Entry[]>([]);
  function patch(id: string, change: Partial<Entry>) {
    setFiles((prev) => prev.map((f) => f.id === id ? { ...f, ...change } : f));
  }
  function add(incoming: File[]) {
    if (!targetId) return;
    const batch = incoming.map((file) => ({ file, id: randomId() }));
    setFiles((prev) => [...prev, ...batch]);
    for (const { file, id } of batch) {
      client.upload(file).then((blob) => patch(id, { blob }), (err) => patch(id, { error: errorText(err) }));
    }
  }
  async function attach() {
    for (const entry of files) {
      if (entry.attached) continue;
      if (!targetId || !entry.blob) throw new Error("File upload is incomplete");
      try {
        await client.attachFile(targetId, entry.file, entry.blob, entry.id);
      } catch (err) {
        throw new Error(`Couldn’t attach ${entry.file.name}: ${errorText(err)}`);
      }
      patch(entry.id, { attached: true });
    }
  }
  function paste(e: ClipboardEvent) {
    const data = e.clipboardData;
    const incoming = Array.from(data.files ?? []);
    if (!incoming.length) {
      for (const item of Array.from(data.items ?? [])) {
        const file = item.kind === "file" && item.getAsFile();
        if (file) incoming.push(file);
      }
    }
    if (incoming.length && targetId) {
      e.preventDefault();
      add(incoming);
    }
  }
  const names = files.map((f) => f.file.name).join(", ");
  const clear = useCallback(() => setFiles([]), []);
  return {
    files, add, paste, attach, clear, names,
    ready: files.every((f) => f.blob),
    deliveryText: (text: string) => [text, names && "Attachments: " + names].filter(Boolean).join("\n"),
    remove: (id: string) => setFiles((prev) => prev.filter((f) => f.id !== id)),
  };
}

export function DecisionAttachments({ queue, disabled }: {
  queue: ReturnType<typeof useDecisionAttachments>;
  disabled: boolean;
}) {
  const [over, setOver] = useState(false);
  function drag(e: DragEvent) {
    if (!e.dataTransfer.types.includes("Files")) return;
    e.preventDefault();
    setOver(!disabled);
  }
  return (
    <div className="grid min-w-0 grid-cols-1 gap-2">
      <label
        className={cn(
          "flex cursor-pointer items-center gap-2 rounded-md border border-dashed border-border px-3 py-2 text-xs text-muted-foreground transition-colors focus-within:ring-2 focus-within:ring-ring hover:border-border-strong",
          over && "border-primary bg-primary/10 text-foreground",
        )}
        onDragOver={drag}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          if (!disabled) queue.add(Array.from(e.dataTransfer.files));
        }}
      >
        <Paperclip className="size-4" />
        Drop files, browse, or paste into a note
        <input aria-label="Attach files" type="file" multiple className="sr-only" disabled={disabled}
          onChange={(e) => {
            queue.add(Array.from(e.target.files ?? []));
            e.target.value = "";
          }}
        />
      </label>
      {queue.files.length > 0 && (
        <ul aria-label="Attachments" aria-live="polite" className="flex flex-wrap gap-2">
          {queue.files.map(({ id, file, blob, error, attached }) => (
            <li key={id} className="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-md border border-border px-2 py-1 text-xs">
              <Preview file={file} />
              <span className="min-w-0 break-all">{file.name}</span>
              <span className="shrink-0 text-muted-foreground">{file.size < 1024 ? file.size + " B" : Math.ceil(file.size / 1024) + " KB"}</span>
              {error ? <span role="alert" className="text-destructive">{error} · Remove and try again</span>
                : !blob ? <LoaderCircle aria-label="Uploading" className="size-3 animate-spin" />
                : attached ? <span>Attached</span> : null}
              {!attached && <Button variant="ghost" size="icon-sm" disabled={disabled} aria-label={"Remove " + file.name} onClick={() => queue.remove(id)}><X /></Button>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

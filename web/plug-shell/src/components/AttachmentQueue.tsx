import { useEffect, useState, type DragEvent } from "react";
import { LoaderCircle, Paperclip, X } from "lucide-react";
import { Button } from "./ui/button";
import { cn } from "../lib/utils";
import type { useAttachments } from "../hooks/useAttachments";

function Preview({ file }: { file: File }) {
  const [url, setUrl] = useState("");
  useEffect(() => {
    if (!file.type.startsWith("image/") || !URL.createObjectURL) return;
    const src = URL.createObjectURL(file);
    setUrl(src);
    return () => URL.revokeObjectURL(src);
  }, [file]);
  return url ? (
    <img src={url} alt="" className="size-7 rounded object-cover" />
  ) : (
    <Paperclip className="size-3.5" />
  );
}

export function AttachmentQueue({
  queue,
  disabled,
  locked = false,
  compact = false,
}: {
  queue: ReturnType<typeof useAttachments>;
  disabled: boolean;
  locked?: boolean;
  compact?: boolean;
}) {
  const [over, setOver] = useState(false);
  function drag(e: DragEvent) {
    if (!e.dataTransfer.types.includes("Files")) return;
    e.preventDefault();
    setOver(!disabled && !locked);
  }
  return (
    <div className="grid min-w-0 grid-cols-1 gap-2">
      <label
        className={cn(
          "flex cursor-pointer items-center gap-2 rounded-md border border-dashed border-border px-3 py-2 text-xs text-muted-foreground transition-colors focus-within:ring-2 focus-within:ring-ring hover:border-border-strong",
          compact && "w-fit border-transparent px-1.5 py-1 hover:bg-accent",
          over && "border-primary bg-primary/10 text-foreground",
        )}
        onDragOver={drag}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          e.stopPropagation();
          if (!disabled && !locked) queue.add(Array.from(e.dataTransfer.files));
        }}
      >
        <Paperclip className="size-4" />
        {compact ? "Attach files" : "Drop files, browse, or paste into a note"}
        <input
          aria-label="Attach files"
          type="file"
          multiple
          className="sr-only"
          disabled={disabled || locked}
          onChange={(e) => {
            queue.add(Array.from(e.target.files ?? []));
            e.target.value = "";
          }}
        />
      </label>
      {queue.files.length > 0 && (
        <ul aria-label="Attachments" aria-live="polite" className="flex flex-wrap gap-2">
          {queue.files.map(({ id, file, blob, error, attached, attaching, progress }) => (
            <li
              key={id}
              className="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-md border border-border px-2 py-1 text-xs"
            >
              <Preview file={file} />
              <span className="min-w-0 break-all">{file.name}</span>
              <span className="shrink-0 text-muted-foreground">
                {file.size < 1024 ? file.size + " B" : Math.ceil(file.size / 1024) + " KB"}
              </span>
              {error ? (
                <span role="alert" className="text-destructive">
                  {error}{" "}
                  <Button size="xs" variant="link" disabled={disabled} onClick={() => void queue.retry(id)}>
                    Retry {file.name}
                  </Button>
                </span>
              ) : !blob || attaching ? (
                <span className="inline-flex items-center gap-1">
                  <LoaderCircle
                    aria-label={attaching ? "Attaching" : "Uploading"}
                    className="size-3 animate-spin"
                  />
                  {!blob && progress !== undefined && progress + "%"}
                </span>
              ) : attached ? (
                <span>Attached</span>
              ) : null}
              {!attached && (
                <Button
                  variant="ghost"
                  size="icon-sm"
                  disabled={disabled || attaching}
                  aria-label={"Remove " + file.name}
                  onClick={() => queue.remove(id)}
                >
                  <X />
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

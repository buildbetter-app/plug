import { useCallback, useState, type ClipboardEvent } from "react";
import { randomId, type PlugClient } from "../api/plugClient";
import type { BlobInfo } from "../api/types";
import { errorText } from "../decisions";

interface Entry {
  id: string;
  file: File;
  progress?: number;
  blob?: BlobInfo;
  error?: string;
  attached?: boolean;
  attaching?: boolean;
  destination?: string;
}

export function useAttachments(client: PlugClient, targetId?: string) {
  const [files, setFiles] = useState<Entry[]>([]);
  function patch(id: string, change: Partial<Entry>) {
    setFiles((prev) => prev.map((f) => (f.id === id ? { ...f, ...change } : f)));
  }
  async function upload(entry: Entry) {
    patch(entry.id, { error: undefined, progress: 0 });
    try {
      patch(entry.id, { blob: await client.upload(entry.file, (progress) => patch(entry.id, { progress })) });
    } catch (err) {
      patch(entry.id, { error: errorText(err) });
    }
  }
  function add(incoming: File[]) {
    if (!targetId) return;
    const batch = incoming.map((file) => ({ file, id: randomId() }));
    setFiles((prev) => [...prev, ...batch]);
    batch.forEach((entry) => void upload(entry));
  }
  async function attachOne(entry: Entry, destination: string) {
    if (!entry.blob) throw new Error("File upload is incomplete");
    patch(entry.id, { attaching: true, destination, error: undefined });
    try {
      await client.attachFile(destination, entry.file, entry.blob, entry.id);
      patch(entry.id, { attached: true, attaching: false });
    } catch (err) {
      patch(entry.id, { error: errorText(err), attaching: false });
      throw new Error("Couldn’t attach " + entry.file.name + ": " + errorText(err));
    }
  }
  async function attach(destination = targetId) {
    const pending = files.filter((f) => !f.attached);
    if (!pending.length) return;
    if (!destination) throw new Error("Choose an attachment target");
    const results = await Promise.allSettled(pending.map((f) => attachOne(f, destination)));
    const failure = results.find((r) => r.status === "rejected");
    if (failure?.status === "rejected") throw new Error(errorText(failure.reason));
  }
  async function retry(id: string) {
    const entry = files.find((f) => f.id === id);
    if (!entry || !entry.error) return;
    if (entry.destination) {
      try {
        await attachOne(entry, entry.destination);
      } catch {
        /* The chip owns the error. */
      }
    } else await upload(entry);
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
    files,
    add,
    paste,
    attach,
    clear,
    names,
    retry,
    ready: files.every((f) => f.blob && !f.attaching),
    deliveryText: (text: string) => [text, names && "Attachments: " + names].filter(Boolean).join("\n"),
    remove: (id: string) => setFiles((prev) => prev.filter((f) => f.id !== id)),
  };
}

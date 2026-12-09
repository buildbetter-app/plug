import { useEffect } from "react";
import { CircleCheck, CircleAlert, X } from "lucide-react";
import { Button } from "./button";

export interface ToastMessage {
  id: number;
  text: string;
  pending?: boolean;
  retry?: () => void;
}

export function Toast({ toast, onDismiss }: {
  toast: ToastMessage;
  onDismiss: (id: number) => void;
}) {
  useEffect(() => {
    if (toast.retry || toast.pending) return;
    const timer = setTimeout(() => onDismiss(toast.id), 4200);
    return () => clearTimeout(timer);
  }, [toast, onDismiss]);
  return (
    <div role="status" className="pointer-events-auto flex max-w-lg animate-toast-in items-center gap-2 rounded-lg border border-border-strong bg-popover px-3.5 py-2.5 text-sm font-medium text-foreground shadow-elevation">
      {toast.retry ? <CircleAlert className="size-4 shrink-0 text-attention" /> : <CircleCheck className="size-4 shrink-0 text-primary" />}
      <span className="min-w-0 break-words">{toast.text}</span>
      {toast.retry && <Button variant="outline" size="xs" onClick={toast.retry}>Retry</Button>}
      <Button variant="ghost" size="icon-sm" aria-label="Dismiss notification" onClick={() => onDismiss(toast.id)}><X /></Button>
    </div>
  );
}

import { useEffect, type CSSProperties } from "react";
import { CircleCheck, CircleAlert, X } from "lucide-react";
import { Button } from "./button";

export interface ToastMessage {
  id: number;
  text: string;
  pending?: boolean;
  retry?: () => void;
}

export function ToastStack({ toasts, barHeight, onDismiss }: {
  toasts: ToastMessage[];
  barHeight: number;
  onDismiss: (id: number) => void;
}) {
  if (!toasts.length) return null;
  return (
    <ol
      aria-label="Notifications"
      style={{ "--bar-height": barHeight + "px" } as CSSProperties}
      className="absolute right-4 bottom-[calc(var(--bar-height)+0.5rem)] z-40 grid max-h-[min(45dvh,360px,calc(100%-var(--bar-height)-1rem))] w-[min(380px,calc(100%-2rem))] grid-cols-1 gap-1 overflow-y-auto overscroll-contain"
    >
      {toasts.map((toast) => <li key={toast.id}><Toast toast={toast} onDismiss={onDismiss} /></li>)}
    </ol>
  );
}

function Toast({ toast, onDismiss }: {
  toast: ToastMessage;
  onDismiss: (id: number) => void;
}) {
  useEffect(() => {
    if (toast.retry || toast.pending) return;
    const timer = setTimeout(() => onDismiss(toast.id), 4200);
    return () => clearTimeout(timer);
  }, [toast, onDismiss]);
  return (
    <div role="status" className="flex min-w-0 animate-toast-in items-center gap-2 rounded-lg border border-border-strong bg-popover px-3.5 py-2.5 text-sm font-medium text-foreground shadow-elevation">
      {toast.retry ? <CircleAlert className="size-4 shrink-0 text-attention" /> : <CircleCheck className="size-4 shrink-0 text-primary" />}
      <span className="min-w-0 flex-1 wrap-anywhere">{toast.text}</span>
      {toast.retry && <Button variant="outline" size="xs" onClick={toast.retry}>Retry</Button>}
      <Button variant="ghost" size="icon-sm" aria-label="Dismiss notification" onClick={() => onDismiss(toast.id)}><X /></Button>
    </div>
  );
}

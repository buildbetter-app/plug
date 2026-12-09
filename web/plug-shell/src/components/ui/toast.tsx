import { useEffect } from "react";
import { CircleCheck, CircleAlert } from "lucide-react";
import { cn } from "../../lib/utils";

export interface ToastMessage {
  id: number;
  text: string;
  tone?: "success" | "error";
}

/** A single transient receipt pinned above the bottom chrome. */
export function Toast({
  toast,
  onDismiss,
  duration = 4200,
  className,
}: {
  toast: ToastMessage | null;
  onDismiss: () => void;
  duration?: number;
  className?: string;
}) {
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(onDismiss, duration);
    return () => clearTimeout(timer);
  }, [toast, onDismiss, duration]);
  return (
    <div
      role="status"
      aria-live="polite"
      className={cn(
        "pointer-events-none fixed inset-x-0 z-[60] flex justify-center px-3",
        className,
      )}
    >
      {toast && (
        <div
          key={toast.id}
          className="pointer-events-auto flex max-w-md animate-toast-in items-center gap-2 rounded-lg border border-border-strong bg-popover px-3.5 py-2.5 text-[14px] font-medium text-foreground shadow-elevation"
        >
          {toast.tone === "error" ? (
            <CircleAlert className="size-4 shrink-0 text-destructive" />
          ) : (
            <CircleCheck className="size-4 shrink-0 text-primary" />
          )}
          <span className="min-w-0 truncate">{toast.text}</span>
        </div>
      )}
    </div>
  );
}

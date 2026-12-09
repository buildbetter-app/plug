import { forwardRef, type InputHTMLAttributes, type SelectHTMLAttributes } from "react";
import { ChevronDown } from "lucide-react";
import { cn } from "../../lib/utils";

/**
 * Inputs are inset (darker than their surface) and use 16px text below the
 * desktop breakpoint so iOS Safari never zooms the page on focus.
 */
export const fieldBase =
  "w-full min-w-0 rounded-md border border-input-border bg-input px-3 text-base text-foreground placeholder:text-faint-foreground transition-[border-color,box-shadow] duration-150 outline-none focus-visible:border-ring/70 focus-visible:ring-[3px] focus-visible:ring-ring/20 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 desk:text-sm aria-[invalid=true]:border-destructive/70";

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  ({ className, type = "text", ...props }, ref) => (
    <input
      ref={ref}
      type={type}
      className={cn(
        fieldBase,
        "h-10 desk:h-9 file:mr-3 file:rounded-sm file:border-0 file:bg-muted file:px-2 file:py-1 file:text-xs file:text-foreground",
        className,
      )}
      {...props}
    />
  ),
);
Input.displayName = "Input";

/** Native select (best on touch devices) styled to match Input. */
export const NativeSelect = forwardRef<
  HTMLSelectElement,
  SelectHTMLAttributes<HTMLSelectElement> & { wrapperClassName?: string }
>(({ className, wrapperClassName, children, ...props }, ref) => (
  <span className={cn("relative inline-flex w-full min-w-0", wrapperClassName)}>
    <select
      ref={ref}
      className={cn(fieldBase, "h-10 appearance-none pr-8 desk:h-9", className)}
      {...props}
    >
      {children}
    </select>
    <ChevronDown
      aria-hidden
      className="pointer-events-none absolute top-1/2 right-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
    />
  </span>
));
NativeSelect.displayName = "NativeSelect";

export function Label({
  className,
  ...props
}: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return (
    <label
      className={cn("grid gap-1.5 text-[13px] font-medium text-subtle-foreground", className)}
      {...props}
    />
  );
}

export function Kbd({ className, ...props }: React.HTMLAttributes<HTMLElement>) {
  return (
    <kbd
      className={cn(
        "inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-[4px] border border-border bg-muted px-1 text-[10.5px] font-medium text-muted-foreground",
        className,
      )}
      {...props}
    />
  );
}

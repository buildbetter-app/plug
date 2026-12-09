import type { HTMLAttributes, ReactNode } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/utils";

const calloutVariants = cva(
  "flex items-start gap-2.5 rounded-lg border px-3 py-2.5 text-[13px] leading-snug [&>svg]:mt-px [&>svg]:size-4 [&>svg]:shrink-0",
  {
    variants: {
      tone: {
        neutral: "border-border bg-muted text-subtle-foreground",
        attention: "border-attention/35 bg-attention/10 text-foreground [&>svg]:text-attention",
        warning: "border-warning/35 bg-warning/8 text-foreground [&>svg]:text-warning",
        danger: "border-destructive/40 bg-destructive/8 text-foreground [&>svg]:text-destructive",
        info: "border-info/30 bg-info/8 text-foreground [&>svg]:text-info",
      },
    },
    defaultVariants: { tone: "neutral" },
  },
);

/** An inline banner for state the reader must notice before acting. */
export function Callout({
  tone,
  icon,
  className,
  children,
  ...props
}: HTMLAttributes<HTMLDivElement> &
  VariantProps<typeof calloutVariants> & { icon?: ReactNode }) {
  return (
    <div className={cn(calloutVariants({ tone }), className)} {...props}>
      {icon}
      <div className="grid min-w-0 flex-1 gap-1">{children}</div>
    </div>
  );
}

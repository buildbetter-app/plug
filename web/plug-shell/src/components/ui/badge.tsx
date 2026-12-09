import type { HTMLAttributes } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../../lib/utils";

export const badgeVariants = cva(
  "inline-flex max-w-full shrink-0 items-center gap-1 whitespace-nowrap rounded-[5px] border font-medium leading-none tabular-nums [&_svg]:size-3 [&_svg]:shrink-0",
  {
    variants: {
      tone: {
        neutral: "border-border bg-muted text-subtle-foreground",
        outline: "border-border-strong bg-transparent text-subtle-foreground",
        primary: "border-primary/30 bg-primary/12 text-primary",
        attention: "border-attention/35 bg-attention/14 text-attention",
        success: "border-success/30 bg-success/10 text-success",
        warning: "border-warning/35 bg-warning/10 text-warning",
        danger: "border-destructive/35 bg-destructive/10 text-destructive",
        info: "border-info/30 bg-info/10 text-info",
        review: "border-state-review/30 bg-state-review/10 text-state-review",
        project: "border-border bg-transparent text-subtle-foreground",
        recommended:
          "border-primary/35 bg-primary/10 text-primary uppercase tracking-[0.06em]",
        stale:
          "border-dashed border-border-strong bg-transparent text-muted-foreground",
        conflict: "border-destructive/50 bg-destructive/15 text-destructive",
      },
      size: {
        sm: "h-[18px] px-1.5 text-[10.5px]",
        default: "h-5 px-1.5 text-[11px]",
        lg: "h-6 px-2 text-xs",
      },
    },
    defaultVariants: { tone: "neutral", size: "default" },
  },
);

export interface BadgeProps
  extends HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, tone, size, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ tone, size }), className)} {...props} />
  );
}

/** A count pill used in navigation (e.g. pending decisions). */
export function CountBadge({
  count,
  tone = "attention",
  className,
  ...props
}: { count: number; tone?: "attention" | "neutral" } & HTMLAttributes<HTMLSpanElement>) {
  return (
    <span
      className={cn(
        "inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-full px-1.5 text-[11px] font-semibold leading-none tabular-nums",
        tone === "attention"
          ? "bg-attention text-attention-foreground"
          : "bg-muted text-subtle-foreground",
        className,
      )}
      {...props}
    >
      {count > 99 ? "99+" : count}
    </span>
  );
}

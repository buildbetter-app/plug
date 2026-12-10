import { useRef, type KeyboardEvent } from "react";
import { Check } from "lucide-react";
import { cn } from "../../lib/utils";
import { Badge } from "./badge";
import { Input } from "./input";

export interface ChoiceItem {
  /** Stable string key for the value. */
  key: string;
  label: string;
  description?: string;
  recommended?: boolean;
}

/** Arrow-key movement across a set of buttons in a group (roving focus). */
function moveFocus(e: KeyboardEvent<HTMLElement>, container: HTMLElement | null) {
  const keys = ["ArrowDown", "ArrowRight", "ArrowUp", "ArrowLeft", "Home", "End"];
  if (!container || !keys.includes(e.key)) return false;
  const items = Array.from(
    container.querySelectorAll<HTMLButtonElement>("[data-choice]:not(:disabled)"),
  );
  const index = items.indexOf(document.activeElement as HTMLButtonElement);
  if (index < 0) return false;
  e.preventDefault();
  const next =
    e.key === "Home"
      ? 0
      : e.key === "End"
        ? items.length - 1
        : (index + (["ArrowDown", "ArrowRight"].includes(e.key) ? 1 : -1) + items.length) %
          items.length;
  items[next]?.focus();
  return true;
}

/**
 * Single-choice option cards. Nothing is selected until the person taps one;
 * "Recommended" is a badge, never a preselection.
 */
export function RadioCardGroup({
  label,
  options,
  value,
  onChange,
  disabled,
  allowOther,
  otherValue,
  onOtherChange,
  otherPlaceholder = "Describe another option…",
  className,
}: {
  label: string;
  options: ChoiceItem[];
  /** The selected key, `"__other__"` for Other…, or undefined. */
  value: string | undefined;
  onChange: (key: string) => void;
  disabled?: boolean;
  allowOther?: boolean;
  otherValue?: string;
  onOtherChange?: (v: string) => void;
  otherPlaceholder?: string;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const all: ChoiceItem[] = allowOther
    ? [...options, { key: OTHER, label: "Other…" }]
    : options;
  const focusKey = value && all.some((o) => o.key === value) ? value : all[0]?.key;
  return (
    <div className={cn("grid gap-2", className)}>
      <div
        ref={ref}
        role="radiogroup"
        aria-label={label}
        className="grid gap-2"
        onKeyDown={(e) => {
          if (moveFocus(e, ref.current)) {
            const key = (document.activeElement as HTMLElement | null)?.dataset.choice;
            if (key) onChange(key);
          }
        }}
      >
        {all.map((o) => {
          const checked = value === o.key;
          return (
            <button
              key={o.key}
              type="button"
              role="radio"
              data-choice={o.key}
              aria-checked={checked}
              tabIndex={o.key === focusKey ? 0 : -1}
              disabled={disabled}
              onClick={() => onChange(o.key)}
              className={cn(
                "group relative flex min-h-[52px] w-full items-start gap-3 rounded-lg border px-3.5 py-3 text-left transition-[background-color,border-color,box-shadow] duration-150 disabled:cursor-not-allowed disabled:opacity-50",
                checked
                  ? "border-primary bg-primary/8 shadow-[0_0_0_1px_var(--primary)]"
                  : "border-border bg-card hover:border-border-strong hover:bg-accent",
              )}
            >
              <span
                aria-hidden
                className={cn(
                  "mt-px flex size-[18px] shrink-0 items-center justify-center rounded-full border transition-colors",
                  checked
                    ? "border-primary bg-primary text-primary-foreground"
                    : "border-border-strong bg-input",
                )}
              >
                {checked && <Check className="size-3" strokeWidth={3} />}
              </span>
              <span className="grid min-w-0 flex-1 gap-0.5">
                <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span
                    className={cn(
                      "text-[15px] leading-snug font-medium desk:text-sm",
                      checked ? "text-foreground" : "text-foreground/90",
                    )}
                  >
                    {o.label}
                  </span>
                  {o.recommended && (
                    <Badge tone="recommended" size="sm">
                      Recommended
                    </Badge>
                  )}
                </span>
                {o.description && (
                  <span className="text-[13px] leading-snug text-muted-foreground">
                    {o.description}
                  </span>
                )}
              </span>
            </button>
          );
        })}
      </div>
      {allowOther && value === OTHER && (
        <Input
          aria-label={label + " (other)"}
          autoFocus
          placeholder={otherPlaceholder}
          value={otherValue ?? ""}
          disabled={disabled}
          onChange={(e) => onOtherChange?.(e.target.value)}
        />
      )}
    </div>
  );
}
export const OTHER = "__other__";

/** Multi-select chips with an explicit check mark on selected items. */
export function MultiChoiceChips({
  label,
  options,
  value,
  onChange,
  disabled,
  className,
}: {
  label: string;
  options: ChoiceItem[];
  value: string[];
  onChange: (keys: string[]) => void;
  disabled?: boolean;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  return (
    <div
      ref={ref}
      role="group"
      aria-label={label}
      className={cn("flex flex-wrap gap-2", className)}
      onKeyDown={(e) => moveFocus(e, ref.current)}
    >
      {options.map((o) => {
        const on = value.includes(o.key);
        return (
          <button
            key={o.key}
            type="button"
            data-choice={o.key}
            aria-pressed={on}
            disabled={disabled}
            title={o.description}
            onClick={() =>
              onChange(on ? value.filter((k) => k !== o.key) : [...value, o.key])
            }
            className={cn(
              "inline-flex min-h-[40px] max-w-full items-center gap-1.5 rounded-full border px-3.5 text-[14px] font-medium transition-[background-color,border-color] duration-150 disabled:opacity-50 desk:min-h-8 desk:text-[13px]",
              on
                ? "border-primary bg-primary/10 text-foreground"
                : "border-border bg-card text-subtle-foreground hover:border-border-strong hover:text-foreground",
            )}
          >
            <span
              aria-hidden
              className={cn(
                "flex size-4 shrink-0 items-center justify-center rounded-[4px] border",
                on ? "border-primary bg-primary text-primary-foreground" : "border-border-strong",
              )}
            >
              {on && <Check className="size-3" strokeWidth={3} />}
            </span>
            <span className="min-w-0 wrap-anywhere">{o.label}</span>
            {o.recommended && (
              <Badge tone="recommended" size="sm" className="ml-0.5">
                Rec
              </Badge>
            )}
          </button>
        );
      })}
    </div>
  );
}

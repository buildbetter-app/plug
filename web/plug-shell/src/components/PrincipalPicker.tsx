import { useContext } from "react";
import * as Menu from "@radix-ui/react-dropdown-menu";
import { Check, ChevronDown } from "lucide-react";
import type { GraphNode } from "../api/types";
import { cn } from "../lib/utils";
import { nameOf, principalFor } from "../model";
import { Workspace } from "../workspace";
import { Avatar } from "./Avatar";
import { Button } from "./ui/button";
import { DropdownMenuContent } from "./ui/dropdown-menu";

export interface PrincipalOption {
  id: string;
  name: string;
  label?: string;
  node?: GraphNode;
  agent?: boolean;
  avatar?: boolean;
}
export function principalOption(node: GraphNode): PrincipalOption {
  return { id: node.id, name: nameOf(node), node };
}
export function PrincipalPicker({
  label,
  accessory,
  value,
  options,
  empty,
  onChange,
  className,
  id,
}: {
  label: string;
  accessory?: React.ReactNode;
  value: string;
  options: PrincipalOption[];
  empty?: string;
  onChange: (id: string) => void;
  className?: string;
  id?: string;
}) {
  const graph = useContext(Workspace)?.graph;
  const selected = options.find((o) => o.id === value);
  const selectedLabel = selected?.label ?? selected?.name ?? empty;
  const portrait = (o: PrincipalOption) => (
    <Avatar node={o.node ?? (graph && principalFor(graph, o.id))} fallback={o.name} identity={o.id} agent={o.agent} decorative />
  );
  return (
    <Menu.Root>
      <Menu.Trigger asChild>
        <Button
          type="button"
          id={id}
          variant="outline"
          aria-label={[label, selectedLabel].filter(Boolean).join(" ")}
          title={selectedLabel}
          className={cn("min-w-0 justify-start font-normal", className)}
        >
          {selected && selected.avatar !== false && (selected.id || selected.node) && portrait(selected)}
          <span className="truncate">{selectedLabel}</span>
          {accessory}
          <ChevronDown className="ml-auto shrink-0 text-muted-foreground" />
        </Button>
      </Menu.Trigger>
      <DropdownMenuContent
        align="start"
        aria-label={label}
        className="max-h-[var(--radix-dropdown-menu-content-available-height)] max-w-[calc(100vw-1rem)] overflow-y-auto"
      >
        <Menu.RadioGroup value={value} onValueChange={onChange}>
          {(empty ? [{ id: "", name: empty }, ...options] : options).map((o) => (
            <Menu.RadioItem
              key={o.id}
              value={o.id}
              textValue={o.label ?? o.name}
              aria-label={o.label ?? o.name}
              className="flex min-h-10 cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-sm outline-none data-[highlighted]:bg-accent desk:min-h-8"
            >
              {o.avatar !== false && (o.id || o.node) && portrait(o)}
              <span className="min-w-0 break-words">{o.label ?? o.name}</span>
              <Menu.ItemIndicator className="ml-auto">
                <Check className="size-4" />
              </Menu.ItemIndicator>
            </Menu.RadioItem>
          ))}
        </Menu.RadioGroup>
      </DropdownMenuContent>
    </Menu.Root>
  );
}

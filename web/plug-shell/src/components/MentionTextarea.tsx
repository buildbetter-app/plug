import {
  useEffect,
  useId,
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type Ref,
  type RefObject,
  type ComponentProps,
} from "react";
import * as Popover from "@radix-ui/react-popover";
import { Hash } from "lucide-react";
import { useWork } from "../workspace";
import { LAZY_NODE_TYPES, nodePages } from "../model";
import { editDraft, insertMention, matchMentions, mentionAt, type Draft } from "../mentions";
import { mentionSettings } from "../shellManifest";
import type { GraphNode } from "../api/types";
import { Avatar } from "./Avatar";
import { Textarea } from "./ui/textarea";

const limit = 8;

export function MentionTextarea({
  draft,
  onDraft,
  input,
  mentionAction,
  ...props
}: Omit<ComponentProps<typeof Textarea>, "ref" | "value" | "onChange"> & {
  draft: Draft;
  onDraft: (next: Draft) => void;
  input: RefObject<HTMLTextAreaElement | null>;
  mentionAction: Ref<() => void>;
}) {
  const { client, graph } = useWork();
  const settings = useMemo(() => mentionSettings(graph.ontology), [graph.ontology]);
  const [caret, setCaret] = useState(-1);
  const [index, setIndex] = useState(0);
  const [dismissed, setDismissed] = useState(false);
  const restoreCaret = useRef<number | null>(null);
  const listId = useId();
  const selectedElement = useRef<HTMLDivElement>(null);
  const token =
    !props.disabled && !dismissed && caret >= 0 && settings.types?.size !== 0
      ? mentionAt(draft, caret)
      : undefined;
  const term = token?.query;
  const local = useMemo(
    () =>
      term === undefined
        ? []
        : matchMentions(
            graph.nodes,
            term,
            settings,
            (type) => !!graph.ontology.node_types[type]?.compose?.some((t) => t.trait === "std.principal"),
          ).slice(0, limit),
    [graph, settings, term],
  );
  const [extra, setExtra] = useState<{ source: typeof local; nodes: GraphNode[]; error?: boolean }>();
  // Comments and threads are intentionally absent from the shell snapshot. Search their
  // authorized pages on demand, stopping once this result list is full or the query changes.
  const searchMore = !client.demo && !!term?.trim() && !local.some((m) => m.node.id === term);
  useEffect(() => {
    if (!searchMore || !term) return;
    let active = true;
    const timer = setTimeout(async () => {
      const nodes: GraphNode[] = [];
      try {
        for (const type of LAZY_NODE_TYPES) {
          if (!graph.ontology.node_types[type] || (settings.types && !settings.types.has(type))) continue;
          for await (const page of nodePages(client, () => active, type, 200)) {
            if (!active) return;
            nodes.push(
              ...matchMentions(page, term, settings, () => false)
                .map((m) => m.node)
                .slice(0, limit - nodes.length),
            );
            if (nodes.length >= limit) break;
          }
          if (nodes.length >= limit) break;
        }
        if (active) setExtra({ source: local, nodes });
      } catch {
        if (active) setExtra({ source: local, nodes, error: true });
      }
    }, 175);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [searchMore, client, term, local, graph.ontology, settings]);
  const remote = searchMore && extra?.source === local ? extra : undefined;
  const options = remote?.nodes.length
    ? matchMentions(
        [...local.map((m) => m.node), ...remote.nodes],
        term ?? "",
        settings,
        (type) => !!graph.ontology.node_types[type]?.compose?.some((t) => t.trait === "std.principal"),
      ).slice(0, limit)
    : local;
  const current = Math.min(index, options.length - 1);
  useEffect(() => {
    selectedElement.current?.scrollIntoView({ block: "nearest" });
  }, [current, term]);
  useLayoutEffect(() => {
    if (restoreCaret.current === null) return;
    input.current?.setSelectionRange(restoreCaret.current, restoreCaret.current);
    restoreCaret.current = null;
  }, [draft, input]);
  useImperativeHandle(mentionAction, () => () => {
    const field = input.current;
    if (!field) return;
    const start = field.selectionStart;
    const prefix = draft.text.slice(0, start);
    const at = prefix && !/[\s([{]$/.test(prefix) ? " @" : "@";
    const end = start + at.length;
    restoreCaret.current = end;
    setCaret(end);
    setIndex(0);
    setDismissed(false);
    field.focus();
    onDraft(editDraft(draft, prefix + at + draft.text.slice(field.selectionEnd), end));
  });
  function choose(at: number) {
    if (!token || !options[at]) return;
    const { node, label } = options[at];
    const inserted = insertMention(draft, token.start, caret, node, label);
    restoreCaret.current = inserted.caret;
    setCaret(inserted.caret);
    setDismissed(true);
    onDraft(inserted.draft);
    input.current?.focus();
  }
  return (
    <Popover.Root
      open={!!token}
      onOpenChange={(open) => {
        if (!open) setDismissed(true);
      }}
    >
      <Popover.Anchor asChild>
        <Textarea
          {...props}
          ref={input}
          value={draft.text}
          aria-autocomplete="list"
          aria-controls={token ? listId : undefined}
          aria-activedescendant={token && current >= 0 ? listId + current : undefined}
          onSelect={(e) =>
            setCaret(
              e.currentTarget.selectionStart === e.currentTarget.selectionEnd
                ? e.currentTarget.selectionEnd
                : -1,
            )
          }
          onChange={(e) => {
            const end = e.currentTarget.selectionEnd;
            setCaret(end);
            setIndex(0);
            setDismissed(false);
            onDraft(editDraft(draft, e.currentTarget.value, end));
          }}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing) return;
            if (token && !e.ctrlKey && !e.metaKey && !e.altKey) {
              if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                setDismissed(true);
                return;
              }
              if (options.length && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
                e.preventDefault();
                setIndex((current + (e.key === "ArrowDown" ? 1 : -1) + options.length) % options.length);
                return;
              }
              if (options.length && e.key === "Enter") {
                e.preventDefault();
                choose(current);
                return;
              }
            }
            props.onKeyDown?.(e);
          }}
        />
      </Popover.Anchor>
      <Popover.Portal>
        <Popover.Content
          side="top"
          align="start"
          sideOffset={6}
          collisionPadding={8}
          onOpenAutoFocus={(e) => e.preventDefault()}
          onCloseAutoFocus={(e) => e.preventDefault()}
          onInteractOutside={(e) => {
            if (e.target === input.current) e.preventDefault();
          }}
          className="z-50 w-80 max-w-[calc(100vw-1rem)] overflow-hidden rounded-lg border border-border bg-popover p-1 shadow-elevation"
        >
          <div
            id={listId}
            role="listbox"
            aria-label="Mention a graph node"
            className="max-h-[min(16rem,var(--radix-popover-content-available-height))] overflow-y-auto overscroll-contain"
          >
            {options.map(({ node, label, principal }, i) => (
              <div
                key={node.id}
                id={listId + i}
                role="option"
                aria-selected={i === current}
                ref={i === current ? selectedElement : undefined}
                title={label + " · " + node.id}
                className="flex min-h-10 cursor-pointer items-center gap-2 rounded px-2 py-1 text-sm hover:bg-accent aria-selected:bg-accent"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => choose(i)}
              >
                {principal ? (
                  <Avatar node={node} decorative />
                ) : (
                  <Hash className="size-4 shrink-0 text-muted-foreground" />
                )}
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{label}</span>
                  <small className="block truncate text-muted-foreground">{node.id}</small>
                </span>
                <small className="max-w-[30%] truncate text-muted-foreground">
                  {graph.ontology.node_types[node.node_type]?.display_name ?? node.node_type}
                </small>
              </div>
            ))}
          </div>
          {!options.length && (
            <p role="status" className="p-2 text-xs text-muted-foreground">
              {searchMore && !remote
                ? "Searching…"
                : remote?.error
                  ? "Search unavailable"
                  : "No matching nodes"}
            </p>
          )}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

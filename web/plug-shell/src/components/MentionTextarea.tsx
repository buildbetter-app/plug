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
import { PlugError } from "../api/plugClient";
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
  const [activeId, setActiveId] = useState<string>();
  const [dismissedAt, setDismissedAt] = useState<number>();
  const [scanTerm, setScanTerm] = useState<string>();
  const restoreCaret = useRef<number | null>(null);
  const listId = useId();
  const selectedElement = useRef<HTMLDivElement>(null);
  const candidate = !props.disabled && caret >= 0 && settings.types?.size !== 0 ? mentionAt(draft, caret) : undefined;
  const token = candidate?.start === dismissedAt ? undefined : candidate;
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
  // Large discussions stay off the typing path. A pasted ID needs a single lookup;
  // a full text search through older discussions starts only on request.
  const lazyTypes = useMemo(() => [...LAZY_NODE_TYPES].filter(type =>
    graph.ontology.node_types[type] && (!settings.types || settings.types.has(type))
  ), [graph.ontology, settings]);
  const canSearch = !client.demo && !!term?.trim() && lazyTypes.length > 0 && !local.some(m => m.node.id === term);
  const scan = canSearch && term === scanTerm;
  const searchMore = canSearch && (scan || !/\s/.test(term!));
  useEffect(() => {
    if (!searchMore || !term) return;
    let active = true;
    const timer = setTimeout(async () => {
      const nodes: GraphNode[] = [];
      try {
        if (!scan) {
          const node = await client.rpc("node.get", { node_id: term });
          if (active) setExtra({ source: local, nodes: lazyTypes.includes(node.node_type) ? [node] : [] });
          return;
        }
        for (const type of lazyTypes) {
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
      } catch (err) {
        const missed = !scan && err instanceof PlugError && ["not_found", "invalid_argument", "forbidden", "invalid_params"].includes(String(err.code));
        if (active) setExtra({ source: local, nodes, error: !missed });
      }
    }, 175);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [searchMore, scan, client, term, local, lazyTypes, settings]);
  const remote = searchMore && extra?.source === local ? extra : undefined;
  const options = remote?.nodes.length
    ? matchMentions(
        [...local.map((m) => m.node), ...remote.nodes],
        term ?? "",
        settings,
        (type) => !!graph.ontology.node_types[type]?.compose?.some((t) => t.trait === "std.principal"),
      ).slice(0, limit)
    : local;
  const current = options.length ? Math.max(0, options.findIndex(m => m.node.id === activeId)) : -1;
  const currentId = options[current]?.node.id;
  useEffect(() => {
    selectedElement.current?.scrollIntoView({ block: "nearest" });
  }, [currentId, term]);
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
    setActiveId(undefined);
    setDismissedAt(undefined);
    setScanTerm(undefined);
    field.focus();
    onDraft(editDraft(draft, prefix + at + draft.text.slice(field.selectionEnd), end));
  });
  function choose(at: number) {
    if (!token || !options[at]) return;
    const { node, label } = options[at];
    const inserted = insertMention(draft, token.start, caret, node, label);
    restoreCaret.current = inserted.caret;
    setCaret(inserted.caret);
    setDismissedAt(token.start);
    onDraft(inserted.draft);
    input.current?.focus();
  }
  return (
    <Popover.Root
      open={!!token}
      onOpenChange={(open) => {
        if (!open) setDismissedAt(candidate?.start);
      }}
    >
      <Popover.Anchor asChild>
        <Textarea
          {...props}
          ref={input}
          value={draft.text}
          aria-autocomplete="list"
          aria-haspopup="listbox"
          aria-controls={token ? listId : undefined}
          aria-activedescendant={token && currentId ? listId + currentId : undefined}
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
            setActiveId(undefined);
            const next = editDraft(draft, e.currentTarget.value, end);
            if (mentionAt(next, end)?.start !== dismissedAt) setDismissedAt(undefined);
            setScanTerm(undefined);
            onDraft(next);
          }}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing) return;
            if (token && !e.ctrlKey && !e.metaKey && !e.altKey) {
              if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                setDismissedAt(token.start);
                return;
              }
              if (options.length && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
                e.preventDefault();
                const next = (current + (e.key === "ArrowDown" ? 1 : -1) + options.length) % options.length;
                setActiveId(options[next].node.id);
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
                id={listId + node.id}
                role="option"
                aria-selected={i === current}
                ref={i === current ? selectedElement : undefined}
                title={label + " · " + node.id}
                className="flex min-h-10 cursor-pointer items-center gap-2 rounded px-2 py-1 text-sm hover:bg-foreground/5 aria-selected:bg-foreground/10"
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
          {options.length > 0 && <span className="sr-only" role="status">{options.length} suggestions. Use the arrow keys to choose.</span>}
          {canSearch && !scan && <button type="button" className="w-full rounded px-2 py-1.5 text-left text-xs underline" onMouseDown={e => e.preventDefault()}
            onClick={() => { setExtra(undefined); setScanTerm(term); input.current?.focus(); }}>Search comments and threads</button>}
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

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  CheckCheck,
  ChevronLeft,
  ChevronRight,
  Hourglass,
  ListChecks,
  ListFilter,
  Lock,
  Search,
  ToggleRight,
  X,
} from "lucide-react";
import {
  decisionItem,
  decisionItems,
  filterDecisions,
  dismissReasons,
  ungatedDecisionTasks,
  inScope,
  isPending,
  priorityFilters,
  projectCounts,
  splitQueue,
  type DecisionItem,
  type PriorityFilter,
} from "../decisions";
import { cn } from "../lib/utils";
import { nameOf, relTime, ticket, projectsFor } from "../model";
import { SEARCH_EVENT, useWork } from "../workspace";
import { Empty, PriorityPill, StateBadge } from "../components/UI";
import { Badge, CountBadge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "../components/ui/collapsible";
import { Input, Kbd } from "../components/ui/input";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "../components/ui/sheet";
import { Segmented } from "../components/ui/tabs";
import { ToastStack, type ToastMessage } from "../components/ui/toast";
import { EditorialRejectionsNotice } from "../plugins/editorialGuard";
import { DismissDecisionDialog } from "./DecisionConfirm";
import SchemaForm from "./SchemaForm";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "../components/ui/dialog";
import DecisionReader from "./DecisionReader";

type Select = (id: string | undefined, opts?: { replace?: boolean }) => void;

const typing = (t: EventTarget | null) =>
  t instanceof HTMLElement &&
  !!t.closest("input,textarea,select,[contenteditable=''],[contenteditable=true]");

function DecisionRow({
  item,
  selected,
  onSelect,
  muted,
}: {
  item: DecisionItem;
  selected: boolean;
  onSelect: () => void;
  muted?: boolean;
}) {
  return (
    <li>
      <button
        type="button"
        data-decision={item.obligation.id}
        aria-current={selected ? "true" : undefined}
        onClick={onSelect}
        className={cn(
          "group flex w-full items-start gap-3 border-l-2 border-transparent px-3 py-2.5 text-left transition-colors hover:bg-accent focus-visible:outline-offset-[-2px]",
          selected && "border-l-primary bg-accent",
          muted && "opacity-75",
        )}
      >
        <PriorityPill priority={item.priority} className="mt-px" />
        <span className="grid min-w-0 flex-1 gap-1">
          <span className="line-clamp-2 text-[14px] leading-snug font-medium text-foreground desk:text-[13.5px]">
            {item.gate && (
              <Badge tone="outline" size="sm" className="mr-1.5 -translate-y-px tracking-[0.06em] uppercase">
                Gate
              </Badge>
            )}
            {item.subject}
          </span>
          <span className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
            {item.project && (
              <span className="max-w-[40%] truncate">{nameOf(item.project)}</span>
            )}
            {item.targetState && <StateBadge state={item.targetState} className="text-xs" />}
            <span
              className="inline-flex items-center gap-1"
              title={item.schema ? "Structured options" : "Approve or veto"}
            >
              {item.schema ? (
                <>
                  <ListChecks className="size-3" />
                  Options
                </>
              ) : (
                <>
                  <ToggleRight className="size-3" />
                  Binary
                </>
              )}
            </span>
            {item.updatedAt > 0 && (
              <span className="ml-auto shrink-0 tabular-nums">{relTime(item.updatedAt)}</span>
            )}
          </span>
        </span>
      </button>
    </li>
  );
}

function Bucket({
  label,
  icon,
  items,
  current,
  select,
  open,
  onOpenChange,
  hint,
  action,
}: {
  label: string;
  icon: React.ReactNode;
  items: DecisionItem[];
  current?: string;
  select: (id: string) => void;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  hint: string;
  action?: React.ReactNode;
}) {
  return (
    <Collapsible open={open} onOpenChange={onOpenChange} className="border-t border-border">
      <div className="flex flex-wrap items-center">
        <CollapsibleTrigger className="min-h-11 min-w-36 flex-1 px-3 text-xs">
          {icon}
          {label}
          <span className="ml-auto text-muted-foreground tabular-nums">{items.length}</span>
        </CollapsibleTrigger>
        {action}
      </div>
      <CollapsibleContent>
        <p className="px-3 pb-2 text-xs text-muted-foreground">{hint}</p>
        <ul aria-label={label}>
          {items.map((item) => (
            <DecisionRow
              key={item.obligation.id}
              item={item}
              muted
              selected={item.obligation.id === current}
              onSelect={() => select(item.obligation.id)}
            />
          ))}
        </ul>
      </CollapsibleContent>
    </Collapsible>
  );
}

/**
 * Decisions: the honest queue of what needs the human, plus the reader.
 * Desktop is master-detail; mobile is one decision per screen.
 */
export default function Decisions({
  selectedId,
  onSelect,
}: {
  selectedId?: string;
  onSelect?: Select;
}) {
  const work = useWork();
  const { graph, session, project, milestone } = work;
  const desktop = work.desktop ?? true;
  const [internal, setInternal] = useState<string>();
  const current = onSelect ? selectedId : internal;
  const select: Select = useCallback(
    (id, opts) => (onSelect ? onSelect(id, opts) : setInternal(id)),
    [onSelect],
  );

  const [query, setQuery] = useState("");
  const [projectFilter, setProjectFilter] = useState("");
  const [priority, setPriority] = useState<PriorityFilter>("all");
  const [recorded, setRecorded] = useState<ReadonlyMap<string, number>>(() => new Map());
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [barHeight, setBarHeight] = useState(0);
  const measureBar = useCallback((bar: HTMLDivElement | null) => {
    if (!bar) return;
    const measure = () => setBarHeight(bar.offsetHeight);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(bar);
    return () => observer.disconnect();
  }, []);
  const nextToastId = useRef(0);
  const [listOpen, setListOpen] = useState(false);
  const [closedOpen, setClosedOpen] = useState(false);
  const [proceedingOpen, setProceedingOpen] = useState(false);
  const [gate, setGate] = useState<ReturnType<typeof ungatedDecisionTasks>[number]>();
  const [batch, setBatch] = useState<DecisionItem[]>();
  const [waitingOpen, setWaitingOpen] = useState(false);
  const search = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const readerPane = useRef<HTMLElement>(null);
  const scrollAfterVote = useRef<string | undefined>(undefined);

  const items = useMemo(() => decisionItems(graph, session).map((item) =>
    recorded.get(item.obligation.id) === Number(item.obligation.fields.epoch)
      ? { ...item, voted: true }
      : item
  ), [graph, session, recorded]);
  const split = useMemo(
    () =>
      splitQueue(
        items.filter((i) => inScope(graph, i, project, milestone)),
      ),
    [items, graph, project, milestone],
  );
  const proceeding = useMemo(() => ungatedDecisionTasks(graph).filter(row => inScope(graph, row, project, milestone)),
    [graph, project, milestone]);
  const proceedingVisible = proceeding.filter(({ target }) =>
    (!projectFilter || (projectsFor(graph, target)[0]?.id ?? "__none__") === projectFilter) &&
    (nameOf(target) + " " + ticket(target)).toLowerCase().includes(query.trim().toLowerCase()));
  const counts = useMemo(() => projectCounts(split.needsYou), [split]);
  const visible = useMemo(
    () => filterDecisions(split.needsYou, { query, project: projectFilter, priority }),
    [split, query, projectFilter, priority],
  );
  const closed = useMemo(
    () => filterDecisions(split.closed, { query, project: projectFilter }),
    [split, query, projectFilter],
  );
  const waiting = useMemo(
    () => filterDecisions(split.waiting, { query, project: projectFilter }),
    [split, query, projectFilter],
  );
  const filtered = !!(query.trim() || projectFilter || priority !== "all");

  // Resolve the selected decision, even if it has left the actionable queue.
  const selected: DecisionItem | undefined = useMemo(() => {
    if (!current) return undefined;
    const found = items.find((i) => i.obligation.id === current);
    if (found) return found;
    const node = graph.byId.get(current);
    return node?.node_type === "_obligation"
      ? decisionItem(graph, node, session)
      : undefined;
  }, [current, items, graph, session]);

  // Land on the most urgent decision when nothing (valid) is selected, and
  // follow scope / filter changes that hide the selected pending decision.
  useEffect(() => {
    if (selected) {
      const id = selected.obligation.id;
      const has = (list: DecisionItem[]) => list.some((i) => i.obligation.id === id);
      const scoped = !!(project || milestone);
      const outOfScope =
        scoped &&
        isPending(selected.obligation) &&
        !has(split.needsYou) &&
        !has(split.closed) &&
        !has(split.waiting);
      const filteredOut = has(split.needsYou) && !has(visible) && visible.length > 0;
      if (!outOfScope && !filteredOut) return;
    }
    const first = visible[0] ?? split.needsYou[0];
    if (first) select(first.obligation.id, { replace: true });
    else if (current) select(undefined, { replace: true });
  }, [selected, visible, split, current, select, project, milestone]);

  const navList = useMemo(
    () => [...visible, ...(closedOpen ? closed : []), ...(waitingOpen ? waiting : [])],
    [visible, closed, waiting, closedOpen, waitingOpen],
  );
  const index = selected ? visible.findIndex((i) => i.obligation.id === selected.obligation.id) : -1;
  const navIndex = selected ? navList.findIndex((i) => i.obligation.id === selected.obligation.id) : -1;
  const step = useCallback(
    (delta: number) => {
      if (!navList.length) return;
      const next =
        navIndex < 0
          ? navList[0]
          : navList[Math.max(0, Math.min(navList.length - 1, navIndex + delta))];
      if (next) select(next.obligation.id, { replace: true });
    },
    [navList, navIndex, select],
  );

  // Auto-advance after a vote lands, using the latest queue.
  const notice = useCallback((text: string) => {
    const id = ++nextToastId.current;
    setToasts(prev => [{ id, text }, ...prev]);
  }, []);
  const latest = useRef({ visible, select, current });
  latest.current = { visible, select, current };
  const onRecorded = useCallback((id: string, epoch: number, label: string) => {
    setRecorded((prev) => new Map(prev).set(id, epoch));
    notice("Recorded: " + label);
    const { visible: list, select: go, current: reading } = latest.current;
    if (reading !== id) return;
    const at = list.findIndex((i) => i.obligation.id === id);
    const next = at >= 0 ? (list[at + 1] ?? list[at - 1]) : list[0];
    scrollAfterVote.current = next?.obligation.id;
    go(next?.obligation.id, { replace: true });
  }, [notice]);
  useLayoutEffect(() => {
    const destination = scrollAfterVote.current;
    scrollAfterVote.current = undefined;
    const pane = readerPane.current;
    if (!destination || destination !== current || !pane || pane.scrollTop === 0) return;
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    pane.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" });
  }, [current]);

  const dismissToast = useCallback((id: number) => setToasts((prev) => prev.filter((t) => t.id !== id)), []);

  // Keyboard: j/k to move, / to search (never while typing or in a dialog).
  useEffect(() => {
    if (!desktop) return;
    const handle = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || typing(e.target)) return;
      if (document.querySelector("[role=dialog],[role=menu]")) return;
      if (e.key === "/") {
        e.preventDefault();
        search.current?.focus();
      } else if (e.key === "j" || e.key === "k") {
        e.preventDefault();
        step(e.key === "j" ? 1 : -1);
      }
    };
    window.addEventListener("keydown", handle);
    return () => window.removeEventListener("keydown", handle);
  }, [desktop, step]);
  useEffect(() => {
    const open = () => {
      if (desktop) search.current?.focus();
      else setListOpen(true);
    };
    window.addEventListener(SEARCH_EVENT, open);
    return () => window.removeEventListener(SEARCH_EVENT, open);
  }, [desktop]);
  // Keep the selected row in view as j/k moves.
  useEffect(() => {
    if (!current) return;
    const sel =
      typeof CSS !== "undefined" && CSS.escape
        ? CSS.escape(current)
        : current.replace(/["\\]/g, "\\$&");
    listRef.current
      ?.querySelector(`[data-decision="${sel}"]`)
      ?.scrollIntoView?.({ block: "nearest" });
  }, [current]);

  const choose = (id: string) => {
    select(id, { replace: true });
    setListOpen(false);
  };

  const filters = (
    <div className="grid gap-2.5">
      <label className="relative block">
        <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input
          ref={search}
          type="search"
          aria-label="Search decisions"
          placeholder="Search decisions"
          className="pr-9 pl-9"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        {desktop && !query && <Kbd className="absolute top-1/2 right-2.5 -translate-y-1/2">/</Kbd>}
        {query && (
          <button
            type="button"
            aria-label="Clear search"
            onClick={() => setQuery("")}
            className="absolute top-1/2 right-1.5 inline-flex size-7 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground hover:text-foreground"
          >
            <X className="size-3.5" />
          </button>
        )}
      </label>
      <Segmented
        label="Priority filter"
        className="w-full [&>button]:flex-1"
        value={priority}
        onValueChange={setPriority}
        options={priorityFilters}
      />
      {counts.length > 1 && (
        <div
          role="group"
          aria-label="Project filter"
          className="-mx-0.5 flex gap-1.5 overflow-x-auto px-0.5 pb-0.5 [scrollbar-width:none]"
        >
          {[{ id: "", project: undefined, count: split.needsYou.length }, ...counts].map((c) => {
            const on = projectFilter === c.id;
            const name = c.id === "" ? "All projects" : c.project ? nameOf(c.project) : "No project";
            return (
              <button
                key={c.id || "__all"}
                type="button"
                aria-pressed={on}
                onClick={() => setProjectFilter(on && c.id ? "" : c.id)}
                className={cn(
                  "inline-flex h-8 shrink-0 items-center gap-1.5 rounded-full border px-3 text-[13px] font-medium whitespace-nowrap transition-colors desk:h-7 desk:text-xs",
                  on
                    ? "border-primary/60 bg-primary/10 text-foreground"
                    : "border-border text-muted-foreground hover:border-border-strong hover:text-foreground",
                )}
              >
                {name}
                <span className="tabular-nums opacity-70">{c.count}</span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );

  const eligible = closed.filter(i => dismissReasons(i).length > 0);
  const bulkItems = eligible.slice(0, 50);
  const dialogs = <>
    {batch && <DismissDecisionDialog items={batch} batch onClose={() => setBatch(undefined)} />}
    {gate && <Dialog open onOpenChange={o => { if (!o) setGate(undefined); }}>
      <DialogContent><DialogHeader><DialogTitle>Open decision gate</DialogTitle>
        <DialogDescription>{ticket(gate.target)} · {nameOf(gate.target)}</DialogDescription></DialogHeader>
        <DialogBody><SchemaForm node={gate.target} type={gate.target.node_type} gatePolicy={gate.policyKey} done={() => setGate(undefined)} /></DialogBody>
      </DialogContent>
    </Dialog>}
  </>;
  function expandLane(lane: "proceeding" | "closed") {
    setQuery("");
    setProjectFilter("");
    if (lane === "closed") setClosedOpen(true);
    else setProceedingOpen(true);
    if (!desktop) setListOpen(true);
  }
  const queue = (
    <div ref={listRef}>
      <div className="flex items-center gap-2 px-3 pt-3 pb-1.5">
        <span className="text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
          Needs you
        </span>
        <CountBadge count={split.needsYou.length} tone={split.needsYou.length ? "attention" : "neutral"} />
        {filtered && (
          <span className="ml-auto text-xs text-muted-foreground tabular-nums">
            {visible.length} shown
          </span>
        )}
      </div>
      {visible.length > 0 ? (
        <ul aria-label="Needs you">
          {visible.map((item) => (
            <DecisionRow
              key={item.obligation.id}
              item={item}
              selected={item.obligation.id === current}
              onSelect={() => choose(item.obligation.id)}
            />
          ))}
        </ul>
      ) : split.needsYou.length ? (
        <Empty className="py-8">
          No decisions match these filters.
          <Button
            variant="link"
            size="sm"
            onClick={() => {
              setQuery("");
              setProjectFilter("");
              setPriority("all");
            }}
          >
            Clear filters
          </Button>
        </Empty>
      ) : (
        <Empty className="py-8">Nothing needs your decision.</Empty>
      )}
      <Collapsible open={proceedingOpen} onOpenChange={setProceedingOpen} className="border-t border-border">
        <CollapsibleTrigger className="min-h-11 px-3 text-xs">
          Proceeding without a decision <Badge tone={proceeding.length ? "warning" : "neutral"}>{proceedingVisible.length}</Badge>
        </CollapsibleTrigger>
        <CollapsibleContent><ul className="grid gap-2 px-3 pb-3" aria-label="Proceeding without a decision">{proceedingVisible.map(row =>
          <li key={row.target.id} className="grid gap-1 rounded-md border border-border p-2">
            <span className="text-sm">{ticket(row.target)} · {nameOf(row.target)}</span>
            <div className="flex flex-wrap gap-2">
              <Button size="xs" variant="outline" onClick={() => setGate(row)}>Open decision gate</Button>
              <Button size="xs" variant="ghost" onClick={() => void work.run(() => work.client.command("std.state_machine", "transition",
                { node_id: row.target.id, action: "cancel" }))}>Cancel task</Button>
            </div>
          </li>)}</ul></CollapsibleContent>
      </Collapsible>
      <Bucket
        label="Closed without your decision"
        icon={<Lock className="size-3.5 text-muted-foreground" />}
        items={closed}
        current={current}
        select={choose}
        open={closedOpen}
        onOpenChange={setClosedOpen}
        hint="The work is done or cancelled. These decisions are still pending."
        action={bulkItems.length > 0 && (
          <Button size="xs" variant="outline" className="m-1.5" onClick={() => setBatch(bulkItems)}>
            {eligible.length > 50 ? "Dismiss next" : bulkItems.length === closed.length ? "Dismiss all" : "Dismiss eligible"} ({bulkItems.length})…
          </Button>
        )}
      />
      <Bucket
        label="Waiting on others"
        icon={<Hourglass className="size-3.5 text-muted-foreground" />}
        items={waiting}
        current={current}
        select={choose}
        open={waitingOpen}
        onOpenChange={setWaitingOpen}
        hint="You already voted at this epoch, or the target is unavailable."
      />
    </div>
  );

  const reader = selected ? (
    <DecisionReader
      key={selected.obligation.id}
      item={selected}
      layout={desktop ? "split" : "focus"}
      barRef={measureBar}
      onRecorded={onRecorded}
      onNotice={notice}
      onSkip={navList.length > 1 || navIndex < 0 ? () => step(1) : undefined}
    />
  ) : (
    <div className="flex h-full flex-col items-center justify-center gap-3 px-6 py-16 text-center">
      <span className="inline-flex size-11 items-center justify-center rounded-full bg-primary/10 text-primary">
        <CheckCheck className="size-5" />
      </span>
      <h2 className="text-[17px] font-semibold tracking-[-0.01em]">{proceeding.length || split.closed.length ? "Nothing needs your decision" : "You're all caught up"}</h2>
      <p className="max-w-xs text-[13px] text-muted-foreground">
        No decision is waiting on you
        {project || milestone ? " in this scope" : ""}.
      </p>
      {proceeding.length > 0 && <Button variant="link" onClick={() => expandLane("proceeding")}>View {proceeding.length} proceeding without a decision</Button>}
      {split.closed.length > 0 && <Button variant="link" onClick={() => expandLane("closed")}>View {split.closed.length} closed without your decision</Button>}
    </div>
  );

  const toastEl = <ToastStack toasts={toasts} barHeight={selected ? barHeight : 0} onDismiss={dismissToast} />;
  const readerSection = (
    <section
      ref={readerPane}
      aria-label="Decision"
      className={cn("min-h-0 min-w-0 flex-1 overflow-y-auto", !desktop && "overscroll-contain")}
    >
      {reader}
    </section>
  );

  if (desktop)
    return (
      <div className="relative flex h-full min-h-0">
        <aside aria-label="Decision queue" className="flex w-[clamp(238px,calc(100vw_-_662px),380px)] shrink-0 flex-col border-r border-border">
          <EditorialRejectionsNotice />
          <div className="border-b border-border p-3">{filters}</div>
          <div className="min-h-0 flex-1 overflow-y-auto">{queue}</div>
        </aside>
        {readerSection}
        {dialogs}
        {toastEl}
      </div>
    );

  const position = index >= 0 ? `${index + 1} of ${visible.length}` : selected?.terminal ? "Closed" : `${visible.length} pending`;
  return (
    <div className="relative flex h-full min-h-0 flex-col">
      <EditorialRejectionsNotice />
      <div className="flex h-12 shrink-0 items-center gap-2 border-b border-border px-2">
        <Button variant="outline" size="sm" className="h-9" onClick={() => setListOpen(true)}>
          <ListFilter />
          List
          {filtered && <span className="size-1.5 rounded-full bg-primary" aria-label="Filters active" />}
        </Button>
        <span className="text-[13px] font-medium text-subtle-foreground tabular-nums" aria-live="polite">
          {position}
        </span>
        <span className="flex-1" />
        <Button
          variant="ghost"
          size="icon-touch"
          aria-label="Previous decision"
          disabled={navIndex <= 0}
          onClick={() => step(-1)}
        >
          <ChevronLeft />
        </Button>
        <Button
          variant="ghost"
          size="icon-touch"
          aria-label="Next decision"
          disabled={navIndex < 0 ? !navList.length : navIndex >= navList.length - 1}
          onClick={() => step(1)}
        >
          <ChevronRight />
        </Button>
      </div>
      {readerSection}
      <Sheet open={listOpen} onOpenChange={setListOpen}>
        <SheetContent side="bottom" className="h-[88dvh]" aria-describedby="decisions-sheet-desc">
          <SheetHeader>
            <SheetTitle>Decisions</SheetTitle>
            <SheetDescription id="decisions-sheet-desc">
              {split.needsYou.length} need you
              {split.closed.length ? ` · ${split.closed.length} closed without your decision` : ""}
            </SheetDescription>
          </SheetHeader>
          <div className="shrink-0 px-4 pb-3">{filters}</div>
          <SheetBody className="px-0">{queue}</SheetBody>
        </SheetContent>
      </Sheet>
      {dialogs}
      {toastEl}
    </div>
  );
}

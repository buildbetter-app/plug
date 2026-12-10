import { Avatar } from "../components/Avatar";
import { useEffect, useRef, useState } from "react";
import type { CommittedEntry, GraphNode } from "../api/types";
import type { Graph } from "../model";
import { activityDetail, ActivityUnavailable, type ActivityClient, type ActivityQuery } from "./api";
import { readWindow, joinEntries, visibleChanges, type FeedWindow, type LabeledEntry } from "./feed";
import { describeActivityChange } from "./labels";

function RevisionDiff({ client, rev }: { client: ActivityClient; rev: number }) {
  const [entry, setEntry] = useState<CommittedEntry>();
  const [error, setError] = useState(""), [retry, setRetry] = useState(0);
  useEffect(() => {
    let live = true;
    setError("");
    activityDetail(client, rev).then(e => { if (live) setEntry(e); })
      .catch(e => { if (live) setError(String(e.message ?? e)); });
    return () => { live = false; };
  }, [client, rev, retry]);
  if (error) return <div role="status">{error} <button type="button" onClick={() => setRetry(retry + 1)}>Retry details</button></div>;
  if (!entry) return <p role="status">Loading revision details…</p>;
  const diffs = [
    ...entry.node_diffs.map(d => ({ label: d.node_id, before: d.before, after: d.after })),
    ...entry.edge_diffs.map(d => {
      const edge = d.after ?? d.before;
      return { label: edge ? [edge.from, edge.kind, edge.to.value].join(" · ") : "", before: d.before, after: d.after };
    }),
  ];
  return <div className="activity-diff" aria-label={"Details of revision " + rev}>
    {diffs.filter(d => d.before || d.after).map((d, i) => <div key={i}>
      <strong>{d.label}</strong><div className="activity-images">{(["before", "after"] as const).map(side =>
        <div key={side}><small>{side === "before" ? "Before" : "After"}</small><pre>{d[side] === null ? "No visible value" : JSON.stringify(d[side], null, 2)}</pre></div>)}</div>
    </div>)}
  </div>;
}

function RevisionRow({ client, graph, entry, quiet, actor, onInspectNode }: {
  client: ActivityClient; graph: Graph; entry: LabeledEntry; quiet: boolean; actor: string;
  onInspectNode: (node: GraphNode) => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const changes = visibleChanges(entry, quiet);
  if (!changes.length && entry.changes.length > 0 && !entry.changes_truncated) return null;
  const ids = [...new Set(changes.flatMap(c => "node_id" in c ? [c.node_id] :
    c.to.kind === "local" ? [c.from, c.to.value] : [c.from]))];
  return <li className="activity-row">
    <button type="button" className="activity-event" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
      <span className="activity-byline"><Avatar node={graph.byId.get(entry.actor_id.replace(/^node:/, ""))} fallback={actor} size="xs" decorative /><strong>{actor}</strong><time dateTime={new Date(entry.timestamp_ms).toISOString()}>
        {new Date(entry.timestamp_ms).toLocaleString()}</time><span>Rev {entry.rev}</span></span>
      {changes.map((c, i) => <span className="activity-summary" key={i} data-quiet={describeActivityChange(c, entry.ontology).quiet}>
        {describeActivityChange(c, entry.ontology).summary}
      </span>)}
      {entry.changes_truncated > 0 && <span>{entry.changes_truncated} additional changes · Expand for details</span>}
      {!entry.changes.length && !entry.changes_truncated && <span>System checkpoint</span>}
    </button>
    {!!ids.length && <div className="activity-targets">{ids.map(id => {
      const node = graph.byId.get(id);
      return node ? <button type="button" key={id} onClick={() => onInspectNode(node)}>{id}</button> : <span key={id}>{id}</span>;
    })}</div>}
    {expanded && <RevisionDiff client={client} rev={entry.rev} />}
  </li>;
}

export function ActivityRows({ client, graph, query, quiet, headRev, onInspectNode, onRange, actorLabel }: {
  client: ActivityClient; graph: Graph; query: ActivityQuery; quiet: boolean; headRev?: number;
  onInspectNode: (node: GraphNode) => void; onRange: (entries: LabeledEntry[]) => void;
  actorLabel: (actor: string) => string;
}) {
  const [feed, setFeed] = useState<FeedWindow>(), [pending, setPending] = useState<FeedWindow>();
  const [error, setError] = useState<Error>(), [busy, setBusy] = useState(false), [retry, setRetry] = useState(0);
  const request = useRef(0), fetching = useRef(false), scroller = useRef<HTMLDivElement>(null);
  const [newError, setNewError] = useState("");
  // The parent keys this component on the wire filters, so a request can never append to another search.
  useEffect(() => {
    const generation = ++request.current;
    const live = () => request.current === generation;
    fetching.current = true;
    setBusy(true); setError(undefined); setNewError(""); setPending(undefined);
    readWindow(client, query, undefined, live).then(value => {
      if (live()) setFeed(value);
    }).catch(e => { if (live()) setError(e); })
      .finally(() => { if (live()) { fetching.current = false; setBusy(false); } });
    return () => { ++request.current; };
  }, [client, query, retry]);

  useEffect(() => { onRange(feed?.entries ?? []); }, [feed?.entries, onRange]);
  const baseline = feed?.head, incarnation = feed?.incarnation;
  useEffect(() => {
    if (headRev === undefined || baseline === undefined || headRev <= baseline) return;
    let live = true;
    readWindow(client, query, headRev + 1, () => live, baseline, incarnation).then(fresh => {
      if (!live) return;
      setNewError("");
      // Bind to the requested high-water even if another commit arrived during the scan.
      fresh.head = headRev;
      if ((scroller.current?.scrollTop ?? 0) > 0) {
        setPending(fresh);
      } else {
        setFeed(old => old && mergeNew(fresh, old));
        setPending(undefined);
      }
    }).catch(e => { if (live) setNewError(String(e.message ?? e)); });
    return () => { live = false; };
  }, [client, query, headRev, baseline, incarnation, retry]);

  async function older() {
    if (!feed || feed.cursor === null || fetching.current) return;
    fetching.current = true;
    setBusy(true); setError(undefined);
    const generation = request.current, live = () => request.current === generation;
    try {
      const before = feed.cursor;
      const page = await readWindow(client, query, before, live, 0, feed.incarnation);
      if (live()) setFeed(old => old && old.cursor === before
        ? { ...old, entries: joinEntries(old.entries, page.entries), cursor: page.cursor } : old);
    } catch (err) {
      if (live()) setError(err as Error);
    } finally {
      if (live()) { fetching.current = false; setBusy(false); }
    }
  }

  const newCount = pending?.entries.filter(e => visibleChanges(e, quiet).length || e.changes_truncated || !e.changes.length).length ?? 0;
  const incomplete = !!(pending?.cursor && baseline !== undefined && pending.cursor > baseline + 1);
  const visible = feed?.entries.filter(e => visibleChanges(e, quiet).length || e.changes_truncated || !e.changes.length);
  return <div className="activity-stream">
    {pending && (newCount > 0 || incomplete) && <button type="button" className="activity-banner" onClick={() => {
      setFeed(old => old && mergeNew(pending, old));
      setPending(undefined);
      if (scroller.current) scroller.current.scrollTop = 0;
    }}>{newCount ? newCount + (incomplete ? "+" : "") + (newCount === 1 && !incomplete ? " new update" : " new updates") : "Check newer revisions"} · Jump to top</button>}
    {newError && <p role="alert">{newError} <button type="button" onClick={() => setRetry(retry + 1)}>Refresh activity</button></p>}
    <div ref={scroller} className="activity-scroll" aria-label="Activity revisions" role="region" tabIndex={0}
      onScroll={e => {
        const el = e.currentTarget;
        if (!error && el.scrollTop > 0 && el.scrollHeight - el.clientHeight - el.scrollTop < 48) void older();
      }}>
      {error && <p role={error instanceof ActivityUnavailable ? "status" : "alert"}>{error.message} {!(error instanceof ActivityUnavailable) &&
        <button type="button" onClick={() => feed?.cursor != null ? void older() : setRetry(retry + 1)}>Retry</button>}</p>}
      {visible && visible.length > 0 && <ol className="activity-rows">{visible.map(entry =>
        <RevisionRow key={entry.rev} {...{ client, graph, entry, quiet, onInspectNode }} actor={actorLabel(entry.actor_id)} />)}</ol>}
      {visible && !visible.length && !error && <p>No matching updates {feed?.cursor == null ? "in this history." : "in the loaded range."}</p>}
      {busy && <p role="status">Loading activity…</p>}
      {feed?.cursor != null && <button type="button" disabled={busy} onClick={() => void older()}>Search older</button>}
    </div>
  </div>;
}

// A burst can exceed one page. Keep its continuation rather than splicing across an unscanned gap.
function mergeNew(fresh: FeedWindow, old: FeedWindow): FeedWindow {
  if (fresh.cursor !== null && fresh.cursor > old.head + 1) return fresh;
  return { ...old, head: fresh.head, entries: joinEntries(fresh.entries, old.entries) };
}

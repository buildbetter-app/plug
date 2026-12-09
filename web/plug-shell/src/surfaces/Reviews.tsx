import { useState } from "react";
import {
  ArrowDown,
  Fingerprint,
  Flag,
  GitCommitHorizontal,
  GitPullRequest,
  Hand,
} from "lucide-react";
import type { Fields, GraphNode, Ontology, Plan } from "../api/types";
import { randomId } from "../api/plugClient";
import { isPending } from "../decisions";
import { field, humanize, nameOf, related, ticket } from "../model";
import { useWork } from "../workspace";
import { Empty, SectionLabel, Ticket } from "../components/UI";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Label } from "../components/ui/input";
import { Textarea } from "../components/ui/textarea";

export function Timeline() {
  const { graph, inspect, openDecision } = useWork();
  const cards = graph.nodes.filter((n) => n.node_type === "release"),
    milestones = graph.nodes.filter((n) => n.node_type === "milestone");
  function release(n: GraphNode) {
    const source = related(graph, n, "promoted_from")[0],
      tasks = related(graph, n, "shipped_in", "in"),
      gate = graph.nodes.find(
        (o) =>
          o.node_type === "_obligation" &&
          field(o, "target_node_id") === n.id &&
          field(o, "policy_key") === "prod_release_go",
      );
    const production = field(n, "environment") === "production";
    return (
      <article
        className="grid gap-2.5 rounded-lg border border-border bg-card p-4"
        key={n.id}
      >
        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
            <GitPullRequest className="size-3.5" />
            {field(n, "environment")}
          </span>
          <Badge tone={production ? "primary" : "neutral"} className="ml-auto">
            {field(n, "state")}
          </Badge>
        </div>
        <button
          type="button"
          className="text-left text-[17px] font-semibold tracking-[-0.01em] hover:underline hover:underline-offset-2"
          onClick={() => inspect(n)}
        >
          {nameOf(n)}
        </button>
        <code
          className="inline-flex w-fit items-center gap-1.5 font-mono text-xs text-muted-foreground"
          title={field(n, "git_sha")}
        >
          <GitCommitHorizontal className="size-3.5" />
          {field(n, "git_sha").slice(0, 12)}
        </code>
        {source && (
          <p className="text-[13px] text-muted-foreground">
            <span>Promoted from</span>{" "}
            <Button variant="link" size="sm" className="h-auto" onClick={() => inspect(source)}>
              {nameOf(source)}
            </Button>
          </p>
        )}
        {tasks.length > 0 && (
          <ul className="grid gap-1">
            {tasks.map((t) => (
              <li key={t.id}>
                <button
                  type="button"
                  className="w-full truncate rounded-md px-2 py-1.5 text-left text-[13px] text-subtle-foreground hover:bg-accent"
                  onClick={() => inspect(t)}
                >
                  {ticket(t)} · {nameOf(t)}
                </button>
              </li>
            ))}
          </ul>
        )}
        {gate && (
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={isPending(gate) ? "attention" : "success"}>
              {field(gate, "policy_key")} · {field(gate, "status")}
            </Badge>
            {isPending(gate) && openDecision && (
              <Button variant="link" size="sm" className="h-auto" onClick={() => openDecision(gate.id)}>
                <Hand className="size-3.5" />
                Decide
              </Button>
            )}
          </div>
        )}
      </article>
    );
  }
  const ordered = [...cards].sort(
    (a, b) =>
      Number(field(a, "environment") === "production") -
        Number(field(b, "environment") === "production") ||
      (a.created_at_ms ?? 0) - (b.created_at_ms ?? 0),
  );
  return (
    <div className="mx-auto grid w-full max-w-[1100px] gap-8 px-4 py-5 desk:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] desk:px-8 desk:py-7">
      <section className="grid content-start gap-3">
        <SectionLabel>Release promotions</SectionLabel>
        {ordered.map((n) => (
          <div className="grid justify-items-center gap-2" key={n.id}>
            {related(graph, n, "promoted_from").length > 0 && (
              <ArrowDown className="size-4 text-faint-foreground" />
            )}
            <div className="w-full">{release(n)}</div>
          </div>
        ))}
        {!ordered.length && <Empty>No releases yet</Empty>}
      </section>
      <section className="grid content-start gap-3">
        <SectionLabel>Milestones</SectionLabel>
        <ul className="grid gap-1.5">
          {[...milestones]
            .sort(
              (a, b) =>
                Number(a.fields.due_at_ms ?? Infinity) - Number(b.fields.due_at_ms ?? Infinity),
            )
            .map((n) => (
              <li key={n.id}>
                <button
                  type="button"
                  className="flex min-h-12 w-full items-center gap-3 rounded-lg border border-border bg-card px-3.5 text-left transition-colors hover:border-border-strong"
                  onClick={() => inspect(n)}
                >
                  <Flag className="size-4 shrink-0 text-muted-foreground" />
                  <strong className="min-w-0 flex-1 truncate text-[14px] font-medium">{nameOf(n)}</strong>
                  <small className="shrink-0 text-xs text-muted-foreground">
                    {humanize(field(n, "state"))} ·{" "}
                    {n.fields.due_at_ms
                      ? new Date(Number(n.fields.due_at_ms)).toLocaleDateString()
                      : "No due date"}
                  </small>
                </button>
              </li>
            ))}
        </ul>
        {!milestones.length && <Empty>No milestones yet</Empty>}
      </section>
    </div>
  );
}
export function ontologyDiff(
  before: unknown,
  after: unknown,
  path = "",
): string[] {
  if (Object.is(before, after)) return [];
  const object = (v: unknown): v is Fields =>
    !!v && typeof v === "object" && !Array.isArray(v);
  if (object(before) && object(after))
    return [...new Set([...Object.keys(before), ...Object.keys(after)])]
      .sort()
      .flatMap((k) =>
        ontologyDiff(
          before[k],
          after[k],
          path + "/" + k.replaceAll("~", "~0").replaceAll("/", "~1"),
        ),
      );
  if (JSON.stringify(before) === JSON.stringify(after)) return [];
  return [
    (before === undefined ? "+ " : after === undefined ? "− " : "~ ") +
      path +
      "  " +
      (before === undefined ? "" : JSON.stringify(before)) +
      (before !== undefined && after !== undefined ? " → " : "") +
      (after === undefined ? "" : JSON.stringify(after)),
  ];
}
export function RailPlanReview() {
  const { client, graph, run, stepUp } = useWork(),
    [candidate, setCandidate] = useState(() => JSON.stringify(graph.ontology, null, 2)),
    [review, setReview] = useState<{
      plan: Plan;
      base: Ontology;
      source: string;
    } | null>(null),
    [busy, setBusy] = useState(false);
  const plan = review?.source === candidate ? review.plan : null;
  return (
    <div className="mx-auto grid w-full max-w-[960px] gap-4 px-4 py-5 desk:px-8 desk:py-7">
      <Label>
        Candidate ontology
        <Textarea
          className="font-mono text-[12.5px] leading-relaxed desk:text-[12.5px]"
          rows={16}
          spellCheck={false}
          value={candidate}
          onChange={(e) => {
            setCandidate(e.target.value);
            setReview(null);
          }}
        />
      </Label>
      <Button
        variant="secondary"
        className="justify-self-start"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setReview(null);
          await run(async () => {
            const doc: Ontology = JSON.parse(candidate);
            const result = await client.rpc("rail.plan", { candidate_ontology: doc });
            setReview({ plan: result, base: graph.ontology, source: candidate });
          });
          setBusy(false);
        }}
      >
        {busy ? "Planning…" : "Run plan"}
      </Button>
      {plan && review && (
        <section className="grid gap-3 rounded-lg border border-border bg-card p-4">
          <div className="flex items-center gap-2">
            <h2 className="text-[15px] font-semibold">Plan review</h2>
            <Badge tone={plan.valid ? "success" : "danger"} className="ml-auto">
              {plan.valid ? "Valid" : "Invalid"}
            </Badge>
          </div>
          <p className="text-[13px] text-muted-foreground">
            {plan.affected_nodes} affected nodes · {plan.affected_edges} affected edges · revision{" "}
            {plan.plan_rev}
          </p>
          <div className="grid gap-1 text-xs text-muted-foreground">
            Plan digest
            <Ticket className="break-all whitespace-normal">{plan.plan_digest}</Ticket>
          </div>
          <pre className="max-h-[50vh] overflow-auto rounded-md border border-border bg-input p-3 font-mono text-[12px] leading-relaxed text-subtle-foreground">
            {ontologyDiff(review.base, plan.candidate_ontology).join("\n") || "No schema changes"}
          </pre>
          {plan.warnings.map((w, i) => (
            <p key={i} className="text-[13px] text-warning">
              {w.message}
            </p>
          ))}
          <Button
            className="justify-self-start"
            disabled={!plan.valid || plan.base_ontology_rev !== graph.ontology.version}
            onClick={() =>
              stepUp({
                title: "Apply ontology plan",
                target: { target_digest: plan.plan_digest },
                outcome: "Apply ontology plan (rev " + plan.plan_rev + ")",
                details: [
                  ["Affected", plan.affected_nodes + " nodes · " + plan.affected_edges + " edges"],
                ],
                perform: async (assertion) => {
                  await client.rpc("rail.apply", { plan, idempotency_key: randomId() }, assertion);
                  setReview(null);
                },
              })
            }
          >
            <Fingerprint />
            Apply plan
          </Button>
        </section>
      )}
    </div>
  );
}

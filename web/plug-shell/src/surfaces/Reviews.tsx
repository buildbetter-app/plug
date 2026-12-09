import { useState } from "react";
import {
  ArrowDown,
  Check,
  Fingerprint,
  Flag,
  GitCommitHorizontal,
  GitPullRequest,
  ShieldCheck,
  X,
} from "lucide-react";
import { Empty } from "../components/UI";
import type {
  Assertion,
  Attestation,
  Fields,
  GraphNode,
  Ontology,
  Plan,
} from "../api/types";
import { randomId } from "../api/plugClient";
import { field, humanize, nameOf, related, ticket } from "../model";
import { useWork } from "../workspace";

export function ApprovalInbox() {
  const { graph, client, run, stepUp } = useWork();
  const [limit, setLimit] = useState(25);
  const [busyId, setBusyId] = useState<string | null>(null);
  const obligations = graph.nodes.filter(
    (n) => n.node_type === "_obligation" && n.fields.status === "pending",
  );
  const policies = graph.ontology.plugins?.["std.obligations"]?.policies as
    Record<string, Fields> | undefined;
  return (
    <div className="reviewList">
      {obligations.slice(0, limit).map((n) => {
        const policy = field(n, "policy_key"),
          target = graph.byId.get(field(n, "target_node_id")),
          votes = (graph.incoming.get(n.id) ?? []).filter(
            (e) => e.kind === "_attests",
          );
        const presence = Boolean(
          policies?.[policy]?.require_human_presence ??
          n.fields.require_human_presence ??
          ["prod_release_go", "security_signoff"].includes(policy),
        );
        const vote = (outcome: Attestation["outcome"]) => {
          const params: Attestation = {
            obligation_id: n.id,
            expected_epoch: Number(n.fields.epoch),
            outcome,
          };
          const perform = async (assertion?: Assertion) => {
            setBusyId(n.id);
            try {
              await client.command(
                "std.obligations",
                "obligation.attest",
                params,
                assertion,
              );
            } finally {
              setBusyId(null);
            }
          };
          if (presence)
            stepUp({
              title: (outcome === "approve" ? "Approve " : "Veto ") + policy,
              target: { obligation_attest: params },
              perform,
            });
          else void run(perform);
        };
        const busy = busyId === n.id;
        return (
          <article className="reviewCard" key={n.id}>
            <div className="sectionHead">
              <span className="eyeline">
                <ShieldCheck size={15} />
                {policy}
              </span>
              <span className="tag">Epoch {field(n, "epoch")}</span>
            </div>
            <h2>{target ? nameOf(target) : field(n, "target_node_id")}</h2>
            <p className="muted">
              {target
                ? humanize(target.node_type) +
                  " · " +
                  (related(graph, target, "in_project")
                    .map((n) => nameOf(n))
                    .join(", ") || target.id)
                : "Target unavailable"}
            </p>
            <label>
              Sealed digest
              <code className="digest">
                {field(n, "sealed_digest") || "Unsealed"}
              </code>
            </label>
            <div className="votes">
              {votes.length
                ? votes.map((e) => (
                    <span key={e.from} className="tag">
                      {graph.byId.has(e.from)
                        ? nameOf(graph.byId.get(e.from))
                        : e.from}{" "}
                      · {String(e.props.outcome)} · epoch{" "}
                      {String(e.props.epoch)}
                    </span>
                  ))
                : "No attestations yet"}
            </div>
            <div className="reviewActions">
              {presence && (
                <small>
                  <Fingerprint size={14} />
                  Passkey required
                </small>
              )}
              <button disabled={busy} onClick={() => vote("veto")}>
                <X size={14} />
                Veto
              </button>
              <button
                className="primary"
                disabled={busy}
                onClick={() => vote("approve")}
              >
                <Check size={14} />
                {busy ? "Saving…" : "Approve"}
              </button>
            </div>
          </article>
        );
      })}
      {obligations.length > limit && (
        <button className="bare" onClick={() => setLimit((n) => n + 30)}>
          Show more ({obligations.length - limit} remaining)
        </button>
      )}
      {!obligations.length && <Empty>All approvals are up to date</Empty>}
    </div>
  );
}
export function Timeline() {
  const { graph, inspect } = useWork();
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
    return (
      <article className="release" key={n.id}>
        <div className="sectionHead">
          <span className="eyeline">
            <GitPullRequest size={14} />
            {field(n, "environment")}
          </span>
          <span className="tag">{field(n, "state")}</span>
        </div>
        <button className="releaseTitle" onClick={() => inspect(n)}>
          {nameOf(n)}
        </button>
        <code className="sha" title={field(n, "git_sha")}>
          <GitCommitHorizontal size={14} />
          {field(n, "git_sha").slice(0, 12)}
        </code>
        {source && (
          <p>
            Promoted from{" "}
            <button className="bare" onClick={() => inspect(source)}>
              {nameOf(source)}
            </button>
          </p>
        )}
        {tasks.map((t) => (
          <button className="linkedItem" onClick={() => inspect(t)} key={t.id}>
            {ticket(t)} · {nameOf(t)}
          </button>
        ))}
        {gate && (
          <span className="tag">
            <ShieldCheck size={12} />
            prod_release_go · {field(gate, "status")}
          </span>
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
    <div className="timeline">
      <section>
        <h2>Release promotions</h2>
        {ordered.map((n) => (
          <div className="releaseStep" key={n.id}>
            {related(graph, n, "promoted_from").length > 0 && (
              <ArrowDown size={15} />
            )}
            {release(n)}
          </div>
        ))}
        {!ordered.length && <Empty>No releases yet</Empty>}
      </section>
      <section>
        <h2>Milestones</h2>
        {[...milestones]
          .sort(
            (a, b) =>
              Number(a.fields.due_at_ms ?? Infinity) -
              Number(b.fields.due_at_ms ?? Infinity),
          )
          .map((n) => (
            <button
              key={n.id}
              className="milestoneLine"
              onClick={() => inspect(n)}
            >
              <Flag size={15} />
              <strong>{nameOf(n)}</strong>
              <small>
                {humanize(field(n, "state"))} ·{" "}
                {n.fields.due_at_ms
                  ? new Date(Number(n.fields.due_at_ms)).toLocaleDateString()
                  : "No due date"}
              </small>
            </button>
          ))}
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
    [candidate, setCandidate] = useState(() =>
      JSON.stringify(graph.ontology, null, 2),
    ),
    [review, setReview] = useState<{
      plan: Plan;
      base: Ontology;
      source: string;
    } | null>(null),
    [busy, setBusy] = useState(false);
  const plan = review?.source === candidate ? review.plan : null;
  return (
    <div className="rail">
      <label>
        Candidate ontology
        <textarea
          className="codeEditor"
          rows={14}
          spellCheck={false}
          value={candidate}
          onChange={(e) => {
            setCandidate(e.target.value);
            setReview(null);
          }}
        />
      </label>
      <button
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setReview(null);
          await run(async () => {
            const doc: Ontology = JSON.parse(candidate);
            const result = await client.rpc("rail.plan", {
              candidate_ontology: doc,
            });
            setReview({
              plan: result,
              base: graph.ontology,
              source: candidate,
            });
          });
          setBusy(false);
        }}
      >
        {busy ? "Planning…" : "Run plan"}
      </button>
      {plan && review && (
        <section className="reviewCard">
          <div className="sectionHead">
            <h2>Plan review</h2>
            <span className="tag">{plan.valid ? "Valid" : "Invalid"}</span>
          </div>
          <p>
            {plan.affected_nodes} affected nodes · {plan.affected_edges}{" "}
            affected edges · revision {plan.plan_rev}
          </p>
          <label>
            Plan digest<code className="digest">{plan.plan_digest}</code>
          </label>
          <pre>
            {ontologyDiff(review.base, plan.candidate_ontology).join("\n") ||
              "No schema changes"}
          </pre>
          {plan.warnings.map((w, i) => (
            <p key={i}>{w.message}</p>
          ))}
          <button
            className="primary"
            disabled={
              !plan.valid || plan.base_ontology_rev !== graph.ontology.version
            }
            onClick={() =>
              stepUp({
                title: "Apply ontology plan",
                target: { target_digest: plan.plan_digest },
                perform: async (assertion) => {
                  await client.rpc(
                    "rail.apply",
                    { plan, idempotency_key: randomId() },
                    assertion,
                  );
                  setReview(null);
                },
              })
            }
          >
            <Fingerprint size={15} />
            Apply plan
          </button>
        </section>
      )}
    </div>
  );
}

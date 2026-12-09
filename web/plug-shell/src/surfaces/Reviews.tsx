import { useMemo, useState } from "react";
import {
  ArrowDown,
  Check,
  Fingerprint,
  Flag,
  GitCommitHorizontal,
  GitPullRequest,
  MessageSquare,
  ShieldCheck,
  X,
} from "lucide-react";
import { Empty } from "../components/UI";
import type {
  Assertion,
  Attestation,
  Fields,
  FieldSchema,
  GraphNode,
  ObjectSchema,
  Ontology,
  OptionMeta,
  Plan,
} from "../api/types";
import { randomId } from "../api/plugClient";
import { field, humanize, nameOf, related, ticket } from "../model";
import { useWork } from "../workspace";

interface ChoiceOption {
  value: unknown;
  key: string;
  label: string;
  description?: string;
  recommended?: boolean;
}

function primaryType(schema?: FieldSchema): string | undefined {
  if (!schema?.type) return undefined;
  return Array.isArray(schema.type)
    ? schema.type.find((t) => t !== "null")
    : schema.type;
}

function extractOptions(schema: FieldSchema): ChoiceOption[] {
  const metaList: OptionMeta[] =
    schema["x-options"] ?? schema.oneOf ?? schema.anyOf ?? [];
  const metaByKey = new Map<string, OptionMeta>();
  for (const m of metaList) {
    const val = m.const !== undefined ? m.const : m.value;
    if (val !== undefined) metaByKey.set(String(val), m);
  }
  if (schema.enum?.length) {
    return schema.enum.map((val) => {
      const m = metaByKey.get(String(val));
      return {
        value: val,
        key: String(val),
        label: m?.label ?? m?.title ?? humanize(String(val)),
        description: m?.description,
        recommended: m?.recommended,
      };
    });
  }
  if (metaList.length) {
    return metaList
      .filter((m) => m.const !== undefined || m.value !== undefined)
      .map((m) => {
        const val = m.const !== undefined ? m.const : m.value;
        return {
          value: val,
          key: String(val),
          label: m.label ?? m.title ?? humanize(String(val)),
          description: m.description,
          recommended: m.recommended,
        };
      });
  }
  return [];
}

function isMultiChoice(schema: FieldSchema): boolean {
  return (
    primaryType(schema) === "array" &&
    !!schema.items &&
    extractOptions(schema.items).length > 0
  );
}

function initialDraft(schema: ObjectSchema): Fields {
  const draft: Fields = {};
  for (const [k, s] of Object.entries(schema.properties ?? {})) {
    if (s.default !== undefined) {
      draft[k] = structuredClone(s.default);
    } else if (isMultiChoice(s)) {
      draft[k] = [];
    } else if (primaryType(s) === "boolean") {
      draft[k] = false;
    }
  }
  return draft;
}

function buildResponsePayload(
  schema: ObjectSchema,
  draft: Fields,
): { payload: Fields; missing: string[] } {
  const payload: Fields = {};
  const required = new Set(schema.required ?? []);
  const missing: string[] = [];
  for (const [k, s] of Object.entries(schema.properties ?? {})) {
    const raw = draft[k];
    const label = s.title ?? humanize(k);
    const t = primaryType(s);
    if (isMultiChoice(s)) {
      const arr = Array.isArray(raw) ? raw : [];
      if (arr.length > 0) {
        payload[k] = arr;
      } else if (required.has(k) || (s.minItems ?? 0) > 0) {
        missing.push(label);
      }
      if (s.minItems && arr.length < s.minItems && !missing.includes(label)) {
        missing.push(`${label} (select at least ${s.minItems})`);
      }
    } else if (t === "boolean") {
      if (typeof raw === "boolean") payload[k] = raw;
      else if (required.has(k)) missing.push(label);
    } else if (t === "integer" || t === "number") {
      if (raw !== undefined && raw !== "" && raw !== null) {
        const num = Number(raw);
        if (Number.isNaN(num)) missing.push(`${label} (must be a number)`);
        else payload[k] = num;
      } else if (required.has(k)) {
        missing.push(label);
      }
    } else {
      const isEmpty =
        raw === undefined ||
        raw === null ||
        (typeof raw === "string" && raw.trim() === "");
      if (!isEmpty) {
        payload[k] = raw;
      } else if (required.has(k)) {
        missing.push(label);
      }
    }
  }
  return { payload, missing };
}

function formatResponseSummary(val: unknown): string {
  if (!val || typeof val !== "object") return String(val ?? "");
  return Object.entries(val as Fields)
    .map(([k, v]) => `${humanize(k)}: ${Array.isArray(v) ? v.join(", ") : String(v)}`)
    .join(" · ");
}

function ObligationCard({
  n,
  policyDef,
  busy,
  onSubmit,
}: {
  n: GraphNode;
  policyDef?: Fields;
  busy: boolean;
  onSubmit: (
    n: GraphNode,
    outcome: Attestation["outcome"],
    presence: boolean,
    response?: Fields,
    note?: string,
  ) => void;
}) {
  const { graph, inspect } = useWork();
  const policy = field(n, "policy_key");
  const target = graph.byId.get(field(n, "target_node_id"));
  const votes = (graph.incoming.get(n.id) ?? []).filter(
    (e) => e.kind === "_attests",
  );
  const presence = Boolean(
    policyDef?.require_human_presence ??
      n.fields.require_human_presence ??
      ["prod_release_go", "security_signoff"].includes(policy),
  );
  const promptText = field(n, "prompt");
  const schema = useMemo<ObjectSchema | undefined>(() => {
    const raw =
      (n.fields.response_schema as ObjectSchema | undefined) ??
      (policyDef?.response_schema as ObjectSchema | undefined);
    return raw && typeof raw === "object" && raw.properties ? raw : undefined;
  }, [n.fields.response_schema, policyDef?.response_schema]);

  const [draft, setDraft] = useState<Fields>(() =>
    schema ? initialDraft(schema) : {},
  );
  const [otherActive, setOtherActive] = useState<Record<string, boolean>>({});
  const [noteOpen, setNoteOpen] = useState(false);
  const [note, setNote] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const setField = (key: string, value: unknown) => {
    setFormError(null);
    setDraft((prev) => ({ ...prev, [key]: value }));
  };

  const handleAction = (outcome: Attestation["outcome"]) => {
    setFormError(null);
    const trimmedNote = note.trim() || undefined;
    if (outcome === "approve" && schema) {
      const { payload, missing } = buildResponsePayload(schema, draft);
      if (missing.length > 0) {
        setFormError("Required: " + missing.join(", "));
        return;
      }
      onSubmit(n, outcome, presence, payload, trimmedNote);
      return;
    }
    onSubmit(n, outcome, presence, undefined, trimmedNote);
  };

  const schemaProps = Object.entries(schema?.properties ?? {});
  const requiredSet = new Set(schema?.required ?? []);

  return (
    <article className="reviewCard">
      <div className="sectionHead">
        <span className="eyeline">
          <ShieldCheck size={15} />
          {policy}
        </span>
        <span className="tag">Epoch {field(n, "epoch")}</span>
      </div>
      <h2>
        {target ? (
          <button className="bare cardTitleBtn" onClick={() => inspect(target)}>
            {nameOf(target)}
          </button>
        ) : (
          field(n, "target_node_id")
        )}
      </h2>
      <p className="muted">
        {target
          ? humanize(target.node_type) +
            " · " +
            (related(graph, target, "in_project")
              .map((p) => nameOf(p))
              .join(", ") || target.id)
          : "Target unavailable"}
      </p>
      {promptText && <p className="obligationPrompt">{promptText}</p>}
      {schema && schemaProps.length > 0 && (
        <div className="responseForm">
          {schemaProps.map(([key, s]) => {
            const label = s.title ?? humanize(key);
            const isReq = requiredSet.has(key);
            const t = primaryType(s);
            const options = extractOptions(s);

            if (isMultiChoice(s) && s.items) {
              const itemOptions = extractOptions(s.items);
              const selected = Array.isArray(draft[key])
                ? (draft[key] as unknown[])
                : [];
              const toggle = (val: unknown) => {
                const exists = selected.some((x) => String(x) === String(val));
                const next = exists
                  ? selected.filter((x) => String(x) !== String(val))
                  : [...selected, val];
                setField(key, next);
              };
              return (
                <fieldset className="responseField" key={key}>
                  <legend>
                    {label}
                    {isReq && <span className="reqMark"> *</span>}
                  </legend>
                  {s.description && (
                    <p className="fieldHint">{s.description}</p>
                  )}
                  <div className="choiceChips" role="group" aria-label={label}>
                    {itemOptions.map((opt) => {
                      const active = selected.some(
                        (x) => String(x) === opt.key,
                      );
                      return (
                        <button
                          key={opt.key}
                          type="button"
                          aria-pressed={active}
                          className={
                            active ? "choiceChip active" : "choiceChip"
                          }
                          disabled={busy}
                          onClick={() => toggle(opt.value)}
                        >
                          <span className="choiceChipTitle">
                            {opt.label}
                            {opt.recommended && (
                              <span className="recBadge">Recommended</span>
                            )}
                          </span>
                          {opt.description && (
                            <span className="choiceDesc">
                              {opt.description}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </fieldset>
              );
            }

            if (options.length > 0) {
              const current = draft[key];
              const allowOther =
                Boolean(s["x-allow-other"]) && !s.enum?.length;
              const isOther = Boolean(otherActive[key]);
              return (
                <fieldset className="responseField" key={key}>
                  <legend>
                    {label}
                    {isReq && <span className="reqMark"> *</span>}
                  </legend>
                  {s.description && (
                    <p className="fieldHint">{s.description}</p>
                  )}
                  <div
                    className="choiceCards"
                    role="radiogroup"
                    aria-label={label}
                  >
                    {options.map((opt) => {
                      const active =
                        !isOther &&
                        current !== undefined &&
                        String(current) === opt.key;
                      return (
                        <button
                          key={opt.key}
                          type="button"
                          role="radio"
                          aria-checked={active}
                          className={
                            active ? "choiceCard active" : "choiceCard"
                          }
                          disabled={busy}
                          onClick={() => {
                            setOtherActive((prev) => ({
                              ...prev,
                              [key]: false,
                            }));
                            setField(key, opt.value);
                          }}
                        >
                          <span className="choiceCardHead">
                            <strong>{opt.label}</strong>
                            {opt.recommended && (
                              <span className="recBadge">Recommended</span>
                            )}
                          </span>
                          {opt.description && (
                            <span className="choiceDesc">
                              {opt.description}
                            </span>
                          )}
                        </button>
                      );
                    })}
                    {allowOther && (
                      <button
                        type="button"
                        role="radio"
                        aria-checked={isOther}
                        className={
                          isOther ? "choiceCard active" : "choiceCard"
                        }
                        disabled={busy}
                        onClick={() => {
                          setOtherActive((prev) => ({ ...prev, [key]: true }));
                          setField(key, "");
                        }}
                      >
                        <span className="choiceCardHead">
                          <strong>Other…</strong>
                        </span>
                      </button>
                    )}
                  </div>
                  {allowOther && isOther && (
                    <input
                      type="text"
                      className="otherInput"
                      placeholder={
                        s["x-placeholder"] ?? s.placeholder ?? "Enter custom value…"
                      }
                      value={typeof current === "string" ? current : ""}
                      disabled={busy}
                      onChange={(e) => setField(key, e.target.value)}
                    />
                  )}
                </fieldset>
              );
            }

            if (t === "boolean") {
              return (
                <label className="boolField" key={key}>
                  <input
                    type="checkbox"
                    checked={Boolean(draft[key])}
                    disabled={busy}
                    onChange={(e) => setField(key, e.target.checked)}
                  />
                  <span>
                    {label}
                    {s.description && (
                      <small className="fieldHint"> — {s.description}</small>
                    )}
                  </span>
                </label>
              );
            }

            if (t === "integer" || t === "number") {
              return (
                <label className="responseField" key={key}>
                  <span>
                    {label}
                    {isReq && <span className="reqMark"> *</span>}
                  </span>
                  {s.description && (
                    <small className="fieldHint">{s.description}</small>
                  )}
                  <input
                    type="number"
                    min={s.minimum}
                    max={s.maximum}
                    step={t === "integer" ? 1 : "any"}
                    value={draft[key] === undefined ? "" : String(draft[key])}
                    placeholder={s["x-placeholder"] ?? s.placeholder}
                    disabled={busy}
                    onChange={(e) => setField(key, e.target.value)}
                  />
                </label>
              );
            }

            const multiline =
              Boolean(s["x-multiline"]) ||
              s.format === "multiline" ||
              (s.maxLength ?? 0) > 120 ||
              ["reason", "notes", "note", "details", "instructions", "comment"].includes(
                key,
              );
            return (
              <label className="responseField" key={key}>
                <span>
                  {label}
                  {isReq && <span className="reqMark"> *</span>}
                </span>
                {s.description && (
                  <small className="fieldHint">{s.description}</small>
                )}
                {multiline ? (
                  <textarea
                    rows={3}
                    value={typeof draft[key] === "string" ? draft[key] : ""}
                    placeholder={s["x-placeholder"] ?? s.placeholder}
                    disabled={busy}
                    onChange={(e) => setField(key, e.target.value)}
                  />
                ) : (
                  <input
                    type="text"
                    value={typeof draft[key] === "string" ? draft[key] : ""}
                    placeholder={s["x-placeholder"] ?? s.placeholder}
                    disabled={busy}
                    onChange={(e) => setField(key, e.target.value)}
                  />
                )}
              </label>
            );
          })}
        </div>
      )}
      {formError && (
        <p className="formError" role="alert">
          {formError}
        </p>
      )}
      {field(n, "sealed_digest") && (
        <label>
          Sealed digest
          <code className="digest">{field(n, "sealed_digest")}</code>
        </label>
      )}
      <div className="votes">
        {votes.length
          ? votes.map((e) => (
              <span key={e.from} className="tag">
                {graph.byId.has(e.from)
                  ? nameOf(graph.byId.get(e.from))
                  : e.from}{" "}
                · {String(e.props.outcome)} · epoch {String(e.props.epoch)}
                {e.props.response
                  ? " · " + formatResponseSummary(e.props.response)
                  : ""}
                {e.props.note ? " — " + String(e.props.note) : ""}
              </span>
            ))
          : "No attestations yet"}
      </div>
      {noteOpen ? (
        <label className="responseField">
          Note (optional)
          <textarea
            rows={2}
            placeholder="Add context or reason…"
            value={note}
            disabled={busy}
            onChange={(e) => setNote(e.target.value)}
          />
        </label>
      ) : (
        <button
          type="button"
          className="bare noteToggle"
          onClick={() => setNoteOpen(true)}
        >
          <MessageSquare size={13} />
          Add note
        </button>
      )}
      <div className="reviewActions">
        {presence && (
          <small>
            <Fingerprint size={14} />
            Passkey required
          </small>
        )}
        <button
          type="button"
          disabled={busy}
          onClick={() => handleAction("veto")}
        >
          <X size={14} />
          Veto
        </button>
        <button
          type="button"
          className="primary"
          disabled={busy}
          onClick={() => handleAction("approve")}
        >
          <Check size={14} />
          {busy ? "Saving…" : schema ? "Submit" : "Approve"}
        </button>
      </div>
    </article>
  );
}

export function ApprovalInbox() {
  const { graph, client, run, stepUp } = useWork();
  const [limit, setLimit] = useState(25);
  const [busyId, setBusyId] = useState<string | null>(null);
  const obligations = graph.nodes.filter(
    (n) => n.node_type === "_obligation" && n.fields.status === "pending",
  );
  const policies = graph.ontology.plugins?.["std.obligations"]?.policies as
    | Record<string, Fields>
    | undefined;

  const submit = (
    n: GraphNode,
    outcome: Attestation["outcome"],
    presence: boolean,
    response?: Fields,
    note?: string,
  ) => {
    const params: Attestation = {
      obligation_id: n.id,
      expected_epoch: Number(n.fields.epoch),
      outcome,
      ...(response !== undefined ? { response } : {}),
      ...(note ? { note } : {}),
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
    const policy = field(n, "policy_key");
    if (presence)
      stepUp({
        title: (outcome === "approve" ? "Approve " : "Veto ") + policy,
        target: { obligation_attest: params },
        perform,
      });
    else void run(perform);
  };

  return (
    <div className="reviewList">
      {obligations.slice(0, limit).map((n) => (
        <ObligationCard
          key={n.id + ":" + String(n.fields.epoch)}
          n={n}
          policyDef={policies?.[field(n, "policy_key")]}
          busy={busyId === n.id}
          onSubmit={submit}
        />
      ))}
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

import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  Ban,
  Bot,
  CheckCircle2,
  CircleAlert,
  ExternalLink,
  Fingerprint,
  History,
  Info,
  Lock,
  MessageSquareText,
  MoreHorizontal,
  Radio,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import type {
  Assertion,
  Attestation,
  DecisionExplanation,
  Fields,
  FieldSchema,
  ObjectSchema,
  PaseoDeliveryReceipt,
  PaseoRouteInfo,
} from "../api/types";
import {
  buildResponsePayload,
  choiceSummary,
  errorText,
  extractOptions,
  formatResponse,
  initialDraft,
  isMultiChoice,
  isUncertainError,
  looksMultiOption,
  myIds,
  primaryType,
  votesOn,
  type DecisionItem,
} from "../decisions";
import { postComment, useDiscussion } from "../hooks/useDiscussion";
import { cn } from "../lib/utils";
import {
  authorName,
  field,
  humanize,
  nameOf,
  related,
  relTime,
  ticket,
} from "../model";
import { useWork } from "../workspace";
import {
  Avatar,
  PriorityPill,
  SectionLabel,
  StateBadge,
  Ticket,
} from "../components/UI";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Callout } from "../components/ui/callout";
import {
  MultiChoiceChips,
  OTHER,
  RadioCardGroup,
} from "../components/ui/choice-group";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "../components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "../components/ui/dropdown-menu";
import { Input } from "../components/ui/input";
import { Markdown } from "../components/ui/markdown";
import { Textarea } from "../components/ui/textarea";

const QUICK_NOTES = ["Looks good", "Needs more context", "Not now", "Wrong approach"];
const VETO_NOTES = ["Needs more context", "Wrong approach", "Too risky right now", "Not a priority"];
/** Descriptions longer than this start collapsed (~12 lines). */
const LONG_DESCRIPTION = 900;

type Failure = { message: string; retry?: "approve" | "veto"; checking?: boolean };

export interface ReaderProps {
  item: DecisionItem;
  layout: "split" | "focus";
  /** Called once Plug has recorded the vote; label is the exact outcome. */
  onRecorded: (obligationId: string, label: string) => void;
  onSkip?: () => void;
  onNotice?: (text: string) => void;
}

function FieldHead({
  label,
  required,
  description,
  htmlFor,
  as = "label",
}: {
  label: string;
  required?: boolean;
  description?: string;
  htmlFor?: string;
  as?: "label" | "legend";
}) {
  const Tag = as;
  return (
    <div className="grid gap-0.5">
      <div className="flex items-baseline gap-2">
        <Tag
          htmlFor={as === "label" ? htmlFor : undefined}
          className="text-[14px] font-medium text-foreground desk:text-[13.5px]"
        >
          {label}
        </Tag>
        {required && (
          <span className="text-[11px] font-medium text-muted-foreground">Required</span>
        )}
      </div>
      {description && (
        <p className="text-[13px] leading-snug text-muted-foreground">{description}</p>
      )}
    </div>
  );
}

function ResponseField({
  name,
  schema: s,
  required,
  value,
  other,
  disabled,
  onChange,
  onOther,
}: {
  name: string;
  schema: FieldSchema;
  required: boolean;
  value: unknown;
  other: boolean;
  disabled: boolean;
  onChange: (v: unknown) => void;
  onOther: (on: boolean) => void;
}) {
  const id = useId();
  const label = s.title ?? humanize(name);
  const t = primaryType(s);
  const placeholder = s["x-placeholder"] ?? s.placeholder;
  if (isMultiChoice(s) && s.items) {
    const options = extractOptions(s.items);
    const selected = (Array.isArray(value) ? value : []).map(String);
    return (
      <fieldset className="grid gap-2.5">
        <FieldHead as="legend" label={label} required={required} description={s.description} />
        <MultiChoiceChips
          label={label}
          options={options}
          value={selected}
          disabled={disabled}
          onChange={(keys) =>
            onChange(
              keys.map((k) => options.find((o) => o.key === k)?.value ?? k),
            )
          }
        />
      </fieldset>
    );
  }
  const options = extractOptions(s);
  if (options.length || t === "boolean") {
    const list = options.length
      ? options
      : [
          { key: "true", label: "Yes", value: true },
          { key: "false", label: "No", value: false },
        ];
    const allowOther = Boolean(s["x-allow-other"]) && !s.enum?.length;
    const current =
      other
        ? OTHER
        : value !== undefined && value !== null && value !== ""
          ? String(value)
          : undefined;
    return (
      <fieldset className="grid gap-2.5">
        <FieldHead as="legend" label={label} required={required} description={s.description} />
        <RadioCardGroup
          label={label}
          options={list}
          value={current}
          disabled={disabled}
          allowOther={allowOther}
          otherValue={other && typeof value === "string" ? value : ""}
          otherPlaceholder={placeholder}
          onOtherChange={(v) => onChange(v)}
          onChange={(key) => {
            if (key === OTHER) {
              onOther(true);
              onChange("");
              return;
            }
            onOther(false);
            onChange(list.find((o) => o.key === key)?.value);
          }}
        />
      </fieldset>
    );
  }
  if (t === "integer" || t === "number")
    return (
      <div className="grid gap-2">
        <FieldHead label={label} required={required} description={s.description} htmlFor={id} />
        <Input
          id={id}
          type="number"
          inputMode={t === "integer" ? "numeric" : "decimal"}
          min={s.minimum}
          max={s.maximum}
          step={t === "integer" ? 1 : "any"}
          aria-required={required}
          value={value === undefined || value === null ? "" : String(value)}
          placeholder={placeholder}
          disabled={disabled}
          onChange={(e) => onChange(e.target.value)}
        />
      </div>
    );
  const multiline =
    Boolean(s["x-multiline"]) ||
    s.format === "multiline" ||
    (s.maxLength ?? 0) > 120 ||
    ["reason", "notes", "note", "details", "instructions", "comment"].includes(name);
  const shared = {
    id,
    "aria-required": required,
    value: typeof value === "string" ? value : "",
    placeholder,
    disabled,
    maxLength: s.maxLength,
  };
  return (
    <div className="grid gap-2">
      <FieldHead label={label} required={required} description={s.description} htmlFor={id} />
      {multiline ? (
        <Textarea {...shared} rows={3} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <Input {...shared} onChange={(e) => onChange(e.target.value)} />
      )}
    </div>
  );
}

function QuickFill({
  options,
  onPick,
  disabled,
}: {
  options: string[];
  onPick: (s: string) => void;
  disabled?: boolean;
}) {
  return (
    <div className="flex flex-wrap gap-1.5" aria-label="Quick notes" role="group">
      {options.map((o) => (
        <button
          key={o}
          type="button"
          disabled={disabled}
          onClick={() => onPick(o)}
          className="inline-flex min-h-8 items-center rounded-full border border-border px-2.5 text-[13px] text-subtle-foreground transition-colors hover:border-border-strong hover:text-foreground disabled:opacity-50 desk:min-h-7 desk:text-xs"
        >
          {o}
        </button>
      ))}
    </div>
  );
}

/** Target description: formatted, expanded up to ~12 lines by default. */
function TargetContext({ item }: { item: DecisionItem }) {
  const [full, setFull] = useState(false);
  const text = field(item.target, "description").trim();
  const long = text.length > LONG_DESCRIPTION || text.split("\n").length > 14;
  return (
    <section aria-label="Target context" className="grid gap-2.5">
      <SectionLabel>
        Context
        {item.target && (
          <Ticket className="font-normal tracking-normal normal-case">
            {ticket(item.target)}
          </Ticket>
        )}
      </SectionLabel>
      {text ? (
        <div className="relative">
          <div
            className={cn(
              !full && long &&
                "max-h-[19.2em] overflow-hidden [mask-image:linear-gradient(to_bottom,black_70%,transparent)]",
            )}
          >
            <Markdown className="text-[15px] desk:text-sm">{text}</Markdown>
          </div>
          {long && (
            <Button
              variant="link"
              size="sm"
              className="mt-1"
              aria-expanded={full}
              onClick={() => setFull(!full)}
            >
              {full ? "Show less" : "Show full description"}
            </Button>
          )}
        </div>
      ) : (
        <p className="text-[13px] text-muted-foreground">
          {item.target
            ? "No description on " + ticket(item.target) + "."
            : "The target of this decision is not loaded (" +
              field(item.obligation, "target_node_id") +
              ")."}
        </p>
      )}
    </section>
  );
}

function LatestDiscussion({
  discussion,
}: {
  discussion: ReturnType<typeof useDiscussion>;
}) {
  const { graph } = useWork();
  const [all, setAll] = useState(false);
  const latest = discussion.data?.latest ?? [];
  const shown = all ? latest : latest.slice(0, 2);
  return (
    <section aria-label="Latest discussion" className="grid gap-2.5">
      <div className="flex items-center gap-2">
        <SectionLabel>
          <MessageSquareText />
          Latest discussion
          {latest.length > 0 && (
            <span className="font-normal tracking-normal normal-case tabular-nums">
              · {latest.length}
            </span>
          )}
        </SectionLabel>
        <Button
          variant="ghost"
          size="icon-sm"
          className="ml-auto size-7"
          aria-label="Refresh discussion"
          disabled={discussion.status === "loading"}
          onClick={discussion.reload}
        >
          <RefreshCw className={cn("size-3.5", discussion.status === "loading" && "animate-spin")} />
        </Button>
      </div>
      {discussion.status === "error" && (
        <Callout tone="danger" icon={<CircleAlert />} role="alert">
          <span>Couldn't load the discussion: {discussion.error}</span>
          <Button variant="link" size="sm" className="justify-self-start" onClick={discussion.reload}>
            Try again
          </Button>
        </Callout>
      )}
      {discussion.status === "loading" && !discussion.data && (
        <div className="grid gap-2" aria-busy="true" aria-label="Loading discussion">
          <div className="h-3 w-1/3 animate-pulse rounded bg-muted" />
          <div className="h-3 w-5/6 animate-pulse rounded bg-muted" />
          <span className="sr-only">Loading discussion…</span>
        </div>
      )}
      {discussion.data && latest.length === 0 && (
        <p className="text-[13px] text-muted-foreground">
          No comments yet. Use “Ask agent” to request more context.
        </p>
      )}
      {shown.length > 0 && (
        <ol className="grid gap-3">
          {shown.map(({ comment, thread }) => (
            <li key={comment.id} className="grid gap-1.5 rounded-lg border border-border bg-card px-3.5 py-3">
              <div className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
                <Avatar node={graph.byId.get(comment.created_by ?? "")} />
                <span className="font-medium text-foreground">
                  {authorName(graph, comment.created_by)}
                </span>
                <span>{relTime(comment.created_at_ms)}</span>
                {field(thread, "title") && (
                  <span className="ml-auto truncate">in {field(thread, "title")}</span>
                )}
              </div>
              <Markdown className="text-[14px] desk:text-[13.5px]">{field(comment, "body")}</Markdown>
            </li>
          ))}
        </ol>
      )}
      {latest.length > 2 && (
        <Button
          variant="ghost"
          size="sm"
          className="justify-self-start"
          aria-expanded={all}
          onClick={() => setAll(!all)}
        >
          {all ? "Show latest only" : `View all ${latest.length} comments`}
        </Button>
      )}
    </section>
  );
}

function AuditTrail({
  item,
  open,
  onOpenChange,
}: {
  item: DecisionItem;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { graph } = useWork();
  const n = item.obligation;
  const epoch = Number(n.fields.epoch);
  const votes = votesOn(graph, n);
  const outcomes = new Set(votes.map((v) => String(v.props.outcome)));
  return (
    <Collapsible open={open} onOpenChange={onOpenChange} className="border-t border-border pt-2">
      <CollapsibleTrigger>
        <History className="size-3.5 text-muted-foreground" />
        Audit & provenance
        <span className="ml-auto flex items-center gap-1.5">
          {outcomes.size > 1 && <Badge tone="conflict" size="sm">Conflicting votes</Badge>}
          {votes.length > 0 && (
            <span className="text-xs font-normal text-muted-foreground tabular-nums">
              {votes.length} vote{votes.length === 1 ? "" : "s"}
            </span>
          )}
        </span>
      </CollapsibleTrigger>
      <CollapsibleContent className="grid gap-3 pt-2 pb-1">
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-[13px]">
          <dt className="text-muted-foreground">Policy</dt>
          <dd className="font-mono text-[12.5px] text-subtle-foreground">{field(n, "policy_key")}</dd>
          <dt className="text-muted-foreground">Epoch</dt>
          <dd className="text-subtle-foreground">Epoch {epoch}</dd>
          <dt className="text-muted-foreground">Status</dt>
          <dd className="text-subtle-foreground">{humanize(field(n, "status"))}</dd>
          <dt className="text-muted-foreground">Obligation</dt>
          <dd className="font-mono text-[12.5px] break-all text-subtle-foreground">{n.id}</dd>
          {field(n, "sealed_digest") && (
            <>
              <dt className="text-muted-foreground">Sealed digest</dt>
              <dd className="font-mono text-[12px] leading-relaxed break-all text-subtle-foreground">
                {field(n, "sealed_digest")}
              </dd>
            </>
          )}
          <dt className="text-muted-foreground">Signing</dt>
          <dd className="text-subtle-foreground">
            {item.presence ? "Passkey (human presence) required" : "Session"}
          </dd>
        </dl>
        <div className="grid gap-1.5">
          <span className="text-xs font-medium text-muted-foreground">Prior votes</span>
          {votes.length === 0 ? (
            <span className="text-[13px] text-muted-foreground">No attestations yet</span>
          ) : (
            <ul className="grid gap-1.5">
              {votes.map((v, i) => {
                const stale = Number(v.props.epoch) !== epoch;
                return (
                  <li
                    key={v.from + ":" + i}
                    className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-subtle-foreground"
                  >
                    <Badge tone={v.props.outcome === "veto" ? "danger" : "success"} size="sm">
                      {String(v.props.outcome)}
                    </Badge>
                    <span className="font-medium text-foreground">{authorName(graph, v.from)}</span>
                    <span className="text-muted-foreground">epoch {String(v.props.epoch)}</span>
                    {stale && <Badge tone="stale" size="sm">Earlier epoch</Badge>}
                    {v.props.response != null && (
                      <span className="min-w-0 break-words">
                        {formatResponse(v.props.response, item.schema)}
                      </span>
                    )}
                    {v.props.note != null && (
                      <span className="text-muted-foreground">— {String(v.props.note)}</span>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}

/** One decision: context, discussion, controls and the decision bar. */
export default function DecisionReader({
  item,
  layout,
  onRecorded,
  onSkip,
  onNotice,
}: ReaderProps) {
  const { client, graph, session, inspect, stepUp, refresh } = useWork();
  const n = item.obligation;
  const target = item.target;
  const epoch = Number(n.fields.epoch);
  const schema: ObjectSchema | undefined = item.schema;
  const pending = field(n, "status") === "pending";
  const readOnly = item.terminal || !pending || item.voted;
  const focus = layout === "focus";

  const [draft, setDraft] = useState<Fields>(() => (schema ? initialDraft(schema) : {}));
  const [other, setOther] = useState<Record<string, boolean>>({});
  const [note, setNote] = useState("");
  const [noteOpen, setNoteOpen] = useState(false);
  const [veto, setVeto] = useState(false);
  const [vetoNote, setVetoNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [changed, setChanged] = useState<"" | "epoch" | "target">("");
  const [askOpen, setAskOpen] = useState(false);
  const [askText, setAskText] = useState("");
  const [askBusy, setAskBusy] = useState(false);
  const [askError, setAskError] = useState("");
  const [paseoRoute, setPaseoRoute] = useState<PaseoRouteInfo | null>(null);
  const [paseoLoading, setPaseoLoading] = useState(false);
  const [selectedPaseoId, setSelectedPaseoId] = useState<string>("");
  const [paseoManual, setPaseoManual] = useState(false);
  const [receipts, setReceipts] = useState<PaseoDeliveryReceipt[]>([]);
  const [explain, setExplain] = useState<DecisionExplanation | null>(null);
  const [explainBusy, setExplainBusy] = useState(false);
  const [explainError, setExplainError] = useState("");
  const votes = votesOn(graph, n);
  const conflicting = new Set(votes.map((v) => String(v.props.outcome))).size > 1;
  const priorEpoch = votes.some((v) => Number(v.props.epoch) < epoch);
  const [auditOpen, setAuditOpen] = useState(conflicting || priorEpoch);

  const discussion = useDiscussion(client, target?.id, target ? target.rev + ":" + epoch : epoch);

  const loadPaseoRoute = useRef<() => void>(() => {});
  loadPaseoRoute.current = () => {
    if (client.demo) return;
    setPaseoLoading(true);
    client
      .paseoRoute(n.id)
      .then((info) => {
        setPaseoRoute(info);
        setReceipts(info.deliveries ?? []);
        setSelectedPaseoId((cur) => {
          if (paseoManual) return cur;
          if (info.resolution.status === "live" && info.resolution.paseo_agent_id) {
            return info.resolution.paseo_agent_id;
          }
          return cur;
        });
      })
      .catch(() => {
        setPaseoRoute(null);
      })
      .finally(() => setPaseoLoading(false));
  };

  useEffect(() => {
    setPaseoManual(false);
    setSelectedPaseoId("");
    setReceipts([]);
    setExplain(null);
    setExplainError("");
    loadPaseoRoute.current();
  }, [n.id]);

  async function requestExplain(forceRefresh = false) {
    if (explainBusy) return;
    setExplainBusy(true);
    setExplainError("");
    try {
      const res = await client.explainDecision(n.id, forceRefresh);
      setExplain(res);
    } catch (e) {
      setExplainError(errorText(e));
    } finally {
      setExplainBusy(false);
    }
  }

  const selectedPaseoAgent = useMemo(() => {
    if (!selectedPaseoId || !paseoRoute) return undefined;
    return paseoRoute.live_agents.find((a) => a.id === selectedPaseoId);
  }, [selectedPaseoId, paseoRoute]);

  async function maybeDeliverPaseo(
    eventKind: "decision_attested" | "ask_agent",
    opts: { decisionLabel?: string; response?: Fields; note?: string; question?: string },
  ): Promise<{ delivered: boolean; agentName?: string; error?: string }> {
    if (!selectedPaseoId || !target || client.demo) return { delivered: false };
    try {
      const { receipt } = await client.paseoDeliver({
        paseo_agent_id: selectedPaseoId,
        event_kind: eventKind,
        obligation_id: n.id,
        target_node_id: target.id,
        decision_label: opts.decisionLabel,
        response: opts.response,
        note: opts.note,
        question: opts.question,
      });
      setReceipts((prev) => [receipt, ...prev.filter((r) => r.id !== receipt.id)]);
      return { delivered: true, agentName: receipt.agent_name };
    } catch (e) {
      return { delivered: false, error: errorText(e) };
    }
  }

  /* Change guard: reset the unsent answer if the decision moves under us. */
  const fingerprint = useMemo(
    () =>
      JSON.stringify([
        epoch,
        target?.fields ?? null,
        n.fields.prompt ?? null,
        n.fields.response_schema ?? null,
        n.fields.sealed_digest ?? null,
      ]),
    [epoch, target?.fields, n.fields.prompt, n.fields.response_schema, n.fields.sealed_digest],
  );
  const baseline = useRef({ fingerprint, epoch });
  useEffect(() => {
    if (baseline.current.fingerprint === fingerprint) return;
    const epochMoved = baseline.current.epoch !== epoch;
    baseline.current = { fingerprint, epoch };
    if (!pending) return;
    setDraft(schema ? initialDraft(schema) : {});
    setOther({});
    setVeto(false);
    setFailure(null);
    setChanged(epochMoved ? "epoch" : "target");
    if (epochMoved) setAuditOpen(true);
  }, [fingerprint, epoch, schema, pending]);

  const payload = schema ? buildResponsePayload(schema, draft) : undefined;
  const summary = schema ? choiceSummary(schema, draft) : "";
  const missing = payload?.missing ?? [];
  const owner = target ? related(graph, target, "owned_by")[0] : undefined;
  const agentName = owner?.node_type === "agent" ? nameOf(owner) : "the agent";

  const setField = (key: string, value: unknown) => {
    setFailure(null);
    setChanged("");
    setDraft((d) => ({ ...d, [key]: value }));
  };

  async function confirmAfterFailure(e: unknown, outcome: "approve" | "veto", label: string) {
    if (!isUncertainError(e)) {
      setFailure({ message: errorText(e), retry: outcome });
      return;
    }
    setFailure({ message: "Connection hiccup — checking whether Plug recorded your decision…", checking: true });
    try {
      const [fresh, { edges }] = await Promise.all([
        client.rpc("node.get", { node_id: n.id }),
        client.rpc("edge.list", { node_id: n.id, direction: "in", kind: "_attests" }),
      ]);
      const mine = myIds(session);
      if (edges.some((v) => mine.has(v.from) && Number(v.props.epoch) === epoch)) {
        setFailure(null);
        onRecorded(n.id, label);
        refresh?.();
        return;
      }
      if (fresh.fields.status !== "pending" || Number(fresh.fields.epoch) !== epoch) {
        setFailure({
          message:
            "Not recorded: this decision changed while you were submitting (now " +
            humanize(String(fresh.fields.status)) +
            ", epoch " +
            String(fresh.fields.epoch) +
            "). Review it before acting.",
        });
        refresh?.();
        return;
      }
      setFailure({
        message: "Not recorded — the connection dropped before Plug confirmed. Your selection is kept.",
        retry: outcome,
      });
    } catch {
      setFailure({
        message: "Couldn't reach Plug to check whether your decision was recorded. Check your connection, then retry.",
        retry: outcome,
      });
    }
  }

  function submit(outcome: "approve" | "veto") {
    if (readOnly || busy) return;
    setFailure(null);
    let response: Fields | undefined;
    const details: [string, string][] = [];
    let label = outcome === "approve" ? "Approve" : "Veto";
    const trimmed = (outcome === "veto" && schema ? vetoNote : note).trim();
    if (outcome === "approve" && schema && payload) {
      if (payload.missing.length) {
        setFailure({ message: "Required: " + payload.missing.join(", ") });
        return;
      }
      response = payload.payload;
      label = summary || "Submit response";
      if (Object.keys(response).length)
        details.push(["Response", formatResponse(response, schema)]);
    }
    if (outcome === "veto" && schema && !trimmed) {
      setFailure({ message: "Add a short reason so the agent knows why you vetoed." });
      return;
    }
    if (trimmed) details.push(["Note", trimmed]);
    const params: Attestation = {
      obligation_id: n.id,
      expected_epoch: epoch,
      outcome,
      ...(response !== undefined ? { response } : {}),
      ...(trimmed ? { note: trimmed } : {}),
    };
    const attest = (assertion?: Assertion) =>
      client.command("std.obligations", "obligation.attest", params, assertion);
    if (item.presence) {
      stepUp({
        title: outcome === "veto" ? "Veto this decision" : "Confirm your decision",
        target: { obligation_attest: params },
        outcome: label,
        details,
        digest: field(n, "sealed_digest") || undefined,
        destructive: outcome === "veto",
        perform: async (assertion) => {
          await attest(assertion);
          const delivery = await maybeDeliverPaseo("decision_attested", {
            decisionLabel: label,
            response,
            note: trimmed || undefined,
          });
          const fullLabel = delivery.delivered
            ? `${label} · notified ${delivery.agentName} in Paseo`
            : delivery.error
              ? `${label} (Plug saved; Paseo notify failed: ${delivery.error})`
              : label;
          onRecorded(n.id, fullLabel);
        },
      });
      return;
    }
    setBusy(true);
    attest()
      .then(async () => {
        const delivery = await maybeDeliverPaseo("decision_attested", {
          decisionLabel: label,
          response,
          note: trimmed || undefined,
        });
        const fullLabel = delivery.delivered
          ? `${label} · notified ${delivery.agentName} in Paseo`
          : delivery.error
            ? `${label} (Plug saved; Paseo notify failed: ${delivery.error})`
            : label;
        onRecorded(n.id, fullLabel);
        refresh?.();
      })
      .catch((e) => confirmAfterFailure(e, outcome, label))
      .finally(() => setBusy(false));
  }

  async function ask() {
    const body = askText.trim();
    if (!body || !target) return;
    setAskBusy(true);
    setAskError("");
    try {
      await postComment(client, target.id, body, discussion.data?.threads);
      const delivery = await maybeDeliverPaseo("ask_agent", { question: body });
      setAskText("");
      setAskOpen(false);
      onNotice?.(
        delivery.delivered
          ? `Question posted to ${ticket(target)} & sent to ${delivery.agentName} in Paseo`
          : delivery.error
            ? `Question posted to ${ticket(target)} (Paseo notify failed: ${delivery.error})`
            : "Question posted to " + ticket(target),
      );
      discussion.reload();
    } catch (e) {
      setAskError(errorText(e));
    } finally {
      setAskBusy(false);
    }
  }

  const closedBanner = item.terminal ? (
    <Callout tone="warning" icon={<Lock />} role="note">
      <strong className="font-semibold">Closed without your decision</strong>
      <span className="text-subtle-foreground">
        {target ? ticket(target) : "The target"} is already{" "}
        {humanize(item.targetState).toLowerCase()}, so this gate can no longer
        change anything. Voting is disabled.
      </span>
      {target && (
        <Button variant="link" size="sm" className="justify-self-start" onClick={() => inspect(target)}>
          Inspect {ticket(target)}
          <ArrowRight className="size-3.5" />
        </Button>
      )}
    </Callout>
  ) : pending && item.voted ? (
    <Callout tone="info" icon={<ShieldCheck />} role="note">
      <strong className="font-semibold">You already voted</strong>
      <span className="text-subtle-foreground">
        Your vote for epoch {epoch} is recorded. This gate is waiting on other approvers.
      </span>
    </Callout>
  ) : !pending ? (
    <Callout tone="info" icon={<ShieldCheck />} role="note">
      <strong className="font-semibold">Already resolved</strong>
      <span className="text-subtle-foreground">
        This decision is {humanize(field(n, "status")).toLowerCase()}
        {n.fields.resolved_response
          ? ": " + formatResponse(n.fields.resolved_response, schema)
          : "."}
      </span>
    </Callout>
  ) : null;

  const primaryLabel = schema
    ? summary
      ? "Confirm: " + summary
      : "Confirm response"
    : "Approve";

  return (
    <article
      aria-label={item.subject}
      className={cn("flex min-h-full min-w-0 flex-col", focus ? "" : "mx-auto w-full max-w-[780px]")}
    >
      <div className={cn("grid min-w-0 grid-cols-1 gap-6", focus ? "px-4 pt-4 pb-6" : "px-8 pt-7 pb-8")}>
        {closedBanner}
        {changed && (
          <Callout tone="attention" icon={<RefreshCw />} role="alert">
            <strong className="font-semibold">Updated since you opened — please review</strong>
            <span className="text-subtle-foreground">
              {changed === "epoch"
                ? "The agent reopened this decision (new epoch). Your unsent selection was cleared."
                : "The underlying work changed. Your unsent selection was cleared."}
            </span>
          </Callout>
        )}

        <header className="grid min-w-0 grid-cols-1 gap-3">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5 text-xs text-muted-foreground">
            {item.project && (
              <Badge tone="project">{nameOf(item.project)}</Badge>
            )}
            {item.priority !== undefined && <PriorityPill priority={item.priority} />}
            {item.targetState && <StateBadge state={item.targetState} />}
            {target && <Ticket>{ticket(target)}</Ticket>}
            {item.blocking > 0 && (
              <Badge tone="warning">
                Blocks {item.blocking} task{item.blocking === 1 ? "" : "s"}
              </Badge>
            )}
            {item.updatedAt > 0 && <span>Updated {relTime(item.updatedAt)}</span>}
          </div>
          <h2
            className={cn(
              "font-semibold tracking-[-0.018em] text-foreground",
              focus ? "text-[20px] leading-[1.25]" : "text-[23px] leading-[1.22]",
            )}
          >
            {item.gate && (
              <Badge tone="outline" size="sm" className="mr-2 -translate-y-[3px] align-middle tracking-[0.06em] uppercase">
                Gate
              </Badge>
            )}
            {item.subject}
          </h2>
          {item.prompt && (
            <div className="grid gap-1.5 rounded-lg border border-border border-l-2 border-l-attention bg-card px-4 py-3">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
                  <Bot className="size-3.5" />
                  Decision brief
                </span>
                {!client.demo && (
                  <Button
                    variant="ghost"
                    size="xs"
                    disabled={explainBusy}
                    onClick={() => void requestExplain(Boolean(explain))}
                  >
                    <Sparkles className={cn("size-3.5", explainBusy && "animate-pulse")} />
                    {explainBusy ? "Explaining…" : explain ? "Refresh summary" : "Explain for me"}
                  </Button>
                )}
              </div>
              <Markdown className="text-[15px] text-foreground desk:text-[14.5px]">{item.prompt}</Markdown>
            </div>
          )}
          {!item.prompt && !client.demo && (
            <div className="flex items-center">
              <Button
                variant="outline"
                size="xs"
                disabled={explainBusy}
                onClick={() => void requestExplain(Boolean(explain))}
              >
                <Sparkles className={cn("size-3.5", explainBusy && "animate-pulse")} />
                {explainBusy ? "Explaining…" : explain ? "Refresh plain-English summary" : "Explain for me (zero context)"}
              </Button>
            </div>
          )}
          {explainError && (
            <Callout tone="info" icon={<Info />} role="note">
              <span className="text-[13px] text-subtle-foreground">{explainError}</span>
            </Callout>
          )}
          {explain && (
            <div className="grid gap-3 rounded-lg border border-border bg-card/80 px-4 py-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
                  <Sparkles className="size-3.5 text-attention" />
                  Plain-English brief
                </span>
                <span className="text-[11px] text-muted-foreground">
                  {explain.model}
                  {explain.cached ? " · cached" : ""}
                </span>
              </div>
              <p className="text-[14.5px] leading-relaxed text-foreground">{explain.summary}</p>
              {explain.why_now && (
                <div className="grid gap-0.5 text-[13.5px]">
                  <span className="text-[11px] font-semibold tracking-[0.05em] text-muted-foreground uppercase">
                    Why now
                  </span>
                  <p className="text-subtle-foreground">{explain.why_now}</p>
                </div>
              )}
              {explain.options.length > 0 && (
                <div className="grid gap-1.5 text-[13.5px]">
                  <span className="text-[11px] font-semibold tracking-[0.05em] text-muted-foreground uppercase">
                    Options & tradeoffs
                  </span>
                  <ul className="grid gap-1.5">
                    {explain.options.map((opt, idx) => (
                      <li key={idx} className="rounded-md border border-border/70 bg-background/60 px-3 py-2">
                        <span className="font-medium text-foreground">{opt.label}</span>
                        {opt.tradeoff && (
                          <span className="text-subtle-foreground"> — {opt.tradeoff}</span>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {explain.recommendation && (
                <p className="text-[13.5px] text-subtle-foreground">
                  <strong className="font-medium text-foreground">Recommendation:</strong>{" "}
                  {explain.recommendation}
                </p>
              )}
              {explain.references_decoded.length > 0 && (
                <div className="grid gap-1 text-[12.5px]">
                  <span className="text-[11px] font-semibold tracking-[0.05em] text-muted-foreground uppercase">
                    Decoded references
                  </span>
                  <ul className="grid gap-1">
                    {explain.references_decoded.map((r, idx) => (
                      <li key={idx} className="flex flex-wrap items-baseline gap-2">
                        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11.5px] text-foreground">
                          {r.ref_id}
                        </code>
                        <span className="text-subtle-foreground">{r.meaning}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </header>

        <TargetContext item={item} />
        <LatestDiscussion discussion={discussion} />

        {!readOnly && (
          <section aria-label="Your decision" className="grid gap-5">
            <SectionLabel>
              <ShieldCheck />
              Your decision
            </SectionLabel>
            {schema ? (
              <>
                {Object.entries(schema.properties ?? {}).map(([key, s]) => (
                  <ResponseField
                    key={key}
                    name={key}
                    schema={s}
                    required={(schema.required ?? []).includes(key)}
                    value={draft[key]}
                    other={!!other[key]}
                    disabled={busy}
                    onChange={(v) => setField(key, v)}
                    onOther={(on) => setOther((o) => ({ ...o, [key]: on }))}
                  />
                ))}
                {noteOpen ? (
                  <div className="grid gap-2">
                    <FieldHead label="Note (optional)" htmlFor={n.id + "-note"} />
                    <Textarea
                      id={n.id + "-note"}
                      rows={2}
                      placeholder="Context for the agent…"
                      value={note}
                      disabled={busy}
                      onChange={(e) => setNote(e.target.value)}
                    />
                  </div>
                ) : (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="justify-self-start text-muted-foreground"
                    onClick={() => setNoteOpen(true)}
                  >
                    <MessageSquareText />
                    Add note
                  </Button>
                )}
              </>
            ) : (
              <>
                {looksMultiOption(item.subject + "\n" + item.prompt) && (
                  <Callout tone="info" icon={<Info />} role="note">
                    <strong className="font-semibold">This reads like a multiple-choice question</strong>
                    <span className="text-subtle-foreground">
                      This gate only records Approve or Veto. To pick a specific
                      option, use Ask agent and answer in the thread.
                    </span>
                  </Callout>
                )}
                <div className="grid gap-2">
                  <FieldHead label="Note (optional)" htmlFor={n.id + "-note"} />
                  <Textarea
                    id={n.id + "-note"}
                    rows={2}
                    placeholder="Why approve or veto? The agent sees this."
                    value={note}
                    disabled={busy}
                    onChange={(e) => setNote(e.target.value)}
                  />
                  <QuickFill options={QUICK_NOTES} onPick={setNote} disabled={busy} />
                </div>
              </>
            )}
          </section>
        )}

        {askOpen && target && (
          <section aria-label="Ask agent" className="grid gap-2 rounded-lg border border-border bg-card p-3.5">
            <FieldHead
              label={"Ask " + agentName}
              htmlFor={n.id + "-ask"}
              description={"Posts a comment on " + ticket(target) + ". It does not vote."}
            />
            <Textarea
              id={n.id + "-ask"}
              autoFocus
              rows={3}
              placeholder="What do you need to know before deciding?"
              value={askText}
              disabled={askBusy}
              onChange={(e) => setAskText(e.target.value)}
            />
            {askError && (
              <p role="alert" className="text-[13px] text-destructive">
                {askError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <Button variant="ghost" size={focus ? "touch" : "sm"} onClick={() => setAskOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="secondary"
                size={focus ? "touch" : "sm"}
                disabled={askBusy || !askText.trim()}
                onClick={() => void ask()}
              >
                {askBusy ? "Posting…" : "Post question"}
              </Button>
            </div>
          </section>
        )}

        {!client.demo && paseoRoute && (
          <section
            aria-label="Paseo agent routing"
            className="grid gap-2.5 rounded-lg border border-border bg-card px-3.5 py-3"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
                <Radio className="size-3.5" />
                Paseo delivery
              </span>
              {selectedPaseoAgent ? (
                <Badge tone="success" size="sm">
                  Will notify {selectedPaseoAgent.name || selectedPaseoAgent.shortId} ({selectedPaseoAgent.status})
                </Badge>
              ) : paseoRoute.resolution.status === "unreachable" ? (
                <Badge tone="warning" size="sm">
                  Bound agent offline ({paseoRoute.resolution.agent_name})
                </Badge>
              ) : (
                <Badge tone="outline" size="sm">
                  Plug only — no Paseo agent selected
                </Badge>
              )}
              <Button
                variant="ghost"
                size="icon-sm"
                className="ml-auto size-7"
                aria-label="Refresh Paseo agents"
                disabled={paseoLoading}
                onClick={() => loadPaseoRoute.current()}
              >
                <RefreshCw className={cn("size-3.5", paseoLoading && "animate-spin")} />
              </Button>
            </div>
            {paseoRoute.available ? (
              <div className="flex flex-wrap items-center gap-2 text-[13px]">
                <label
                  htmlFor={n.id + "-paseo-target"}
                  className="text-muted-foreground"
                >
                  Notify on action:
                </label>
                <select
                  id={n.id + "-paseo-target"}
                  value={selectedPaseoId}
                  onChange={(e) => {
                    setPaseoManual(true);
                    setSelectedPaseoId(e.target.value);
                  }}
                  className="min-w-0 flex-1 rounded-md border border-border bg-background px-2.5 py-1.5 text-[13px] text-foreground focus:border-ring focus:outline-none"
                >
                  <option value="">Record in Plug only (don't message Paseo)</option>
                  {paseoRoute.live_agents.map((a) => (
                    <option key={a.id} value={a.id}>
                      {(a.name || a.shortId) +
                        " · " +
                        a.status +
                        (a.provider ? " · " + a.provider : "")}
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <p className="text-[12.5px] text-muted-foreground">
                Paseo bridge unavailable{paseoRoute.error ? ": " + paseoRoute.error : "."} Decisions will still be recorded in Plug.
              </p>
            )}
            {selectedPaseoAgent ? (
              <p className="text-[12px] text-muted-foreground">
                Clicking {readOnly ? "Ask agent" : "Confirm, Veto, or Ask agent"} will queue a live message to{" "}
                <span className="font-medium text-foreground">
                  {selectedPaseoAgent.name || selectedPaseoAgent.shortId}
                </span>{" "}
                in Paseo ({selectedPaseoAgent.cwd || selectedPaseoAgent.workspaceId || selectedPaseoAgent.shortId}).
              </p>
            ) : (
              <p className="text-[12px] text-muted-foreground">
                {paseoRoute.resolution.reason}
              </p>
            )}
            {receipts.length > 0 && (
              <ul className="grid gap-1 border-t border-border/70 pt-2 text-[12px]">
                {receipts.slice(0, 3).map((r) => (
                  <li key={r.id} className="flex flex-wrap items-center gap-1.5 text-subtle-foreground">
                    {r.status === "sent" ? (
                      <CheckCircle2 className="size-3.5 shrink-0 text-success" />
                    ) : (
                      <CircleAlert className="size-3.5 shrink-0 text-destructive" />
                    )}
                    <Send className="size-3 shrink-0 text-muted-foreground" />
                    <span className="font-medium text-foreground">{r.agent_name}</span>
                    <span>· {r.status === "sent" ? "queued in Paseo" : r.error ?? "failed"}</span>
                    <span className="text-muted-foreground">· {relTime(r.delivered_at_ms)}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}

        <AuditTrail item={item} open={auditOpen} onOpenChange={setAuditOpen} />
      </div>

      {/* The decision bar: errors live here, next to the button that caused them. */}
      <div
        className={cn(
          "sticky bottom-0 z-10 mt-auto border-t border-border bg-background/95 backdrop-blur-md supports-[backdrop-filter]:bg-background/85",
          focus
            ? "px-3 pt-2.5 pb-[calc(0.625rem+var(--safe-bottom,env(safe-area-inset-bottom)))]"
            : "px-8 py-3",
        )}
      >
        {failure && (
          <div
            role="alert"
            className={cn(
              "mb-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md px-3 py-2 text-[13px]",
              failure.checking
                ? "bg-muted text-subtle-foreground"
                : "bg-destructive/10 text-destructive",
            )}
          >
            <CircleAlert className="size-4 shrink-0" />
            <span className="min-w-0 flex-1">{failure.message}</span>
            {failure.retry && (
              <Button
                variant="outline"
                size="xs"
                onClick={() => submit(failure.retry!)}
                disabled={busy}
              >
                Retry
              </Button>
            )}
          </div>
        )}
        {!failure && !readOnly && !veto && schema && missing.length > 0 && (
          <p className="mb-2 text-xs text-muted-foreground">
            Choose {missing.join(", ")} to continue
            {item.presence ? " · passkey required" : ""}
          </p>
        )}
        {veto && (
          <div className="mb-2.5 grid gap-2">
            <FieldHead label="Reason for veto" required htmlFor={n.id + "-veto"} />
            <Textarea
              id={n.id + "-veto"}
              autoFocus
              rows={2}
              placeholder="Tell the agent why — it will read this."
              value={vetoNote}
              disabled={busy}
              onChange={(e) => setVetoNote(e.target.value)}
            />
            <QuickFill options={VETO_NOTES} onPick={setVetoNote} disabled={busy} />
          </div>
        )}
        <div className={cn("flex gap-2", focus ? "flex-col" : "items-center")}>
          <div className={cn("flex gap-1", focus ? "grid grid-cols-3" : "")}>
            <Button
              variant="ghost"
              size={focus ? "touch" : "sm"}
              disabled={!target}
              aria-expanded={askOpen}
              onClick={() => setAskOpen(!askOpen)}
            >
              <MessageSquareText />
              Ask agent
            </Button>
            <Button
              variant="ghost"
              size={focus ? "touch" : "sm"}
              disabled={!target}
              onClick={() => target && inspect(target)}
            >
              <ExternalLink />
              {focus ? "Open issue" : "Open full issue"}
            </Button>
            <Button variant="ghost" size={focus ? "touch" : "sm"} disabled={!onSkip} onClick={onSkip}>
              Skip
              <ArrowRight />
            </Button>
          </div>
          {!readOnly && (
            <div className={cn("flex items-center gap-2", focus ? "" : "ml-auto")}>
              {item.presence && !focus && (
                <span className="mr-1 inline-flex items-center gap-1 text-xs text-muted-foreground">
                  <Fingerprint className="size-3.5" />
                  Passkey
                </span>
              )}
              {veto ? (
                <>
                  <Button
                    variant="ghost"
                    size={focus ? "touch" : "default"}
                    disabled={busy}
                    onClick={() => {
                      setVeto(false);
                      setFailure(null);
                    }}
                  >
                    <X />
                    Cancel
                  </Button>
                  <Button
                    variant="destructive"
                    size={focus ? "touch" : "default"}
                    className={focus ? "flex-1" : ""}
                    disabled={busy || !vetoNote.trim()}
                    onClick={() => submit("veto")}
                  >
                    <Ban />
                    {busy ? "Recording…" : "Confirm veto"}
                  </Button>
                </>
              ) : schema ? (
                <>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button
                        variant="outline"
                        size={focus ? "icon-touch" : "icon"}
                        aria-label="More decision actions"
                        disabled={busy}
                      >
                        <MoreHorizontal />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem tone="destructive" onSelect={() => setVeto(true)}>
                        <Ban />
                        Reject request…
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                  <Button
                    size={focus ? "touch" : "default"}
                    className={cn("min-w-0", focus ? "flex-1" : "max-w-[380px]")}
                    title={primaryLabel}
                    disabled={busy || missing.length > 0}
                    onClick={() => submit("approve")}
                  >
                    {item.presence ? <Fingerprint /> : <ShieldCheck />}
                    <span className="truncate">{busy ? "Recording…" : primaryLabel}</span>
                  </Button>
                </>
              ) : (
                <>
                  <Button
                    variant="destructive-outline"
                    size={focus ? "touch" : "default"}
                    className={focus ? "flex-1" : ""}
                    disabled={busy}
                    onClick={() => submit("veto")}
                  >
                    <Ban />
                    Veto
                  </Button>
                  <Button
                    size={focus ? "touch" : "default"}
                    className={focus ? "flex-1" : ""}
                    disabled={busy}
                    onClick={() => submit("approve")}
                  >
                    {item.presence ? <Fingerprint /> : <ShieldCheck />}
                    {busy ? "Recording…" : "Approve"}
                  </Button>
                </>
              )}
            </div>
          )}
        </div>
      </div>
    </article>
  );
}

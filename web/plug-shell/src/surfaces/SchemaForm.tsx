import { useState } from "react";
import { randomId } from "../api/plugClient";
import type {
  Fields,
  FieldSchema,
  GraphNode,
  Op,
} from "../api/types";
import { apply, fieldOptions, flatten, humanize, linkOp, nameOf } from "../model";
import { useWork } from "../workspace";
import { Button } from "../components/ui/button";
import { Input, Label, NativeSelect } from "../components/ui/input";
import { Textarea } from "../components/ui/textarea";

interface DecisionGate {
  key: string;
  params: { policy_key: string; target_id: string; prompt: string; response_schema?: Fields };
}

function parseResponseSchema(raw: string): Fields | undefined {
  if (!raw.trim()) return undefined;
  try {
    const schema = JSON.parse(raw);
    if (schema && typeof schema === "object" && !Array.isArray(schema)) return schema;
  } catch {
    // Malformed JSON and non-object values get the same field-level guidance.
  }
  throw new Error("Enter a JSON object for the response schema.");
}

function inputType(schema: FieldSchema) {
  return Array.isArray(schema.type)
    ? schema.type.find((t) => t !== "null")
    : schema.type;
}
function decode(raw: string, schema: FieldSchema) {
  const choice = fieldOptions(schema)?.find(o => String(o.value) === raw);
  if (choice) return choice.value;
  switch (inputType(schema)) {
    case "integer":
    case "number":
      return Number(raw);
    case "boolean":
      return raw === "true";
    case "object":
    case "array":
      return JSON.parse(raw);
    default:
      return raw;
  }
}
export default function SchemaForm({
  type,
  node,
  done,
  only,
  scope,
  decision = false,
  gatePolicy,
}: {
  type: string;
  node?: GraphNode;
  done?: () => void;
  only?: string[];
  scope?: { project: string; milestone?: string };
  decision?: boolean;
  /** Open a gate on the supplied node without editing or recreating it. */
  gatePolicy?: string;
}) {
  const work = useWork();
  const { graph, client, run } = work;
  const { project, milestone } = scope ?? work;
  const def = graph.ontology.node_types[type];
  const schema = flatten(def?.fields_schema ?? {});
  const managed = new Set([
    ...(def?.compose
      ?.filter((t) => t.trait === "std.stateful")
      .flatMap((t) => {
        const machines = t.config.machines as
          Record<string, Fields> | undefined;
        return (machines ? Object.values(machines) : [t.config]).map((m) =>
          String(m.field ?? "state"),
        );
      }) ?? []),
    ...(def?.compose ?? []).flatMap((t) => {
      const trait = graph.ontology.traits?.[t.trait];
      return trait?.allow_direct_write ? [] : (trait?.owned_fields ?? []);
    }),
  ]);
  const props = Object.entries(schema.properties ?? {}).filter(
    ([k]) =>
      !managed.has(k) &&
      (!only?.length ||
        only.includes(k) ||
        (!node && schema.required?.includes(k))),
  );
  const initial = () =>
    Object.fromEntries(
      props.map(([key, s]) => {
        const value =
          node?.fields[key] ??
          (fieldOptions(s)?.some(o => o.value === s.default && o.deprecated) ? undefined : s.default) ??
          (schema.required?.includes(key)
            ? (fieldOptions(s)?.find(o => !o.deprecated)?.value ??
              (inputType(s) === "array"
                ? []
                : inputType(s) === "boolean"
                  ? false
                  : ""))
            : "");
        return [
          key,
          typeof value === "object" ? JSON.stringify(value) : String(value),
        ];
      }),
    );
  const [base, setBase] = useState(() => ({ node, values: initial() })),
    [values, setValues] = useState<Record<string, string>>(initial),
    [prompt, setPrompt] = useState(gatePolicy && node ? nameOf(node) : ""),
    [responseSchema, setResponseSchema] = useState(""),
    [pendingGate, setPendingGate] = useState<DecisionGate>(),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState("");
  if (!def)
    return (
      <p role="alert" className="text-[13px] text-destructive">
        Unknown node type {type}
      </p>
    );
  const existingGate = node && gatePolicy;
  const needsDecision = !!existingGate || !node && type === "task" && (decision || values.kind === "decision");
  async function openGate(gate: DecisionGate) {
    setBusy(true);
    setMessage("");
    try {
      await client.command("std.obligations", "obligation.open", gate.params, undefined, gate.key);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : String(error));
      return;
    } finally {
      setBusy(false);
    }
    work.refresh?.();
    setPendingGate(undefined);
    setPrompt("");
    setResponseSchema("");
    setValues(initial());
    setMessage("Decision created");
    done?.();
  }
  if (pendingGate) return (
    <section className="grid gap-3.5" aria-label="Decision gate pending">
      <p role="status" className="text-sm">
        Task <code className="break-all">{pendingGate.params.target_id}</code> {existingGate ? "is waiting for its decision gate." : "was created. Its decision gate is pending."}
      </p>
      {message && <p role="alert" className="text-sm text-destructive">{message}</p>}
      <Button type="button" size="touch" className="justify-self-start" disabled={busy} onClick={() => openGate(pendingGate)}>
        {busy ? "Opening decision gate…" : "Retry opening decision gate"}
      </Button>
    </section>
  );
  return (
    <form
      className="grid gap-3.5"
      onSubmit={async (e) => {
        e.preventDefault();
        if (busy) return;
        let response: Fields | undefined;
        let gate: DecisionGate | undefined;
        if (needsDecision) {
          if (!prompt.trim()) {
            setMessage("Enter a decision prompt.");
            return;
          }
          try {
            response = parseResponseSchema(responseSchema);
          } catch (error) {
            setMessage(error instanceof Error ? error.message : String(error));
            return;
          }
        }
        if (node && gatePolicy) {
          const gate = { key: randomId(), params: { policy_key: gatePolicy, target_id: node.id,
            prompt: prompt.trim(), ...(response ? { response_schema: response } : {}) } };
          setPendingGate(gate);
          await openGate(gate);
          return;
        }
        setBusy(true);
        setMessage("");
        const ok = await run(async () => {
          const fields: Fields = {};
          for (const [key, s] of props) {
            if (base.node && values[key] === base.values[key]) continue;
            const raw = values[key] ?? "";
            if (raw === "") {
              if (base.node && key in base.node.fields)
                fields[key] = inputType(s) === "string" ? "" : null;
              continue;
            }
            try {
              fields[key] = decode(raw, s);
            } catch {
              throw new Error("Invalid JSON in " + humanize(key));
            }
          }
          if (needsDecision) fields.kind = "decision";
          const ops: Op[] = base.node
            ? [{ op: "patch_node", target: base.node.id, fields }]
            : [
                {
                  op: "create_node",
                  temp_key: "$new",
                  node_type: type,
                  fields,
                },
              ];
          if (!base.node && project && type === "project")
            ops.push(linkOp("$new", "parent_project", project));
          if (!base.node && project && ["task", "milestone"].includes(type))
            ops.push(linkOp("$new", "in_project", project));
          if (!base.node && milestone && type === "task")
            ops.push(linkOp("$new", "in_milestone", milestone));
          const result = await apply(client, ops, base.node);
          if (needsDecision) {
            const id = result.results.find(r => r.temp_key === "$new")?.node_id
              ?? result.results[0]?.node_id;
            if (!id) throw new Error("Task creation returned no task ID.");
            gate = {
              key: randomId(),
              params: { policy_key: "human_decision", target_id: id, prompt: prompt.trim(),
                ...(response ? { response_schema: response } : {}) },
            };
            setPendingGate(gate);
          }
          if (base.node)
            setBase({
              node: { ...base.node, rev: result.revision },
              values: { ...values },
            });
        });
        if (ok && gate) {
          await openGate(gate);
          return;
        }
        setBusy(false);
        if (ok) {
          setMessage(node ? "Changes saved" : "Created " + def.display_name);
          if (!node) setValues(initial());
          done?.();
        }
      }}
    >
      {!existingGate && props.map(([key, s]) => {
        if (decision && key === "kind") return null;
        const label = s.title ?? humanize(key);
        const t = inputType(s);
        const existing = node?.fields[key];
        const choices = fieldOptions(s)?.filter(o => !o.deprecated || existing === o.value);
        if (choices && existing != null && !choices.some(o => o.value === existing)) {
          choices.push({ value: existing, label: String(existing), deprecated: true });
        }
        const attrs = {
          id: "field-" + key,
          name: key,
          required: schema.required?.includes(key),
          value: values[key] ?? "",
          onChange: (
            e: React.ChangeEvent<
              HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
            >,
          ) => setValues({ ...values, [key]: e.target.value }),
        };
        return (
          <Label key={key}>
            {label}
            {choices || t === "boolean" ? (
              <NativeSelect {...attrs}>
                <option value="">Select…</option>
                {(choices ?? [true, false].map(value => ({ value, label: String(value) }))).map((v) => (
                  <option key={String(v.value)} value={String(v.value)}>
                    {v.label}
                  </option>
                ))}
              </NativeSelect>
            ) : ["description", "notes"].includes(key) ||
              t === "object" ||
              t === "array" ? (
              <Textarea
                {...attrs}
                rows={key === "description" ? 5 : 3}
                className={t === "object" || t === "array" ? "font-mono text-[13px]" : undefined}
                placeholder={t === "array" ? "[]" : undefined}
              />
            ) : (
              <Input
                {...attrs}
                type={t === "number" || t === "integer" ? "number" : "text"}
                min={s.minimum}
                max={s.maximum}
                step={t === "integer" ? 1 : "any"}
                minLength={s.minLength}
              />
            )}
          </Label>
        );
      })}
      {needsDecision && <>
        <Label>Decision prompt
          <Textarea required rows={3} value={prompt} onChange={e => setPrompt(e.target.value)} />
        </Label>
        <Label>Response schema (optional)
          <Textarea rows={2} className="font-mono text-[13px]" value={responseSchema} onChange={e => setResponseSchema(e.target.value)} />
        </Label>
      </>}
      <div className="flex items-center justify-end gap-3 pt-1">
        <span role="status" className="mr-auto text-[13px] text-muted-foreground">
          {message}
        </span>
        <Button type="submit" size="touch" disabled={busy}>
          {busy
            ? "Saving…"
            : existingGate ? "Open decision gate" : node
              ? "Save changes"
              : needsDecision ? "Create decision" : "Create " + def.display_name.toLowerCase()}
        </Button>
      </div>
    </form>
  );
}

import { useState } from "react";
import type {
  Fields,
  FieldSchema,
  GraphNode,
  ObjectSchema,
  Op,
} from "../api/types";
import { apply, humanize, linkOp } from "../model";
import { useWork } from "../workspace";
import { Button } from "../components/ui/button";
import { Input, Label, NativeSelect } from "../components/ui/input";
import { Textarea } from "../components/ui/textarea";
function flatten(schema: ObjectSchema): ObjectSchema {
  const parts = (schema.allOf ?? []).map(flatten);
  return {
    properties: Object.assign(
      {},
      ...parts.map((p) => p.properties),
      schema.properties,
    ),
    required: [
      ...new Set([
        ...parts.flatMap((p) => p.required ?? []),
        ...(schema.required ?? []),
      ]),
    ],
  };
}
function inputType(schema: FieldSchema) {
  return Array.isArray(schema.type)
    ? schema.type.find((t) => t !== "null")
    : schema.type;
}
function decode(raw: string, schema: FieldSchema) {
  if (schema.enum) return schema.enum.find((x) => String(x) === raw);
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
}: {
  type: string;
  node?: GraphNode;
  done?: () => void;
  only?: string[];
}) {
  const { graph, client, run, project, milestone } = useWork();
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
          s.default ??
          (schema.required?.includes(key)
            ? (s.enum?.[0] ??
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
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState("");
  if (!def)
    return (
      <p role="alert" className="text-[13px] text-destructive">
        Unknown node type {type}
      </p>
    );
  return (
    <form
      className="grid gap-3.5"
      onSubmit={async (e) => {
        e.preventDefault();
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
          if (!base.node && project && ["task", "milestone"].includes(type))
            ops.push(linkOp("$new", "in_project", project));
          if (!base.node && milestone && type === "task")
            ops.push(linkOp("$new", "in_milestone", milestone));
          const result = await apply(client, ops, base.node);
          if (base.node)
            setBase({
              node: { ...base.node, rev: result.revision },
              values: { ...values },
            });
        });
        setBusy(false);
        if (ok) {
          setMessage(node ? "Changes saved" : "Created " + def.display_name);
          if (!node) setValues(initial());
          done?.();
        }
      }}
    >
      {props.map(([key, s]) => {
        const label = s.title ?? humanize(key);
        const t = inputType(s);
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
            {s.enum || t === "boolean" ? (
              <NativeSelect {...attrs}>
                <option value="">Select…</option>
                {(s.enum ?? [true, false]).map((v) => (
                  <option key={String(v)} value={String(v)}>
                    {String(v)}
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
      <div className="flex items-center justify-end gap-3 pt-1">
        <span role="status" className="mr-auto text-[13px] text-muted-foreground">
          {message}
        </span>
        <Button type="submit" size="touch" disabled={busy}>
          {busy
            ? "Saving…"
            : node
              ? "Save changes"
              : "Create " + def.display_name.toLowerCase()}
        </Button>
      </div>
    </form>
  );
}

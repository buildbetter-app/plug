import type { FieldSchema, GraphNode, ObjectSchema, Ontology } from "../api/types";
import { flatten } from "../model";
import type { ActivityChange } from "./api";

type AnnotatedField = FieldSchema & { "x-plug-activity"?: string };
interface EdgeDeclaration {
  display_label?: string;
  display_name?: string;
  props_schema?: ObjectSchema;
}
function sentenceCase(value: string) {
  return value.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/[_-]+/g, " ").trim().replace(/^./, c => c.toUpperCase());
}
function nodeSchema(ontology: Ontology | undefined, key: string) {
  const def = ontology?.node_types[key];
  return flatten({ allOf: [...(def?.compose ?? []).map(t => ontology?.traits?.[t.trait]?.fields_schema ?? {}), def?.fields_schema ?? {}] });
}
function edgeDef(ontology: Ontology | undefined, key: string) {
  return ontology?.edge_types?.[key] as EdgeDeclaration | undefined;
}

export function describeActivityChange(change: string | Pick<ActivityChange, "kind">, ontology?: Ontology) {
  const kind = typeof change === "string" ? change : change.kind;
  const [family, key = "", operation, ...parts] = kind.split(":");
  const edge = family === "edge";
  const def = edgeDef(ontology, key);
  const display = edge ? def?.display_label || def?.display_name || sentenceCase(key)
    : ontology?.node_types[key]?.display_name || sentenceCase(key);
  const field = parts.join(":");
  const fieldSchema: AnnotatedField | undefined = field ? (edge ? flatten(def?.props_schema ?? {}) : nodeSchema(ontology, key)).properties?.[field] : undefined;
  const title = fieldSchema?.title || sentenceCase(field);
  const quiet = fieldSchema?.["x-plug-activity"] === "quiet";
  switch (operation) {
    case "created": case "deleted":
      return { summary: operation + " " + display, chip: display + " " + operation, quiet };
    case "linked": case "unlinked": {
      const verb = operation === "linked" ? "linked" : "removed";
      const label = def?.display_label || def?.display_name || display.toLowerCase();
      return { summary: verb + " " + label, chip: "Linked · " + display, quiet };
    }
    case "field": case "prop":
      return { summary: "updated " + title + " on " + display, chip: display + " · " + title, quiet };
    default:
      return { summary: "updated " + display, chip: display + " updated", quiet };
  }
}

export function declaredActivityKinds(ontology: Ontology) {
  const kinds: string[] = [];
  for (const key of Object.keys(ontology.node_types)) {
    const prefix = "node:" + key + ":";
    kinds.push(prefix + "created", prefix + "deleted", prefix + "updated");
    for (const field of Object.keys(nodeSchema(ontology, key).properties ?? {})) kinds.push(prefix + "field:" + field);
  }
  for (const key of Object.keys(ontology.edge_types ?? {})) {
    const prefix = "edge:" + key + ":";
    kinds.push(prefix + "linked", prefix + "unlinked", prefix + "updated");
    for (const prop of Object.keys(flatten(edgeDef(ontology, key)?.props_schema ?? {}).properties ?? {})) kinds.push(prefix + "prop:" + prop);
  }
  return kinds;
}

/** Prefer a required, free-text schema property for a picker caption. The ID always remains searchable. */
export function activityNodeLabel(node: GraphNode, ontology: Ontology) {
  const schema = nodeSchema(ontology, node.node_type);
  for (const field of [...(schema.required ?? []), ...Object.keys(schema.properties ?? {})]) {
    const value = node.fields[field], prop = schema.properties?.[field];
    if (prop?.type === "string" && !prop.enum && !prop.format && typeof value === "string" && value.trim()) return value;
  }
  return node.id;
}

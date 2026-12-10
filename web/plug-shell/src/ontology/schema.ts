import type { FieldSchema, ObjectSchema, Ontology } from "../api/types";

export type Direction = "from" | "to";
export interface EdgeDeclaration {
  from_types?: string[];
  to_types?: string[];
  from_traits?: string[];
  to_traits?: string[];
  allow_external?: boolean;
  external_pattern?: string;
  max_in?: number;
  max_out?: number;
  acyclic?: boolean;
  on_delete_from?: string;
  on_delete_to?: string;
}

export interface Connection {
  key: string;
  edge: EdgeDeclaration;
  types: string[];
  any: boolean;
  external: boolean;
  matchesAny: boolean;
  matchesBy: string[];
  peerTraits: string[];
  peerNames: string[];
}

export function object(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function strings(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((v): v is string => typeof v === "string")
    : [];
}

export function endpoint(
  ontology: Ontology,
  edge: EdgeDeclaration,
  side: Direction,
) {
  const names = strings(edge[side === "from" ? "from_types" : "to_types"]);
  const traits = strings(edge[side === "from" ? "from_traits" : "to_traits"]);
  const any = !names.length && !traits.length;
  const types = Object.keys(ontology.node_types).filter(
    (key) =>
      any ||
      names.includes(key) ||
      ontology.node_types[key].compose?.some((t) => traits.includes(t.trait)),
  );
  return { any, types, traits, names };
}

export function relationshipLabel(
  key: string,
  labels: Record<string, unknown>,
) {
  const label = labels[key];
  return typeof label === "string"
    ? label
    : key.replace(/^_+/, "").replace(/[_-]+/g, " ");
}

export function connections(
  ontology: Ontology,
  key: string,
  direction: Direction,
): Connection[] {
  return Object.entries(ontology.edge_types ?? {})
    .flatMap(([relation, raw]) => {
      const edge: EdgeDeclaration = object(raw);
      const here = endpoint(ontology, edge, direction);
      if (!here.types.includes(key)) return [];
      const there = endpoint(
        ontology,
        edge,
        direction === "from" ? "to" : "from",
      );
      return [
        {
          key: relation,
          edge,
          types: there.types,
          any: there.any,
          peerTraits: there.traits,
          peerNames: there.names,
          matchesAny: here.any,
          external: direction === "from" && edge.allow_external === true,
          matchesBy: here.traits.filter((t) =>
            ontology.node_types[key].compose?.some((c) => c.trait === t),
          ),
        },
      ];
    })
    .sort(
      (a, b) =>
        Number(a.key.startsWith("_")) - Number(b.key.startsWith("_")) ||
        a.key.localeCompare(b.key),
    );
}

export function declaredFields(ontology: Ontology, key: string) {
  const type = ontology.node_types[key];
  type Field = {
    key: string;
    definitions: { source: string; schema: FieldSchema }[];
    required: boolean;
  };
  const result = new Map<string, Field>();
  function add(source: string, schema: ObjectSchema | undefined) {
    if (!schema) return;
    for (const part of schema.allOf ?? []) add(source, part);
    for (const key of new Set([
      ...Object.keys(schema.properties ?? {}),
      ...(schema.required ?? []),
    ])) {
      const field = result.get(key) ?? {
        key,
        definitions: [],
        required: false,
      };
      const definition = schema.properties?.[key];
      if (definition !== undefined)
        field.definitions.push({ source, schema: definition });
      if (schema.required?.includes(key)) field.required = true;
      result.set(key, field);
    }
  }
  for (const t of type.compose ?? [])
    add(t.trait, ontology.traits?.[t.trait]?.fields_schema);
  add(key, type.fields_schema);
  return [...result.values()];
}

// Preserve unsupported expressions verbatim. Only translate a whole, simple equality.
export function condition(value: unknown) {
  if (typeof value !== "string") return "";
  const simple = /^node\.fields\.([a-zA-Z_][\w]*)\s*==\s*"([^"\\]*)"$/.exec(
    value,
  );
  return simple ? simple[1] + " is “" + simple[2] + "”" : value;
}

export function requirements(ontology: Ontology, key: string) {
  const all = ontology.plugins?.["std.obligations"]?.requirements;
  return (Array.isArray(all) ? all : [])
    .map(object)
    .filter((r) => strings(r.node_types).includes(key));
}

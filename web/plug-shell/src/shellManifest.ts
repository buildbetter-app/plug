import defaults from "./default-shell.json";
import type { GraphNode, Ontology } from "./api/types";
import { nameOf } from "./model";

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}
function config(ontology?: Ontology) {
  const manifest = ontology?.plugins?.["plug.shell"];
  return manifest?.version === defaults.version ? manifest : {};
}
function placement<T extends string>(value: unknown, allowed: readonly T[], fallback: string): T {
  return allowed.find((position) => position === value) ?? (fallback as T);
}

export function shellLayout(ontology: Ontology | undefined, desktop: boolean) {
  const device = desktop ? "desktop" : "mobile";
  const layout = record(record(config(ontology).layout)[device]);
  return {
    navigation: placement(
      layout.navigation,
      desktop ? (["left", "right", "bottom", "none"] as const) : (["bottom", "none"] as const),
      defaults.layout[device].navigation,
    ),
    chat: placement(
      layout.project_chat,
      desktop ? (["left", "right", "tab", "none"] as const) : (["tab", "none"] as const),
      defaults.layout[device].project_chat,
    ),
  };
}

export function ontologyViewSettings(ontology: Ontology) {
  const view = record(config(ontology).ontology_view);
  return {
    initialType: typeof view.initial_type === "string" ? view.initial_type : defaults.ontology_view.initial_type,
    descriptions: record(view.type_descriptions),
    relationships: record(view.relationship_labels),
  };
}

export function mentionSettings(ontology: Ontology) {
  const settings = { ...defaults.mentions, ...record(config(ontology).mentions) };
  const types = settings.node_types;
  return {
    types: Array.isArray(types)
      ? new Set(types.filter((type): type is string => typeof type === "string"))
      : undefined,
    addressPrincipals: settings.address_principals !== false,
    labels: { ...defaults.mentions.label_fields, ...record(settings.label_fields) } as Record<
      string,
      unknown
    >,
  };
}
export function mentionLabel(node: GraphNode, labels: Record<string, unknown>) {
  const key = labels[node.node_type];
  const label = typeof key === "string" && node.fields[key];
  return ((typeof label === "string" && label.trim()) || nameOf(node)).replace(/\s+/g, " ").slice(0, 100);
}

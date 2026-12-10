import { useState } from "react";
import { ArrowRight } from "lucide-react";
import type { Ontology } from "../api/types";
import { Input } from "../components/ui/input";
import { typeLabel } from "../model";
import { endpoint, object, relationshipLabel } from "./schema";
import type { Direction, EdgeDeclaration } from "./schema";

export function Overview({
  ontology,
  keys,
  labels,
  onSelect,
}: {
  ontology: Ontology;
  keys: string[];
  labels: Record<string, unknown>;
  onSelect: (key: string) => void;
}) {
  const [search, setSearch] = useState("");
  const query = search.toLowerCase().trim();
  const edges = Object.entries(ontology.edge_types ?? {}).sort(
    ([a], [b]) =>
      Number(a.startsWith("_")) - Number(b.startsWith("_")) ||
      a.localeCompare(b),
  );
  function typeLink(key: string) {
    return (
      <button
        type="button"
        key={key}
        className="ontology-type-chip"
        onClick={() => onSelect(key)}
      >
        {typeLabel(ontology, key)}
      </button>
    );
  }
  function selector(edge: EdgeDeclaration, side: Direction) {
    const { any, names, traits, types } = endpoint(ontology, edge, side);
    return (
      <div className="ontology-peers">
        {any ? (
          <span>Any local type</span>
        ) : (
          <>
            {names.map(typeLink)}
            {traits.map((t) => (
              <details key={t} className="ontology-any">
                <summary>
                  Types with <code>{t}</code>
                </summary>
                <div className="ontology-peers">
                  {types
                    .filter((k) =>
                      ontology.node_types[k].compose?.some(
                        (use) => use.trait === t,
                      ),
                    )
                    .map(typeLink)}
                </div>
              </details>
            ))}
          </>
        )}
        {side === "to" && edge.allow_external && (
          <span>External reference</span>
        )}
      </div>
    );
  }
  const visible = edges.filter(([key, raw]) => {
    if (!query) return true;
    const edge = object(raw);
    const terms = [key, relationshipLabel(key, labels)];
    for (const side of ["from", "to"] as const) {
      const { types, traits, any } = endpoint(ontology, edge, side);
      terms.push(
        ...traits,
        ...types.flatMap((t) => [t, typeLabel(ontology, t)]),
      );
      if (any) terms.push("any local type");
    }
    return terms.some((term) => term.toLowerCase().includes(query));
  });
  return (
    <article className="ontology-article">
      <header className="ontology-hero">
        <div>
          <div className="ontology-meta">
            Space schema · v{ontology.version}
          </div>
          <h2>Schema overview</h2>
          <p>
            {keys.length} types · {edges.length} relationship kinds
          </p>
        </div>
      </header>
      <section aria-label="Types" className="ontology-section">
        <h3>Types</h3>
        <div className="ontology-index-types">{keys.map(typeLink)}</div>
      </section>
      <section aria-label="All relationships" className="ontology-section">
        <div className="ontology-section-head">
          <h3>All relationships</h3>
          <Input
            aria-label="Find relationships"
            placeholder="Find a type or relationship…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <p className="ontology-caption">
          Read from source to target. Each end can match any of its listed types
          or traits.
        </p>
        {visible.length > 0 ? (
          <div className="ontology-relations">
            <div aria-hidden="true" className="ontology-columns">
              <span>Source type</span>
              <span>Relationship</span>
              <span>Target type</span>
            </div>
            <ul>
              {visible.map(([key, raw]) => (
                <li key={key} className="ontology-relation ontology-triple">
                  <div>
                    <span className="sr-only">Source: </span>
                    {selector(object(raw), "from")}
                  </div>
                  <span className="ontology-predicate">
                    {relationshipLabel(key, labels)}
                    <ArrowRight aria-hidden="true" size={15} />
                  </span>
                  <div>
                    <span className="sr-only">Target: </span>
                    {selector(object(raw), "to")}
                  </div>
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="ontology-empty">
            {query
              ? "No relationships match this search."
              : "This schema declares no relationships."}
          </p>
        )}
      </section>
    </article>
  );
}

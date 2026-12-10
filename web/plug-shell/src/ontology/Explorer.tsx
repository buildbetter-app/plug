import { Fragment, useEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, ChevronDown, Code2 } from "lucide-react";
import type { Ontology } from "../api/types";
import { ontologyViewSettings } from "../shellManifest";
import { typeLabel } from "../model";
import { Button } from "../components/ui/button";
import { NativeSelect } from "../components/ui/input";
import { RailPlanReview } from "../surfaces/Reviews";
import { useWork } from "../workspace";
import {
  condition,
  connections,
  declaredFields,
  object,
  relationshipLabel,
  requirements,
  type Connection,
  type Direction,
} from "./schema";
import { Overview } from "./Overview";
import "./explorer.css";

const words = (key: string) => key.replace(/^_+/, "").replace(/[_-]+/g, " ");
const json = (value: unknown) => JSON.stringify(value, null, 2);
const sortKeys = (ontology: Ontology) =>
  Object.keys(ontology.node_types).sort(
    (a, b) =>
      Number(a.startsWith("_")) - Number(b.startsWith("_")) ||
      typeLabel(ontology, a).localeCompare(typeLabel(ontology, b)) ||
      a.localeCompare(b),
  );

function Entry({ value, children }: { value: unknown; children: string }) {
  return (
    <details className="ontology-source">
      <summary>{children}</summary>
      <pre>{json(value)}</pre>
    </details>
  );
}

function deletionText(policy: string | undefined, peer: string) {
  switch (policy ?? "detach") {
    case "detach":
      return "removes this connection";
    case "restrict":
      return "is blocked while this connection exists";
    case "cascade":
      return `also deletes the connected ${peer}`;
    default:
      return policy;
  }
}

function Connections({
  ontology,
  selected,
  pick,
  labels,
  direction,
  onDirection,
}: {
  direction?: Direction;
  onDirection: (direction: Direction) => void;
  ontology: Ontology;
  selected: string;
  pick: (type: string) => void;
  labels: Record<string, unknown>;
}) {
  const name = typeLabel(ontology, selected);
  const from = connections(ontology, selected, "from"),
    to = connections(ontology, selected, "to");
  const preferIncoming =
    !from.length ||
    (!from.some((row) => !row.matchesAny) && to.some((row) => !row.matchesAny));
  const current = direction ?? (to.length && preferIncoming ? "to" : "from");
  const incoming = current === "to";
  const rows = incoming ? to : from;
  function peers(row: Connection) {
    const options = row.types.map((type) => {
      const label = typeLabel(ontology, type);
      return type === selected ? (
        <span key={type} className="ontology-type-chip">
          {label}
        </span>
      ) : (
        <button
          type="button"
          id={
            "ontology-peer-" +
            JSON.stringify([selected, current, row.key, type])
          }
          key={type}
          title={type}
          className="ontology-type-chip"
          onClick={() => pick(type)}
        >
          {label}
        </button>
      );
    });
    const alternatives = row.any
      ? [
          <details key="local" className="ontology-any">
            <summary>Any local type</summary>
            <div className="ontology-peers">{options}</div>
          </details>,
        ]
      : options;
    if (row.external)
      alternatives.push(
        <span key="external" className="ontology-type-chip">
          External reference
        </span>,
      );
    return (
      <div className="ontology-peers">
        {alternatives.length ? (
          alternatives.map((item, i) => (
            <Fragment key={i}>
              {i > 0 && <span className="ontology-or">or</span>}
              {item}
            </Fragment>
          ))
        ) : (
          <span>No matching type</span>
        )}
      </div>
    );
  }
  const specific = rows.filter((row) => !row.matchesAny);
  const universal = rows.filter((row) => row.matchesAny);
  function relation(row: Connection) {
    const limit = incoming ? row.edge.max_in : row.edge.max_out;
    const peer =
      row.types.length === 1 && !row.external && !row.any
        ? typeLabel(ontology, row.types[0])
        : null;
    const source = incoming ? (peer ?? "record") : name;
    const target = incoming ? name : (peer ?? "record");
    const oppositeLimit = incoming ? row.edge.max_out : row.edge.max_in;
    const detailLabel =
      oppositeLimit != null
        ? `Up to ${oppositeLimit} ${incoming ? "outgoing" : "incoming"} per ${incoming ? source : target}`
        : "Connection details";
    const caption = <span className="ontology-focus-type">{name}</span>;
    return (
      <li className="ontology-relation" key={row.key}>
        <div className="ontology-triple">
          <div>
            <span className="sr-only">Source: </span>
            {incoming ? peers(row) : caption}
          </div>
          <div className="ontology-predicate">
            <span>{relationshipLabel(row.key, labels)}</span>
            <ArrowRight aria-hidden="true" size={15} />
          </div>
          <div>
            <span className="sr-only">Target: </span>
            {incoming ? caption : peers(row)}
          </div>
        </div>
        <details className="ontology-edge-detail">
          <summary>
            <ChevronDown size={13} aria-hidden="true" />
            {limit == null
              ? detailLabel
              : `Up to ${limit} ${incoming ? "incoming" : "outgoing"} per ${name}${row.any || row.types.length + Number(row.external) > 1 ? " in total" : ""}`}
            <span className="sr-only"> · {row.key}</span>
          </summary>
          <div>
            <p>
              Relationship key <code>{row.key}</code>
            </p>
            <p>
              Per source ·{" "}
              {row.edge.max_out == null
                ? "No declared maximum"
                : "At most " + row.edge.max_out}{" "}
              outgoing
            </p>
            <p>
              Per target ·{" "}
              {row.edge.max_in == null
                ? "No declared maximum"
                : "At most " + row.edge.max_in}{" "}
              incoming
            </p>
            <p>
              Deleting the source {source}{" "}
              {deletionText(row.edge.on_delete_from, "local target " + target)}.
            </p>
            <p>
              Deleting the target {target}{" "}
              {deletionText(row.edge.on_delete_to, "source " + source)}.
            </p>
            {row.edge.acyclic && (
              <p>Cycles are prohibited for this relationship.</p>
            )}
            {row.peerTraits.length > 0 && (
              <p>
                Eligible {incoming ? "sources" : "targets"} match{" "}
                {[
                  ...row.peerNames.map((t) => typeLabel(ontology, t)),
                  ...row.peerTraits.map((t) => "any type with " + t),
                ].join(" or ")}
                .
              </p>
            )}
            {row.matchesAny && (
              <p>
                Any local type matches the {incoming ? "target" : "source"} of
                this relationship.
              </p>
            )}
            {row.matchesBy.length > 0 && (
              <p>
                {name} matches the {incoming ? "target" : "source"} because it
                uses {row.matchesBy.join(" or ")}.
              </p>
            )}
            {row.edge.external_pattern && (
              <p>
                External reference pattern{" "}
                <code>{row.edge.external_pattern}</code>
              </p>
            )}
            <Entry value={row.edge}>Relationship JSON</Entry>
          </div>
        </details>
      </li>
    );
  }
  return (
    <section aria-label="Connections" className="ontology-section">
      <div className="ontology-section-head">
        <h3 tabIndex={-1} data-part="connections">
          Connections
        </h3>
        <div
          role="group"
          aria-label="Relationship direction"
          className="ontology-segment"
        >
          {(["from", "to"] as const).map((d) => (
            <button
              type="button"
              key={d}
              aria-pressed={d === current}
              onClick={() => onDirection(d)}
            >
              {d === "from" ? "From " : "To "}
              {name} <span>{d === "from" ? from.length : to.length}</span>
            </button>
          ))}
        </div>
      </div>
      <p className="ontology-caption">
        These rows show which types fit each relationship. Creating a connection
        also depends on permissions and rules.
      </p>
      {rows.length ? (
        <div className="ontology-relations">
          <div className="ontology-columns" aria-hidden="true">
            <span>Source type</span>
            <span>Relationship</span>
            <span>Target type</span>
          </div>
          <ul>{specific.map(relation)}</ul>
          {!!universal.length && (
            <details
              className="ontology-universal"
              key={current}
              open={!specific.length}
            >
              <summary>
                Relationships for any {incoming ? "target" : "source"} type ·{" "}
                {universal.length}
              </summary>
              <ul>{universal.map(relation)}</ul>
            </details>
          )}
        </div>
      ) : (
        <p className="ontology-empty">
          No {incoming ? "incoming" : "outgoing"} relationships are declared for{" "}
          {name}.
        </p>
      )}
    </section>
  );
}

export default function Explorer({
  selected,
  onSelect,
  direction,
  onDirection,
  overview = false,
  onOverview,
}: {
  overview?: boolean;
  onOverview: () => void;
  selected?: string;
  onSelect: (key: string, source?: string) => void;
  direction?: Direction;
  onDirection: (direction: Direction) => void;
}) {
  const { graph } = useWork();
  const { ontology } = graph;
  const settings = ontologyViewSettings(ontology);
  const keys = sortKeys(ontology);
  const preferred = settings.initialType;
  const key = selected ?? (keys.includes(preferred) ? preferred : keys[0]);
  const [openedEditor, setOpenedEditor] = useState(false);
  const [mode, setMode] = useState<"explore" | "json">("explore");
  const title = useRef<HTMLHeadingElement>(null);
  const article = useRef<HTMLElement>(null);
  function jump(id: string) {
    article.current
      ?.querySelector<HTMLElement>('[data-part="' + id + '"]')
      ?.focus();
  }
  const previous = history.state?.ontologySource;
  useEffect(() => {
    function restoreFocus() {
      const origin = history.state?.ontologyFocus;
      requestAnimationFrame(() => {
        const control =
          typeof origin === "string" ? document.getElementById(origin) : null;
        (control ?? title.current)?.focus();
      });
    }
    window.addEventListener("popstate", restoreFocus);
    return () => window.removeEventListener("popstate", restoreFocus);
  }, []);
  function pick(type: string) {
    const focusId = document.activeElement?.id;
    if (focusId)
      history.replaceState({ ...history.state, ontologyFocus: focusId }, "");
    onSelect(type, overview ? "Schema overview" : typeLabel(ontology, key));
    requestAnimationFrame(() => title.current?.focus());
  }
  const type = keys.includes(key) ? ontology.node_types[key] : undefined;
  const fields = type ? declaredFields(ontology, key) : [];
  const rules = requirements(ontology, key);
  const description =
    settings.descriptions[key] ?? object(type?.fields_schema).description;
  return (
    <div className="ontology-explorer">
      <div className="ontology-toolbar">
        <label className="ontology-chooser">
          Type{" "}
          <NativeSelect
            value={overview ? "" : (key ?? "")}
            onChange={(e) => onSelect(e.target.value)}
            disabled={!keys.length || mode === "json"}
          >
            {(overview || !type) && (
              <option value={overview ? "" : (key ?? "")} disabled>
                Choose a type
              </option>
            )}
            {keys.map((k) => (
              <option key={k} value={k}>
                {typeLabel(ontology, k)}
              </option>
            ))}
          </NativeSelect>
        </label>
        <Button
          size="sm"
          variant="outline"
          aria-pressed={mode === "json"}
          onClick={() => {
            setOpenedEditor(true);
            setMode(mode === "explore" ? "json" : "explore");
          }}
        >
          <Code2 />
          {mode === "json" ? "Back to explorer" : "Review JSON"}
        </Button>
      </div>
      {openedEditor && (
        <div hidden={mode !== "json"}>
          <RailPlanReview />
        </div>
      )}
      {mode === "explore" &&
        (overview ? (
          <Overview
            ontology={ontology}
            keys={keys}
            labels={settings.relationships}
            onSelect={pick}
          />
        ) : !type ? (
          <p className="ontology-empty">
            {keys.length ? (
              <>
                This schema has no type named <code>{selected}</code>. Choose a
                type above to explore it.
              </>
            ) : (
              "This ontology declares no types."
            )}
          </p>
        ) : (
          <article ref={article} className="ontology-article">
            <header className="ontology-hero">
              <div>
                {typeof previous === "string" && (
                  <button
                    className="ontology-return"
                    type="button"
                    onClick={() => history.back()}
                  >
                    <ArrowLeft size={14} />
                    Back to {previous}
                  </button>
                )}
                <button
                  type="button"
                  className="ontology-overview-link"
                  onClick={onOverview}
                >
                  Schema overview
                </button>
                <span className="ontology-meta"> / v{ontology.version}</span>
                <h2 tabIndex={-1} ref={title}>
                  {typeLabel(ontology, key)}
                </h2>
                {typeof description === "string" && <p>{description}</p>}
              </div>
              <code>{key}</code>
            </header>
            <nav className="ontology-jumps" aria-label="Type sections">
              <button type="button" onClick={() => jump("connections")}>
                Connections
              </button>
              <button type="button" onClick={() => jump("fields")}>
                Fields · {fields.length}
              </button>
              {rules.length > 0 && (
                <button type="button" onClick={() => jump("requirements")}>
                  Decision requirements · {rules.length}
                </button>
              )}
              {!!type.compose?.length && (
                <button type="button" onClick={() => jump("traits")}>
                  Traits · {type.compose.length}
                </button>
              )}
            </nav>
            <Connections
              key={key}
              ontology={ontology}
              selected={key}
              pick={pick}
              labels={settings.relationships}
              direction={direction}
              onDirection={onDirection}
            />
            <section className="ontology-section" aria-label="Fields">
              <div className="ontology-section-head">
                <h3 tabIndex={-1} data-part="fields">
                  Fields
                </h3>
                <span>{fields.length} declared in this document</span>
              </div>
              {fields.length ? (
                <table className="ontology-fields">
                  <thead>
                    <tr>
                      <th>Field</th>
                      <th>Type</th>
                      <th>Requirement</th>
                    </tr>
                  </thead>
                  <tbody>
                    {fields.map((f) => {
                      const schema = f.definitions[0]?.schema;
                      const shape =
                        f.definitions.length === 1 &&
                        (Array.isArray(schema?.type)
                          ? schema.type.join(" or ")
                          : schema?.type || (schema?.enum && "enum"));
                      return (
                        <tr key={f.key}>
                          <td>
                            <details>
                              <summary>{schema?.title || words(f.key)}</summary>
                              <code>{f.key}</code>
                              {f.definitions.map((d, i) => (
                                <div key={i}>
                                  <p>Declared by {d.source}</p>
                                  <pre>{json(d.schema)}</pre>
                                </div>
                              ))}
                            </details>
                          </td>
                          <td>
                            {shape ||
                              (f.definitions.length > 1
                                ? "Combined constraints"
                                : "Unspecified")}
                          </td>
                          <td>{f.required ? "Required" : "Not listed"}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <p className="ontology-empty">No fields declared here.</p>
              )}
            </section>
            {rules.length > 0 && (
              <section
                className="ontology-section"
                aria-label="Decision requirements"
              >
                <div className="ontology-section-head">
                  <h3 tabIndex={-1} data-part="requirements">
                    Decision requirements
                  </h3>
                </div>
                <p className="ontology-caption">
                  An update must pass every rule whose conditions it enters.
                </p>
                {[...new Set(rules.map((r) => String(r.enforced_when)))].map(
                  (trigger) => (
                    <div className="ontology-rule" key={trigger}>
                      <h4>When {condition(trigger)}</h4>
                      {rules
                        .filter((r) => r.enforced_when === trigger)
                        .sort(
                          (a, b) =>
                            Number(!!a.applies_when) - Number(!!b.applies_when),
                        )
                        .map((r, i) => (
                          <div
                            className="ontology-rule-case"
                            key={String(r.id ?? i)}
                          >
                            <strong>
                              {typeof r.applies_when === "string"
                                ? "If " + condition(r.applies_when)
                                : "For every " + typeLabel(ontology, key)}
                            </strong>
                            <span className="ontology-policy">
                              {words(String(r.policy_key ?? ""))}
                            </span>
                            <p>
                              {r.mode === "must_be_satisfied"
                                ? "At least one decision under this policy must be satisfied. Dismissal alone does not count. Each other decision must be satisfied or superseded by a chain ending in a satisfied decision."
                                : r.mode === "none_unanswered"
                                  ? "Any pending or vetoed decision under this policy blocks the update. This rule allows zero decisions, or decisions that are all satisfied or dismissed."
                                  : String(r.mode)}
                            </p>
                            <Entry value={r}>Rule JSON</Entry>
                          </div>
                        ))}
                    </div>
                  ),
                )}
              </section>
            )}
            {!!type.compose?.length && (
              <section className="ontology-section" aria-label="Traits">
                <div className="ontology-section-head">
                  <h3 tabIndex={-1} data-part="traits">
                    Traits
                  </h3>
                </div>
                {type.compose.map((t) => (
                  <details className="ontology-source" key={t.trait}>
                    <summary>{t.trait}</summary>
                    <p>
                      {ontology.traits?.[t.trait]
                        ? "Defined in this schema."
                        : "The trait definition is supplied outside this document."}
                    </p>
                    <Entry value={t}>Configuration on this type</Entry>
                    {ontology.traits?.[t.trait] && (
                      <Entry value={ontology.traits[t.trait]}>
                        Trait definition
                      </Entry>
                    )}
                  </details>
                ))}
              </section>
            )}
            <Entry value={type}>Type JSON</Entry>
          </article>
        ))}
    </div>
  );
}

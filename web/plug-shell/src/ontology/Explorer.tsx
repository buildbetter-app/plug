import { useRef, useState } from "react";
import { ArrowRight, ChevronDown, Code2 } from "lucide-react";
import type { Ontology } from "../api/types";
import { ontologyViewSettings } from "../shellManifest";
import { typeLabel } from "../model";
import { Button } from "../components/ui/button";
import { NativeSelect } from "../components/ui/input";
import { RailPlanReview } from "../surfaces/Reviews";
import { useWork } from "../workspace";
import { condition, connections, declaredFields, object, requirements, type Connection, type Direction } from "./schema";
import "./explorer.css";

const words = (key: string) => key.replace(/^_+/, "").replace(/[_-]+/g, " ");
const json = (value: unknown) => JSON.stringify(value, null, 2);
const sortKeys = (ontology: Ontology) => Object.keys(ontology.node_types).sort((a, b) =>
  Number(a.startsWith("_")) - Number(b.startsWith("_")) || typeLabel(ontology, a).localeCompare(typeLabel(ontology, b)) || a.localeCompare(b));

function Entry({ value, children }: { value: unknown; children: string }) {
  return <details className="ontology-source"><summary>{children}</summary><pre>{json(value)}</pre></details>;
}

function Connections({ ontology, selected, pick, labels }: {
  ontology: Ontology; selected: string; pick: (type: string) => void; labels: Record<string, unknown>;
}) {
  const [direction, setDirection] = useState<Direction>("from");
  const name = typeLabel(ontology, selected);
  const from = connections(ontology, selected, "from"), to = connections(ontology, selected, "to");
  const rows = direction === "from" ? from : to;
  const incoming = direction === "to";
  function peers(row: Connection) {
    const options = row.types.map(type => {
      const label = typeLabel(ontology, type);
      return type === selected ? <span key={type} className="ontology-type-chip">{label}</span> :
        <button type="button" key={type} title={type} className="ontology-type-chip" onClick={() => pick(type)}>{label}</button>;
    });
    return <div className="ontology-peers">
      {row.any ? <span>Any local type</span> : options}
      {row.external && <span className="ontology-type-chip">External reference</span>}
      {!row.any && !row.types.length && !row.external && <span>No matching type</span>}
    </div>;
  }
  return <section aria-label="Connections" className="ontology-section">
    <div className="ontology-section-head"><h3 tabIndex={-1} data-part="connections">Connections</h3>
      <div role="group" aria-label="Relationship direction" className="ontology-segment">
        {(["from", "to"] as const).map(d => <button type="button" key={d} aria-pressed={d === direction} onClick={() => setDirection(d)}>
          {d === "from" ? "From " : "To "}{name} <span>{d === "from" ? from.length : to.length}</span>
        </button>)}
      </div>
    </div>
    <p className="ontology-caption">Declared connections between types. Actions on individual records also depend on rules and permissions.</p>
    {rows.length ? <div className="ontology-relations">
      <div className="ontology-columns" aria-hidden="true"><span>Source type</span><span>Relationship</span><span>Target type</span></div>
      {rows.map(row => {
        const display = labels[row.key];
        const limit = incoming ? row.edge.max_in : row.edge.max_out;
        const caption = <span className="ontology-focus-type">{name}</span>;
        return <div className="ontology-relation" key={row.key}>
          <div className="ontology-triple" aria-label={incoming ? "Incoming relationship" : "Outgoing relationship"}>
            {incoming ? peers(row) : caption}
            <div className="ontology-predicate"><span>{typeof display === "string" ? display : words(row.key)}</span><ArrowRight aria-label="to" size={15} /></div>
            {incoming ? caption : peers(row)}
          </div>
          <details className="ontology-edge-detail"><summary><ChevronDown size={13} aria-hidden="true" />
            {limit == null ? "Connection details" : `Up to ${limit} ${incoming ? "incoming" : "outgoing"} per ${name}`}
          </summary><div>
            <p>Relationship key <code>{row.key}</code></p>
            <p>Per source · {row.edge.max_out == null ? "No declared maximum" : "At most " + row.edge.max_out} outgoing</p>
            <p>Per target · {row.edge.max_in == null ? "No declared maximum" : "At most " + row.edge.max_in} incoming</p>
            {row.edge.acyclic && <p>Cycles are prohibited for this relationship.</p>}
            {row.matchesBy.length > 0 && <p>{name} qualifies through {row.matchesBy.join(", ")}.</p>}
            {row.edge.external_pattern && <p>External reference pattern <code>{row.edge.external_pattern}</code></p>}
            <Entry value={row.edge}>Relationship JSON</Entry>
          </div></details>
        </div>;
      })}
    </div> : <p className="ontology-empty">No {incoming ? "incoming" : "outgoing"} relationships are declared for {name}.</p>}
  </section>;
}

export default function Explorer({ selected, onSelect }: { selected?: string; onSelect: (key: string) => void }) {
  const { graph } = useWork();
  const { ontology } = graph;
  const settings = ontologyViewSettings(ontology);
  const keys = sortKeys(ontology);
  const preferred = settings.initialType;
  const key = selected && keys.includes(selected) ? selected : keys.includes(preferred) ? preferred : keys[0];
  const [openedEditor, setOpenedEditor] = useState(false);
  const [mode, setMode] = useState<"explore" | "json">("explore");
  const title = useRef<HTMLHeadingElement>(null);
  const article = useRef<HTMLElement>(null);
  function jump(id: string) { article.current?.querySelector<HTMLElement>('[data-part="' + id + '"]')?.focus(); }
  const pick = (type: string) => { onSelect(type); requestAnimationFrame(() => title.current?.focus()); };
  const type = ontology.node_types[key];
  const fields = type ? declaredFields(ontology, key) : [];
  const rules = requirements(ontology, key);
  const description = settings.descriptions[key] ?? object(type?.fields_schema).description;
  return <div className="ontology-explorer">
    <div className="ontology-toolbar">
      <label className="ontology-chooser">Type <NativeSelect value={key ?? ""} onChange={e => onSelect(e.target.value)} disabled={!keys.length || mode === "json"}>
        {keys.map(k => <option key={k} value={k}>{typeLabel(ontology, k)}</option>)}
      </NativeSelect></label>
      <Button size="sm" variant="outline" aria-pressed={mode === "json"} onClick={() => { setOpenedEditor(true); setMode(mode === "explore" ? "json" : "explore"); }}>
        <Code2 />{mode === "json" ? "Back to explorer" : "Review JSON"}
      </Button>
    </div>
    {openedEditor && <div hidden={mode !== "json"}><RailPlanReview /></div>}
    {mode === "explore" && (!type ? <p className="ontology-empty">This ontology declares no types.</p> :
      <article ref={article} className="ontology-article">
        <header className="ontology-hero">
          <div><div className="ontology-meta">Space schema · v{ontology.version}</div>
            <h2 tabIndex={-1} ref={title}>{typeLabel(ontology, key)}</h2>
            {typeof description === "string" && <p>{description}</p>}
          </div>
          <code>{key}</code>
        </header>
        <nav className="ontology-jumps" aria-label="Type sections">
          <button type="button" onClick={() => jump("connections")}>Connections</button>
          <button type="button" onClick={() => jump("fields")}>Fields · {fields.length}</button>
          {rules.length > 0 && <button type="button" onClick={() => jump("requirements")}>Decision requirements · {rules.length}</button>}
          {!!type.compose?.length && <button type="button" onClick={() => jump("traits")}>Traits · {type.compose.length}</button>}
        </nav>
        <Connections key={key} ontology={ontology} selected={key} pick={pick} labels={settings.relationships} />
        <section className="ontology-section" aria-label="Fields">
          <div className="ontology-section-head"><h3 tabIndex={-1} data-part="fields">Fields</h3><span>{fields.length} declared</span></div>
          {fields.length ? <table className="ontology-fields"><thead><tr><th>Field</th><th>Type</th><th>Requirement</th></tr></thead><tbody>
            {fields.map(f => {
              const schema = f.definitions[0]?.schema;
              const shape = f.definitions.length === 1 && (Array.isArray(schema?.type) ? schema.type.join(" or ") : schema?.type || (schema?.enum && "enum"));
              return <tr key={f.key}><td><details><summary>{schema?.title || words(f.key)}</summary>
                <code>{f.key}</code>
                {f.definitions.map((d, i) => <div key={i}><p>Declared by {d.source}</p><pre>{json(d.schema)}</pre></div>)}
              </details></td><td>{shape || (f.definitions.length > 1 ? "Combined constraints" : "Unspecified")}</td>
                <td>{f.required ? "Required" : "Not listed"}</td></tr>;
            })}
          </tbody></table> : <p className="ontology-empty">No fields declared here.</p>}
        </section>
        {rules.length > 0 && <section className="ontology-section" aria-label="Decision requirements">
          <div className="ontology-section-head"><h3 tabIndex={-1} data-part="requirements">Decision requirements</h3></div>
          {rules.map((r, i) => <div className="ontology-rule" key={String(r.id ?? i)}>
            <h4>{words(String(r.id ?? r.policy_key ?? "Decision rule"))}</h4>
            <p>{r.mode === "must_be_satisfied" ? "Requires a satisfied decision" : r.mode === "none_unanswered" ? "Every matching decision must be satisfied or dismissed" : String(r.mode)} · {words(String(r.policy_key ?? ""))}</p>
            {r.applies_when && typeof r.applies_when === "string" ? <p>Applies when {condition(r.applies_when)}</p> : null}
            {typeof r.enforced_when === "string" && <p>Enforced when {condition(r.enforced_when)}</p>}
            <Entry value={r}>Rule JSON</Entry>
          </div>)}
        </section>}
        {!!type.compose?.length && <section className="ontology-section" aria-label="Traits"><div className="ontology-section-head"><h3 tabIndex={-1} data-part="traits">Traits</h3></div>
          {type.compose.map(t => <Entry key={t.trait} value={{...ontology.traits?.[t.trait], ...t}}>{t.trait}</Entry>)}
        </section>}
        <Entry value={type}>Type JSON</Entry>
      </article>)}
  </div>;
}

// Package ontology compiles project workflows and evaluates their fixed rules.
// It performs no I/O. Callers supply observations from their tracked snapshot
// and recheck graph facts in the write transaction.
package ontology

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"

	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

type Category string

const (
	Triage    Category = "triage"
	Backlog   Category = "backlog"
	Unstarted Category = "unstarted"
	Started   Category = "started"
	Completed Category = "completed"
	Canceled  Category = "canceled"
	// Native Beads categories retain their original wire spelling. Their
	// behavior is shared with the corresponding kernel category, never inferred
	// from a status name.
	Active Category = "active"
	WIP    Category = "wip"
	Done   Category = "done"
	Frozen Category = "frozen"
)

func (c Category) Terminal() bool      { return c.Completed() || c == Canceled }
func (c Category) ReadyEligible() bool { return c == Unstarted || c == Active }
func (c Category) Started() bool       { return c == Started || c == WIP }
func (c Category) Completed() bool     { return c == Completed || c == Done }
func (c Category) Backlog() bool       { return c == Backlog || c == Frozen }

type Outcome string

const (
	Success Outcome = "success"
	Failure Outcome = "failure"
)

type Slot string

const (
	Claim  Slot = "claim"
	Close  Slot = "close"
	Reopen Slot = "reopen"
	Fail   Slot = "fail"
	Cancel Slot = "cancel"
	Defer  Slot = "defer"
)

type GuardKind string

const (
	FieldEquals      GuardKind = "field_equals"
	FieldsRequired   GuardKind = "fields_required"
	EvidenceRequired GuardKind = "evidence_required"
	NoOpenChildren   GuardKind = "no_open_children"
	NoOpenBlockers   GuardKind = "no_open_blockers"
	NotTemplate      GuardKind = "not_template"
	GatesResolved    GuardKind = "gates_resolved"
	Permission       GuardKind = "permission"
)

// Allocator declares the one store-wide policy. The host supplies the implementation
// of a trusted prefix resolver; an ontology cannot install executable code.
type Allocator struct {
	DefaultPrefix  *string `json:"default_prefix"`
	IDShape        string  `json:"id_shape"`
	IDMinLength    int     `json:"id_min_length"`
	PrefixResolver string  `json:"prefix_resolver"`
}

// Document definitions are replaced whole by key, never recursively merged.
// Fixed v1 templates, priorities, dependencies and role policy are intentionally
// absent: Decode refuses attempts to configure those kernel-owned definitions.
type Document struct {
	Allocator *Allocator          `json:"allocator,omitempty"`
	Statuses  map[string]Status   `json:"statuses,omitempty"`
	Workflows map[string]Workflow `json:"workflows,omitempty"`
	Types     map[string]Type     `json:"types,omitempty"`
	// EdgeKinds declares typed properties and optional indexes for graph
	// relations.  An omitted map preserves the pre-edge-property ontology
	// bytes and therefore remains backward compatible with existing ledgers.
	EdgeKinds      map[string]EdgeKind      `json:"edge_kinds,omitempty"`
	GateKinds      map[string]GateKind      `json:"gate_kinds,omitempty"`
	ScopeTypes     map[string]ScopeType     `json:"scope_types,omitempty"`
	ScopeRelations map[string]ScopeRelation `json:"scope_relations,omitempty"`
}

type Status struct {
	Name     string   `json:"name"`
	Category Category `json:"category"`
	Outcome  Outcome  `json:"outcome,omitempty"`
	Archived bool     `json:"archived,omitempty"`
}

type Workflow struct {
	ReadyOrder  []SortField     `json:"ready_order,omitempty"`
	Statuses    []string        `json:"statuses,omitempty"`
	Initial     string          `json:"initial,omitempty"`
	Slots       map[Slot]string `json:"slots,omitempty"`
	Transitions []Rule          `json:"transitions,omitempty"`
	Archived    bool            `json:"archived,omitempty"`
}

type Rule struct {
	From   []string `json:"from,omitempty"` // omitted means any different workflow status
	To     string   `json:"to"`
	Guards []Guard  `json:"guards,omitempty"`
}

type Guard struct {
	Field  string    `json:"field,omitempty"`
	Value  any       `json:"value,omitempty"`
	Kind   GuardKind `json:"kind"`
	Fields []string  `json:"fields,omitempty"`
	Kinds  []string  `json:"kinds,omitempty"` // evidence or gate kinds
}

type SortField struct {
	Field     string `json:"field"`
	Direction string `json:"direction"`
}

type Type struct {
	ReadyOrder    []SortField      `json:"ready_order,omitempty"`
	Name          string           `json:"name"`
	Workflow      string           `json:"workflow"`
	Fields        map[string]Field `json:"fields,omitempty"`
	ReadyEligible *bool            `json:"ready_eligible,omitempty"` // nil infers eligibility from category
	Archived      bool             `json:"archived,omitempty"`
}

// EdgeKind is an ontology-owned relation schema. Properties use the same
// primitive field vocabulary as node type fields. Indexes are opt-in and are
// interpreted by storage through the generic relation/property key seam.
type EdgeKind struct {
	Name       string              `json:"name"`
	Properties map[string]Field    `json:"properties,omitempty"`
	Indexes    []EdgePropertyIndex `json:"indexes,omitempty"`
	Archived   bool                `json:"archived,omitempty"`
}

// EdgePropertyIndex identifies one canonical property predicate that storage
// may materialize. It carries no relation semantics by itself. A scope or
// cardinality rule must bind the declared edge kind separately.
type EdgePropertyIndex struct {
	Name      string         `json:"name"`
	Key       []string       `json:"key,omitempty"`
	Predicate map[string]any `json:"predicate,omitempty"`
	Include   []string       `json:"include,omitempty"`
	// Property is a compatibility shorthand for a single equality predicate.
	// New declarations should use Predicate with a properties.<name> path.
	Property string `json:"property,omitempty"`
}

// CloneEdgeIndexes detaches the compiler's JSON predicate trees from mutable
// caller and transaction state.
func CloneEdgeIndexes(indexes []EdgePropertyIndex) []EdgePropertyIndex {
	copy := slices.Clone(indexes)
	for i, index := range copy {
		copy[i].Key = slices.Clone(index.Key)
		copy[i].Include = slices.Clone(index.Include)
		copy[i].Predicate = maps.Clone(index.Predicate)
		for path, value := range index.Predicate {
			copy[i].Predicate[path] = cloneEdgeValue(value)
		}
	}
	return copy
}

func cloneEdgeValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		copy := maps.Clone(value)
		for k, v := range value {
			copy[k] = cloneEdgeValue(v)
		}
		return copy
	case []any:
		copy := slices.Clone(value)
		for i, v := range value {
			copy[i] = cloneEdgeValue(v)
		}
		return copy
	case []string:
		return slices.Clone(value)
	case json.RawMessage:
		return slices.Clone(value)
	default:
		return value
	}
}

// GateKind describes the resolver and counting policy for a graph gate. The
// resolver is intentionally an opaque plugin identity except for the built-in
// manual resolver, whose approval semantics are implemented by core. Params
// is open so a resolver can retain its own configuration; core consumes only
// min_approvals for manual gates.
type GateKind struct {
	Resolver  string         `json:"resolver"`
	Params    map[string]any `json:"params,omitempty"`
	Count     string         `json:"count,omitempty"` // humans or principals
	Timeout   string         `json:"timeout,omitempty"`
	OnTimeout string         `json:"on_timeout,omitempty"`
	Archived  bool           `json:"archived,omitempty"`
}

// Field is a deliberately small typed schema, not an executable expression.
type Field struct {
	Type     string   `json:"type"` // string, integer, number, boolean, enum, strings
	Values   []string `json:"values,omitempty"`
	Required bool     `json:"required,omitempty"`
	Default  any      `json:"default,omitempty"`
	Minimum  *int64   `json:"minimum,omitempty"`
	Maximum  *int64   `json:"maximum,omitempty"`
	Owner    string   `json:"owner,omitempty"` // installed mutator identity
}

// PluginCatalog names available field owners; compilation marks a type with
// an unavailable owner degraded, so runtime writes fail closed.
type PluginCatalog map[string]bool

type Problem struct {
	Code    model.ErrorCode `json:"code"`
	Path    string          `json:"path"`
	Message string          `json:"message"`
}

type Violation struct {
	Code    model.ErrorCode `json:"code"`
	Field   string          `json:"field,omitempty"`
	Guard   GuardKind       `json:"guard,omitempty"`
	Message string          `json:"message"`
	// Reason, Path and Action classify a provisional edition-2 refusal of an
	// owned type (Edition2Details lifts them into public error details). An
	// edition-1 violation leaves them empty, so its encoding is unchanged.
	Reason string `json:"reason,omitempty"`
	Path   string `json:"path,omitempty"`
	Action string `json:"action,omitempty"`
}

// BeadState is an ontology view of a record, not a second storage model.
// Metadata is deliberately separate and never accepted as a typed field.
// BeadState is the ontology view of a record. Fields preserves raw priority and
// template alongside custom typed fields; Status is extracted by the adapter.
type BeadState struct {
	ID       string         `json:"id,omitempty"`
	Project  string         `json:"project,omitempty"`
	Type     string         `json:"type"`
	Status   string         `json:"status"`
	Template bool           `json:"template,omitempty"`
	Fields   map[string]any `json:"fields,omitempty"`
}

// GuardFacts are authoritative observations, not client-provided arguments.
// Nil means unobserved and fails a guard that needs the fact. Evidence and
// Gates map kind -> observed satisfied; a missing kind is unobserved/unsatisfied.
// The permission result must be for action transition and the target status.
type GuardFacts struct {
	// TargetStatus comes only from a typed create/close operation or trusted
	// named lifecycle lowering, never from a generic fields.status patch.
	TargetStatus   *string
	NoOpenChildren *bool
	NoOpenBlockers *bool
	Evidence       map[string]bool
	Gates          map[string]bool
	AuthzInstalled bool
	Permission     *bool
	SetBy          map[string]string // fields.<key> -> mutator identity
	Touched        model.FieldSet    // trusted operation paths, including same-value status patches
	// Action is the trusted typed action of a node.transition write
	// (WriteMeta.Action); it is empty for every other method.
	Action string
	// RequestTouched lists the paths the caller's own request wrote: setter
	// "request" plus the operation's own patch paths, even when a later
	// operation restored the value. Trusted host writes (for example the
	// generated gate expansion) and mutator writes are excluded. Only the
	// edition-2 owned-type rules consult it.
	RequestTouched model.FieldSet
}

type Effective struct {
	document          Document
	degraded          map[string]bool
	legacyTypes       map[string]Type
	migrationRevision model.Revision
	// edition2 is the provisional generalized-ontology V1 extension layer.
	// It is attached by Snapshot.WithEdition2 and copied with the value.
	edition2 *edition2.Catalog
	// edition2G is the compiled Format-G catalog attached by
	// Snapshot.WithEdition2G. When non-nil, the store runs exclusively in
	// Edition-2 G mode.
	edition2G *edition2.Catalog
}

// legacyBeadFields describes the fixed fields of the historical ledger format.
func legacyBeadFields() map[string]Field {
	return map[string]Field{
		legacyRankField: {Type: "integer", Default: json.Number("2"), Minimum: int64ptr(0), Maximum: int64ptr(4)},
		legacyFlagField: {Type: "boolean", Default: false},
	}
}

// Pre-R records may carry the fixed fields on every type. Clone only the types
// and field maps that need an implicit declaration; preserve the authored image.
func legacyBeadTypes(types map[string]Type) map[string]Type {
	fixed := legacyBeadFields()
	var legacy map[string]Type
	for name, typ := range types {
		var fields map[string]Field
		for key, declaration := range fixed {
			if authored, present := typ.Fields[key]; present && sameValue(authored, declaration) {
				continue
			}
			if fields == nil {
				fields = make(map[string]Field, len(typ.Fields)+len(fixed))
				maps.Copy(fields, typ.Fields)
			}
			fields[key] = declaration
		}
		if fields == nil {
			continue
		}
		if legacy == nil {
			legacy = maps.Clone(types)
		}
		typ.Fields = fields
		legacy[name] = typ
	}
	return legacy
}

// LegacyBeadsRestore supplies the compiled D25 field view for a historical image.
func (e Effective) LegacyBeadsRestore() Effective {
	e.migrationRevision = ""
	if e.legacyTypes != nil {
		e.document.Types = e.legacyTypes
	}
	return e
}

// ForRuntime selects the field contract for the protected source's migration
// revision. Effective.Document on the original view retains the exact declarations.
func (e Effective) ForRuntime() Effective {
	if e.Edition2Mode() {
		return e
	}
	if !e.LegacyContract() {
		return e
	}
	return e.LegacyBeadsRestore()
}

// LegacyContract reports whether the protected source predates its cutover.
func (e Effective) LegacyContract() bool {
	if e.Edition2Mode() {
		return e.gLegacyContract()
	}
	return e.migrationRevision == ""
}

// BeforeFieldMigration selects the historical decoder for persisted rows.
// A record written at the cutover revision already uses the declared contract.
func (e Effective) BeforeFieldMigration(at model.Revision) bool {
	if e.LegacyContract() {
		return true
	}
	if e.migrationRevision == "" {
		return false
	}
	order, err := at.Compare(e.migrationRevision)
	return err == nil && order < 0
}

// ForStoredRevision selects the field table that encoded a persisted image.
func (e Effective) ForStoredRevision(at model.Revision) Effective {
	if e.Edition2Mode() {
		return e
	}
	if e.BeforeFieldMigration(at) {
		return e.LegacyBeadsRestore()
	}
	return e
}

type Snapshot struct {
	coverageRevision  model.Revision
	base              Effective
	projects          map[string]Effective
	digest            string
	migrationRevision model.Revision
	edition2Env       *edition2.Envelope
}

// HasEdgeKinds includes archived declarations because records using an
// archived kind still require validation.
func (e Effective) HasEdgeKinds() bool {
	if e.Edition2Mode() {
		return len(e.edition2G.EdgeKinds) != 0
	}
	return len(e.document.EdgeKinds) != 0
}

// HasEdgeKinds covers the base and every effective project override.
func (s Snapshot) HasEdgeKinds() bool {
	if s.base.HasEdgeKinds() {
		return true
	}
	for _, e := range s.projects {
		if e.HasEdgeKinds() {
			return true
		}
	}
	return false
}

// AtSourceRevision binds authored definitions to the observed protected row.
// Its migration marker is the only authority to change the field contract.
func (s Snapshot) AtSourceRevision(observed model.Revision, marker *model.Revision) (Snapshot, []Problem) {
	return s.atRevision(observed, marker, true)
}

func (s Snapshot) atRevision(observed model.Revision, marker *model.Revision, requireStorage bool) (Snapshot, []Problem) {
	check := unmarkedSourceProblems
	s.migrationRevision = ""
	if marker != nil {
		order, err := marker.Compare(observed)
		if err != nil || marker.IsZero() || order > 0 {
			return Snapshot{}, []Problem{{Code: "invalid_params", Path: "migrationRevision", Message: "migrationRevision must be positive and no later than the protected source revision"}}
		}
		s.migrationRevision = model.Revision(marker.String())
		check = markedBehaviorProblems
	}
	sourceProblems := func(doc Document, path string) []Problem {
		problems := check(doc, path)
		if !requireStorage {
			return problems
		}
		if (Effective{document: doc}).RequiresScopeCoverage() {
			problems = append(problems, Problem{Code: model.CodeUnsupported, Path: path, Message: "durable scope coverage is unavailable"})
		}
		// Endpoint coverage cannot certify an index added to an existing
		// graph. A protected source can activate indexes only once storage
		// builds and publishes coverage for the exact definition/generation.
		for _, name := range keys(doc.EdgeKinds) {
			edge := doc.EdgeKinds[name]
			if !edge.Archived && len(edge.Indexes) > 0 {
				problems = append(problems, Problem{
					Code: model.CodeUnsupported, Path: path + ".edge_kinds." + name + ".indexes",
					Message: "durable edge property index coverage is unavailable",
				})
			}
		}
		return problems
	}
	problems := sourceProblems(s.base.document, "base")
	for _, project := range keys(s.projects) {
		problems = append(problems, sourceProblems(s.projects[project].document, "projects."+project)...)
	}
	if len(problems) != 0 {
		return Snapshot{}, problems
	}
	return s, nil
}

func unmarkedSourceProblems(doc Document, path string) []Problem {
	var problems []Problem
	if doc.Allocator != nil {
		problems = append(problems, Problem{Code: "invalid_params", Path: path + ".allocator", Message: "declaring an allocator requires a published migration revision"})
	}
	if HasDeclaredBehavior(doc) {
		problems = append(problems, Problem{Code: "invalid_params", Path: path, Message: "declared ordering and field comparisons require a published migration revision"})
	}
	fixed := legacyBeadFields()
	fixedKeys := keys(fixed)
	for _, name := range keys(doc.Types) {
		fields := doc.Types[name].Fields
		for _, key := range fixedKeys {
			if field, ok := fields[key]; ok && !sameValue(field, fixed[key]) {
				problems = append(problems, Problem{Code: "invalid_params", Path: path + ".types." + name + ".fields." + key, Message: "field definition differs from the pre-migration contract"})
			}
		}
	}
	return problems
}

// FieldOwner returns the owner in this effective node type, if declared.
func (e Effective) FieldOwner(typ, field string) string {
	if e.Edition2Mode() {
		return e.gFieldOwner(typ, field)
	}
	return e.document.Types[typ].Fields[field].Owner
}

// ValidateTitleAliases checks the schema used to publish or edit an identity
// catalog. A field-contract revision alone does not turn historical titles
// into aliases. Check even unpopulated types in each effective overlay.
func (s Snapshot) ValidateTitleAliases() error {
	check := func(path string, effective Effective) error {
		for _, name := range keys(effective.document.Types) {
			field, ok := effective.document.Types[name].Fields["title"]
			if ok && field.Type != "string" {
				return fmt.Errorf("%s.types.%s.fields.title: the core name alias requires a string", path, name)
			}
		}
		return nil
	}
	if err := check("base", s.base); err != nil {
		return err
	}
	for _, project := range keys(s.projects) {
		if err := check("projects."+project, s.projects[project]); err != nil {
			return err
		}
	}
	return nil
}

// MigrationRevision is empty for sources written before the cutover.
func (s Snapshot) MigrationRevision() model.Revision { return s.migrationRevision }

// Effective falls back to the server base for projects without an overlay.
func (s Snapshot) Effective(project string) Effective {
	e, ok := s.projects[project]
	if !ok {
		e = s.base
		if s.edition2Env != nil && project != "" {
			if ov := s.edition2Env.EffectiveForScope(project); ov != nil {
				e.edition2G = ov
			}
		}
	}
	e.migrationRevision = s.migrationRevision
	return e
}

// Digest identifies compilation inputs; it is not a protected apply permit.
func (s Snapshot) Digest() string { return s.digest }

func (e Effective) Status(key string) (Status, bool) {
	if e.Edition2Mode() {
		return e.gStatus(key)
	}
	s, ok := e.document.Statuses[key]
	return s, ok
}

// EdgeKind returns the compiled relation declaration. Callers must use the
// returned property schema and index declarations rather than assigning
// semantics to a relation or property spelling.
func (e Effective) EdgeKind(key string) (EdgeKind, bool) {
	if e.Edition2Mode() {
		return e.gEdgeKind(key)
	}
	kind, ok := e.document.EdgeKinds[key]
	if !ok || kind.Archived {
		return EdgeKind{}, false
	}
	kind.Indexes = CloneEdgeIndexes(kind.Indexes)
	kind.Properties = maps.Clone(kind.Properties)
	for name, field := range kind.Properties {
		field.Values = slices.Clone(field.Values)
		field.Default = cloneEdgeValue(field.Default)
		if field.Minimum != nil {
			minimum := *field.Minimum
			field.Minimum = &minimum
		}
		if field.Maximum != nil {
			maximum := *field.Maximum
			field.Maximum = &maximum
		}
		kind.Properties[name] = field
	}
	return kind, true
}

// CheckEdge validates the complete stored or proposed property image and
// returns that relation's pinned index definitions. Undeclared legacy kinds
// retain their existing link semantics and acquire no property indexes.
func (e Effective) CheckEdge(kind string, properties model.LinkProperties) ([]EdgePropertyIndex, error) {
	if e.Edition2Mode() {
		return e.gCheckEdge(kind, properties)
	}
	edge, declared := e.document.EdgeKinds[kind]
	if !declared {
		return nil, nil
	}
	if edge.Archived {
		return nil, fmt.Errorf("edge kind %q is archived", kind)
	}
	for _, name := range keys(properties) {
		field, ok := edge.Properties[name]
		if !ok {
			return nil, fmt.Errorf("edge kind %q has no property %q", kind, name)
		}
		var value any
		dec := json.NewDecoder(bytes.NewReader(properties[name]))
		dec.UseNumber()
		if err := dec.Decode(&value); err != nil || !validValue(field, value) {
			return nil, fmt.Errorf("edge kind %q property %q requires %s", kind, name, field.Type)
		}
	}
	for _, name := range keys(edge.Properties) {
		if _, ok := properties[name]; !ok && edge.Properties[name].Required {
			return nil, fmt.Errorf("edge kind %q requires property %q", kind, name)
		}
	}
	return CloneEdgeIndexes(edge.Indexes), nil
}

func (e Effective) Category(status string) (Category, bool) {
	s, ok := e.Status(status)
	return s.Category, ok
}

// SatisfiesBlocks evaluates a blocker in its own project's effective ontology.
// Archival does not rewrite a stored status's category or terminal outcome.
func (e Effective) SatisfiesBlocks(status string) bool {
	if e.Edition2Mode() {
		return e.gSatisfiesBlocks(status)
	}
	s, ok := e.Status(status)
	return ok && s.Category.Terminal()
}

func (e Effective) SatisfiesConditionalBlocks(status string) bool {
	if e.Edition2Mode() {
		return e.gSatisfiesConditionalBlocks(status)
	}
	s, ok := e.Status(status)
	return ok && s.Category == Completed && s.Outcome == Failure
}

// Document returns a detached description. Mutating it cannot change checks or
// the digest of an already compiled snapshot.
func (e Effective) Document() Document {
	doc, _ := cloneDocument(e.document)
	return doc
}

// ReadyEligible supplies the status component of readiness. The service still
// evaluates blockers, leases and its other readiness predicates.
func (e Effective) ReadyEligible(typ, status string) bool {
	if e.Edition2Mode() {
		return e.gReadyEligible(typ, status)
	}
	t, ok := e.document.Types[typ]
	if !ok || t.Archived || e.degraded[typ] || (t.ReadyEligible != nil && !*t.ReadyEligible) {
		return false
	}
	w := e.document.Workflows[t.Workflow]
	s, ok := e.Status(status)
	return ok && !s.Archived && !w.Archived && contains(w.Statuses, status) && s.Category.ReadyEligible()
}

func contains[T comparable](values []T, value T) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// RequiresStorageCoverage reports active declarations whose installation
// requires a separately published certificate at the protected source revision.
func (s Snapshot) RequiresStorageCoverage() bool {
	if s.coverageRevision != "" || s.RequiresScopeCoverage() {
		return true
	}
	indexed := func(e Effective) bool {
		for _, kind := range e.document.EdgeKinds {
			if !kind.Archived && len(kind.Indexes) > 0 {
				return true
			}
		}
		return false
	}
	if indexed(s.base) {
		return true
	}
	for _, e := range s.projects {
		if indexed(e) {
			return true
		}
	}
	return false
}

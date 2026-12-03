// Package edition2 is the provisional generalized-ontology V1 decoder and
// compiler for the subset of plug.ontology/2 the V1 harness needs: statuses,
// workflows with an initial status and typed actions, typed fields with write
// classes, row-local guard predicates, local edge kinds, attestation policies
// and action obligations. It is a disposable design harness that precedes the
// B0 contract freeze. Installed hosts layer a compiled extension catalog over
// the stock edition-1 Beads catalog for the extension's types only.
package edition2

import (
	"encoding/json"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Format is the only document format the provisional compiler admits.
const Format = "plug.ontology/2"

// WriteClass is a field's finite write authority.
type WriteClass string

const (
	// WriteOrdinary fields may be supplied at create and changed by update.
	WriteOrdinary WriteClass = "ordinary"
	// WriteCreateOnly fields may be supplied only by the creating request.
	WriteCreateOnly WriteClass = "create_only"
	// WriteImmutable fields may be set once and never altered or removed.
	WriteImmutable WriteClass = "immutable"
	// WriteServer fields are owned and written only by the core host.
	WriteServer WriteClass = "server"
	// WriteProtected fields are written only by a registered protected
	// writer; every ordinary route that touches one refuses.
	WriteProtected WriteClass = "protected"
)

// FieldKind is the typed value domain of a field.
type FieldKind string

const (
	KindString    FieldKind = "string"
	KindBoolean   FieldKind = "boolean"
	KindInteger   FieldKind = "integer"
	KindNumber    FieldKind = "number"
	KindEnum      FieldKind = "enum"
	KindStrings   FieldKind = "strings"
	KindList      FieldKind = "list"
	KindDate      FieldKind = "date"
	KindTimestamp FieldKind = "timestamp"
	KindNodeRef   FieldKind = "node_ref"
	KindDuration  FieldKind = "duration"
	KindObject    FieldKind = "object"
	KindJSON      FieldKind = "json"
)

// Field is one compiled typed field. Default is the canonical JSON of the
// typed default, applied only to absent data.
type Field struct {
	Key               string           `json:"key"`
	Kind              FieldKind        `json:"type"`
	Values            []string         `json:"values,omitempty"`
	Required          bool             `json:"required"`
	Default           json.RawMessage  `json:"default,omitempty"`
	Write             WriteClass       `json:"write"`
	Minimum           *int64           `json:"minimum,omitempty"`
	Maximum           *int64           `json:"maximum,omitempty"`
	Owner             string           `json:"owner,omitempty"`
	Nullable          bool             `json:"nullable,omitempty"`
	NullNormalization string           `json:"null_normalization,omitempty"`
	MaxScalars        *int             `json:"max_scalars,omitempty"`
	MaxItems          *int             `json:"max_items,omitempty"`
	MaxBytes          *int             `json:"max_bytes,omitempty"`
	Unique            bool             `json:"unique,omitempty"`
	Pattern           string           `json:"pattern,omitempty"`
	Items             *Field           `json:"items,omitempty"`
	TargetTypes       []string         `json:"target_types,omitempty"`
	Many              bool             `json:"many,omitempty"`
	Properties        map[string]Field `json:"properties,omitempty"`
}

// Status is one declared status key.
type Status struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Archived bool   `json:"archived,omitempty"`
}

// GateBinding is exactly self or one local subject-to-gate relation. Compile
// accepts only the relation arm in V1; it refuses self as unsupported.
type GateBinding struct {
	Self     bool   `json:"self,omitempty"`
	Relation string `json:"relation,omitempty"`
}

// Obligation is the protected obligation bound to one action. GateType is
// compiler-resolved: the single concrete gate type the relation targets in
// the subject context, which must bind Policy as its attestation policy.
type Obligation struct {
	Policy         string      `json:"policy"`
	Gate           GateBinding `json:"gate"`
	WorkloadFields []string    `json:"workload_fields,omitempty"`
	GateType       string      `json:"gate_type"`
}

// Action is one compiled typed action of a workflow. From and Targets are
// finite status lists; Default is the target dispatched by node.transition.
// Guards lists guard IDs in declaration order; all must hold.
type Action struct {
	Key         string      `json:"key"`
	Workflow    string      `json:"workflow"`
	From        []string    `json:"from"`
	Targets     []string    `json:"targets"`
	Default     string      `json:"default"`
	Guards      []string    `json:"guards,omitempty"`
	Effects     []Effect    `json:"effects,omitempty"`
	Obligation  *Obligation `json:"obligation,omitempty"`
	FromOmitted bool        `json:"-"`
}

// Admits reports whether status is a declared source of the action.
func (a Action) Admits(status string) bool { return contains(a.From, status) }

// Workflow is one compiled state machine.
type Workflow struct {
	Key          string              `json:"key"`
	Statuses     []string            `json:"statuses"`
	Initial      string              `json:"initial"`
	StateSets    map[string][]string `json:"state_sets,omitempty"`
	TargetGuards []TargetGuard       `json:"target_guards,omitempty"`
	Actions      map[string]Action   `json:"actions,omitempty"`
	Creation     *CreationBinding    `json:"creation,omitempty"`
	ReadyOrder   *ReadyOrder         `json:"ready_order,omitempty"`
	Archived     bool                `json:"archived,omitempty"`
}

// Type is one compiled node type.
type Type struct {
	Key               string           `json:"key"`
	Name              string           `json:"name"`
	Workflow          string           `json:"workflow"`
	Fields            map[string]Field `json:"fields,omitempty"`
	ReadyOrder        *ReadyOrder      `json:"ready_order,omitempty"`
	Archived          bool             `json:"archived,omitempty"`
	AttestationPolicy string           `json:"attestation_policy,omitempty"`
}

// EdgeKind is one compiled local relation. Protected is compiler-derived: a
// relation used by an obligation is a protected input that ordinary link,
// unlink and update routes cannot create, remove or retarget.
type EdgeKind struct {
	Key          string              `json:"key"`
	Name         string              `json:"name"`
	Properties   map[string]Field    `json:"properties,omitempty"`
	Indexes      []EdgePropertyIndex `json:"indexes,omitempty"`
	SourceTypes  []string            `json:"source_types"`
	TargetTypes  []string            `json:"target_types"`
	TargetArms   []string            `json:"target_arms"`
	Hierarchy    string              `json:"hierarchy,omitempty"`
	Acyclic      *AcyclicConstraint  `json:"acyclic,omitempty"`
	PairUnique   string              `json:"pair_unique,omitempty"`
	OnDelete     string              `json:"on_delete"`
	Satisfaction string              `json:"satisfaction,omitempty"`
	Propagation  []EdgePropagation   `json:"propagation,omitempty"`
	Archived     bool                `json:"archived,omitempty"`
	Protected    bool                `json:"protected"`
}

// PredicateOp is a closed predicate IR tag.
type PredicateOp string

const (
	OpAllOf          PredicateOp = "all_of"
	OpAnyOf          PredicateOp = "any_of"
	OpNot            PredicateOp = "not"
	OpFieldPresent   PredicateOp = "field_present"
	OpFieldEquals    PredicateOp = "field_equals"
	OpFieldIn        PredicateOp = "field_in"
	OpFieldCompare   PredicateOp = "field_compare"
	OpStatusIn       PredicateOp = "status_in"
	OpEdgeQuantified PredicateOp = "edge_quantified"
	OpSatisfied      PredicateOp = "satisfied"
	OpEvidence       PredicateOp = "evidence"
	OpPermission     PredicateOp = "permission"
	// Protected-translator-only legacy fact guards admitted solely via
	// CompileGWithCompatibility and rejected in raw public JSON.
	OpNotTemplate    PredicateOp = "not_template"
	OpNoOpenChildren PredicateOp = "no_open_children"
	OpNoOpenBlockers PredicateOp = "no_open_blockers"
)

// Predicate is one compiled predicate IR node. Path is a typed operand
// ("fields.<key>" or a core path), Value the canonical JSON operand of
// field_equals/field_compare, Set the state-set name of status_in (resolved
// to Statuses in the bound workflow), Args the operands of all_of/any_of and
// Arg of not.
type Predicate struct {
	Op          PredicateOp                `json:"op"`
	Path        string                     `json:"path,omitempty"`
	Value       json.RawMessage            `json:"value,omitempty"`
	Values      []json.RawMessage          `json:"values,omitempty"`
	Cmp         string                     `json:"cmp,omitempty"`
	OtherPath   string                     `json:"other_path,omitempty"`
	Set         string                     `json:"set,omitempty"`
	Statuses    []string                   `json:"statuses,omitempty"`
	Args        []Predicate                `json:"args,omitempty"`
	Arg         *Predicate                 `json:"arg,omitempty"`
	Relation    string                     `json:"relation,omitempty"`
	Direction   string                     `json:"direction,omitempty"`
	TargetTypes []string                   `json:"target_types,omitempty"`
	Quantifier  string                     `json:"quantifier,omitempty"`
	Predicate   *Predicate                 `json:"predicate,omitempty"`
	MaxDepth    int                        `json:"max_depth,omitempty"`
	Properties  map[string]json.RawMessage `json:"properties,omitempty"`
	Min         *int                       `json:"min,omitempty"`
	Kinds       []string                   `json:"kinds,omitempty"`
}

// Statement is one admitted statement class of an attestation policy.
type Statement struct {
	Key            string   `json:"key"`
	Issuers        []string `json:"issuers"`
	Installations  []string `json:"installations"`
	EvidenceKinds  []string `json:"evidence_kinds"`
	Visibility     string   `json:"visibility"`
	ExclusiveGroup string   `json:"exclusive_group,omitempty"`
}

// Eligibility restricts which counted principals a leaf admits.
type Eligibility struct {
	PrincipalTypes []string          `json:"principal_types"`
	ProtectedField map[string]string `json:"protected_field,omitempty"`
	MemberOf       *model.Ref        `json:"member_of,omitempty"`
}

// Exclusion removes the counted key bound to a sealed duty.
type Exclusion struct {
	Duty string `json:"duty"`
	Key  string `json:"key"`
}

// Leaf counts distinct eligible keys for one statement class.
type Leaf struct {
	ID                 string      `json:"id"`
	Min                int         `json:"min"`
	Statement          string      `json:"statement"`
	Eligible           Eligibility `json:"eligible"`
	CollapseVia        string      `json:"collapse_via"`
	Exclude            []Exclusion `json:"exclude,omitempty"`
	RequirePresence    bool        `json:"require_presence"`
	RequireLiveSession bool        `json:"require_live_session,omitempty"`
}

// Rule is one success or failure tree: exactly one of AllOf, AnyOf or Leaf.
type Rule struct {
	AllOf []Leaf `json:"all_of,omitempty"`
	AnyOf []Leaf `json:"any_of,omitempty"`
	Leaf  *Leaf  `json:"leaf,omitempty"`
}

// Leaves returns the rule's leaves in declaration order.
func (r Rule) Leaves() []Leaf {
	switch {
	case r.Leaf != nil:
		return []Leaf{*r.Leaf}
	case len(r.AllOf) > 0:
		return append([]Leaf(nil), r.AllOf...)
	default:
		return append([]Leaf(nil), r.AnyOf...)
	}
}

// Policy is one compiled attestation policy. OnSuccess and OnFailure are
// actions of the gate type's workflow. Canonical is the normalized policy
// definition; Digest is its lowercase hex SHA-256, equal to
// gatestate.PolicyDigest(Canonical).
type Policy struct {
	Key        string               `json:"key"`
	Statements map[string]Statement `json:"statements"`
	Success    Rule                 `json:"success"`
	Failure    *Rule                `json:"failure,omitempty"`
	OnSuccess  string               `json:"on_success"`
	OnFailure  string               `json:"on_failure,omitempty"`
	Disclosure string               `json:"disclosure"`
	Canonical  json.RawMessage      `json:"-"`
	Digest     string               `json:"-"`
}

// Catalog is one compiled plug.ontology/2 document. Digest is the lowercase
// hex SHA-256 of the canonical normalized catalog.
type Catalog struct {
	Format               string                   `json:"format"`
	Statuses             map[string]Status        `json:"statuses"`
	Workflows            map[string]Workflow      `json:"workflows"`
	Types                map[string]Type          `json:"types"`
	Guards               map[string]Predicate     `json:"guards,omitempty"`
	Allocator            *Allocator               `json:"allocator,omitempty"`
	EdgeKinds            map[string]EdgeKind      `json:"edge_kinds,omitempty"`
	ScopeTypes           map[string]ScopeType     `json:"scope_types,omitempty"`
	ScopeRelations       map[string]ScopeRelation `json:"scope_relations,omitempty"`
	Queues               map[string]Queue         `json:"queues,omitempty"`
	ValidatingPre        map[string]ValidatingPre `json:"validating_pre,omitempty"`
	Policies             map[string]Policy        `json:"attestation_policies,omitempty"`
	Compatibility        *Compatibility           `json:"compatibility,omitempty"`
	Digest               string                   `json:"-"`
	DeclarationDigest    string                   `json:"-"`
	SourceSnapshotDigest string                   `json:"-"`
	CompilationDigest    string                   `json:"-"`
	// LegacyCompiled indicates whether this catalog was compiled via CompileG
	// (full Format-G without Profile I).
	FormatGMode bool `json:"-"`
}

// Type returns one compiled type.
func (c *Catalog) Type(key string) (Type, bool) {
	if c == nil {
		return Type{}, false
	}
	t, ok := c.Types[key]
	return t, ok
}

// Workflow returns the workflow bound to a type.
func (c *Catalog) Workflow(typeKey string) (Workflow, bool) {
	t, ok := c.Type(typeKey)
	if !ok {
		return Workflow{}, false
	}
	w, ok := c.Workflows[t.Workflow]
	return w, ok
}

// Action returns one typed action available on a type.
func (c *Catalog) Action(typeKey, action string) (Action, bool) {
	w, ok := c.Workflow(typeKey)
	if !ok {
		return Action{}, false
	}
	a, ok := w.Actions[action]
	return a, ok
}

// Policy returns one compiled attestation policy.
func (c *Catalog) Policy(key string) (Policy, bool) {
	if c == nil {
		return Policy{}, false
	}
	p, ok := c.Policies[key]
	return p, ok
}

// ObligatedActions returns the type's actions that declare an obligation,
// sorted by action key. Guarded creation generates one gate per relation
// obligation in this order.
func (c *Catalog) ObligatedActions(typeKey string) []Action {
	w, ok := c.Workflow(typeKey)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(w.Actions))
	for key, action := range w.Actions {
		if action.Obligation != nil {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	out := make([]Action, 0, len(keys))
	for _, key := range keys {
		out = append(out, w.Actions[key])
	}
	return out
}

// ProtectedRelation reports whether an edge kind is a protected obligation
// input.
func (c *Catalog) ProtectedRelation(kind string) bool {
	if c == nil {
		return false
	}
	e, ok := c.EdgeKinds[kind]
	return ok && e.Protected
}

// PlanError is a typed compile refusal. Path is a JSON-pointer-like path of
// the offending member, for example "/workflows/shipment/actions/deploy".
type PlanError struct {
	Code    string `json:"code"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (e *PlanError) Error() string {
	if e.Path == "" {
		return e.Code + ": " + e.Message
	}
	return e.Code + " at " + e.Path + ": " + e.Message
}

// Plan error codes.
const (
	CodeSyntax           = "ontology_syntax"
	CodeDuplicateMember  = "ontology_duplicate_member"
	CodeUnknownMember    = "ontology_unknown_member"
	CodeMissingMember    = "ontology_missing_member"
	CodeInvalidValue     = "ontology_invalid_value"
	CodeUnknownReference = "ontology_unknown_reference"
	CodeInvalidFormat    = "ontology_invalid_format"
	CodeBudget           = "ontology_budget_exceeded"
	CodeUnsupported      = "ontology_unsupported"
)

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

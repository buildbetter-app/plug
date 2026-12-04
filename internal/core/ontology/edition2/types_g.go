package edition2

import (
	"encoding/json"
	"fmt"
)

// Edition-2 null normalization modes for nullable list fields.
const (
	NullNormalizationPreserve  = "preserve"
	NullNormalizationEmptyList = "empty_list"
)

// Edition-2 effect operation identifiers and admission selectors.
const (
	EffectStampStart         = "stamp_start"
	EffectClearClose         = "clear_close"
	EffectStampClose         = "stamp_close"
	EffectRecordFirstReason  = "record_first_reason"
	EffectClearReason        = "clear_reason"
	EffectAppendCloseComment = "append_close_comment"
	EffectAcquireLease       = "acquire_lease"
	EffectReleaseLease       = "release_lease"
	EffectEmitEvent          = "emit_event"

	WhenAdmitted     = "admitted"
	WhenChanged      = "changed"
	WhenFirstSuccess = "first_success"
	WhenNewReason    = "new_reason"
)

// Edge kind structural constants.
const (
	HierarchySingleParent = "single_parent"
	HierarchyDAG          = "dag"

	PairUniqueNone = "none"
	PairUniqueKind = "kind"

	DirectionOut = "out"
	DirectionIn  = "in"

	QuantifierAll     = "all"
	QuantifierAny     = "any"
	QuantifierNone    = "none"
	QuantifierAtLeast = "at_least"

	CmpEq = "eq"
	CmpNe = "ne"
	CmpLt = "lt"
	CmpLe = "le"
	CmpGt = "gt"
	CmpGe = "ge"

	ScopeOverlayFromPredicate = "from_predicate"
	ScopeOverlaySelected      = "selected"
	ScopeOverlayAllAgree      = "all_agree"

	MethodSelectorExactCreate = "exact_create"
	MethodSelectorExactAction = "exact_action"
	MethodSelectorDefaultOnly = "default_only"

	SameStateInitial           = "initial"
	SameStateRefuse            = "refuse"
	SameStateSameHolderAdapter = "same_holder_adapter"
	SameStateGuardedSettlement = "guarded_settlement"

	BlockersDirect                  = "direct"
	BlockersDirectAndReadyAncestors = "direct_and_ready_ancestors"

	ChildrenDurable            = "durable"
	ChildrenDurableAndProvider = "durable_and_provider"
)

// MaxIdentifierBytesG bounds canonical Format-G definition keys (matches
// ^[a-z][a-z0-9_-]{0,127}$).
const (
	MaxIdentifierBytesG = 128
	MaxPatternBytes     = 256
	MaxPropagationDepth = 64
	MaxEdgeQuantDepth   = 64
	MaxFieldDepth       = 8
	MaxEnvelopeBytes    = 4 * MaxDocumentBytes
)

// ValidIdentifierG reports whether key matches the Format-G identifier grammar:
// lowercase ASCII letter, followed by lowercase ASCII letters, digits,
// underscore, or hyphen, at most 128 bytes.
func ValidIdentifierG(key string) bool {
	if key == "" || len(key) > MaxIdentifierBytesG || key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for i := 1; i < len(key); i++ {
		c := key[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// TargetGuard is one ordered transition-guard rule on a workflow.
type TargetGuard struct {
	From   []string `json:"from,omitempty"`
	To     string   `json:"to"`
	Guards []string `json:"guards,omitempty"`
}

// Effect is a tagged action effect entry.
type Effect struct {
	Op    string `json:"op"`
	When  string `json:"when"`
	Event string `json:"event,omitempty"`
}

// CreationBinding specifies allowed creation target statuses and guards
// evaluated from the workflow's initial status.
type CreationBinding struct {
	Targets []string `json:"targets"`
	Guards  []string `json:"guards,omitempty"`
}

// SortField is one typed sort operand.
type SortField struct {
	Field     string `json:"field"`
	Direction string `json:"direction"`
}

// AgeCaseOrder splits ordering into recent and older tuples around a finite
// nanosecond window relative to an instant path.
type AgeCaseOrder struct {
	Instant  string      `json:"instant"`
	WindowNS int64       `json:"window_ns"`
	Recent   []SortField `json:"recent"`
	Older    []SortField `json:"older"`
}

// ReadyOrder is either a typed tuple of SortFields or an AgeCaseOrder.
type ReadyOrder struct {
	Fields  []SortField   `json:"fields,omitempty"`
	AgeCase *AgeCaseOrder `json:"age_case,omitempty"`
}

// MarshalJSON encodes a plain SortField tuple as a JSON array and an age_case
// order as {"age_case":{...}}.
func (r ReadyOrder) MarshalJSON() ([]byte, error) {
	if r.AgeCase != nil {
		return json.Marshal(struct {
			AgeCase *AgeCaseOrder `json:"age_case"`
		}{AgeCase: r.AgeCase})
	}
	return json.Marshal(r.Fields)
}

// Allocator declares the global base-only ID allocator policy.
type Allocator struct {
	DefaultPrefix  *string `json:"default_prefix"`
	IDShape        string  `json:"id_shape"`
	IDMinLength    int     `json:"id_min_length"`
	PrefixResolver string  `json:"prefix_resolver"`
}

// AcyclicConstraint is either a boolean (true) or a named acyclic group key.
type AcyclicConstraint struct {
	Enabled bool   `json:"-"`
	Group   string `json:"-"`
}

// MarshalJSON encodes AcyclicConstraint as true or a JSON group string.
func (a AcyclicConstraint) MarshalJSON() ([]byte, error) {
	if a.Group != "" {
		return json.Marshal(a.Group)
	}
	return json.Marshal(a.Enabled)
}

// EdgePropertyIndex declares an opt-in index over typed edge properties.
type EdgePropertyIndex struct {
	Name      string                     `json:"name"`
	Key       []string                   `json:"key,omitempty"`
	Predicate map[string]json.RawMessage `json:"predicate,omitempty"`
	Include   []string                   `json:"include,omitempty"`
	Property  string                     `json:"property,omitempty"`
}

// EdgePropagation declares bounded hierarchy guard propagation.
type EdgePropagation struct {
	Hierarchy string `json:"hierarchy"`
	Guard     string `json:"guard"`
	MaxDepth  int    `json:"max_depth"`
}

// ScopeActivity lists explicit literal active status keys for a scope type.
// StatusIn is never nil on a compiled ScopeType so [] encodes distinctly.
type ScopeActivity struct {
	StatusIn []string `json:"status_in"`
}

// ScopeType binds a scope selector key to a node type and explicit active
// workflow statuses.
type ScopeType struct {
	Key      string        `json:"key"`
	NodeType string        `json:"node_type"`
	Active   ScopeActivity `json:"active"`
	Archived bool          `json:"archived,omitempty"`
}

// ScopeCardinality bounds active or predicate-matched scope memberships.
type ScopeCardinality struct {
	Min int  `json:"min"`
	Max *int `json:"max,omitempty"`
}

// ScopePredicate bounds edge property equality matches in a scope relation.
type ScopePredicate struct {
	Property string          `json:"property"`
	Equals   json.RawMessage `json:"equals"`
	Min      int             `json:"min"`
	Max      *int            `json:"max,omitempty"`
}

// ScopeOverlay defines how a node's effective overlay is selected across
// active scope memberships.
type ScopeOverlay struct {
	Mode     string          `json:"mode"`
	Property string          `json:"property,omitempty"`
	Equals   json.RawMessage `json:"equals,omitempty"`
}

// ScopeMembership defines membership cardinality, predicates, and overlay
// selection for a scope relation.
type ScopeMembership struct {
	Active            ScopeCardinality `json:"active"`
	Predicates        []ScopePredicate `json:"predicates,omitempty"`
	Overlay           ScopeOverlay     `json:"overlay"`
	AllowNestedScopes bool             `json:"allow_nested_scopes,omitempty"`
}

// ScopeRelation binds an edge kind as a typed scope membership relation.
type ScopeRelation struct {
	Key              string              `json:"key"`
	EdgeKind         string              `json:"edge_kind"`
	Directed         bool                `json:"directed"`
	SourceTypes      []string            `json:"source_types"`
	TargetScopeTypes []string            `json:"target_scope_types"`
	Indexes          []EdgePropertyIndex `json:"indexes,omitempty"`
	Membership       ScopeMembership     `json:"membership"`
	Archived         bool                `json:"archived,omitempty"`
}

// QueueScope binds a queue or validating_pre entry to a scope relation and
// target scope types.
type QueueScope struct {
	Relation         string   `json:"relation"`
	TargetScopeTypes []string `json:"target_scope_types"`
}

// QueueSelectionDefaults holds optional default type exclusions for a queue
// consumer.
type QueueSelectionDefaults struct {
	ExcludedTypes []string `json:"excluded_types,omitempty"`
}

// QueueConsumer configures a list, count, or claim queue consumer.
type QueueConsumer struct {
	Predicate         *Predicate              `json:"predicate,omitempty"`
	Order             *ReadyOrder             `json:"order,omitempty"`
	SelectionDefaults *QueueSelectionDefaults `json:"selection_defaults,omitempty"`
	Action            string                  `json:"action,omitempty"`
}

// QueueConsumers maps the finite consumer kinds of a queue.
type QueueConsumers struct {
	List  *QueueConsumer `json:"list,omitempty"`
	Count *QueueConsumer `json:"count,omitempty"`
	Claim *QueueConsumer `json:"claim,omitempty"`
}

// Queue declares a typed candidate queue and its consumer bindings.
type Queue struct {
	Key            string         `json:"key"`
	CandidateTypes []string       `json:"candidate_types"`
	Scope          *QueueScope    `json:"scope,omitempty"`
	Predicate      Predicate      `json:"predicate"`
	Consumers      QueueConsumers `json:"consumers"`
	Order          *ReadyOrder    `json:"order,omitempty"`
}

// ValidatingPre declares a pre-commit validator binding.
type ValidatingPre struct {
	Key        string      `json:"key"`
	Plugin     string      `json:"plugin"`
	Instance   string      `json:"instance"`
	Version    string      `json:"version"`
	Validator  string      `json:"validator"`
	Types      []string    `json:"types"`
	Operations []string    `json:"operations"`
	Scope      *QueueScope `json:"scope,omitempty"`
	Required   bool        `json:"required"`
}

// StatusProvenance retains the sealed edition-1 status category and outcome
// used during lowering so compatibility projections and reverse checks remain
// exact without leaking categories into Edition 2's authoring syntax.
type StatusProvenance struct {
	Category string `json:"category"`
	Outcome  string `json:"outcome,omitempty"`
}

// MethodBinding binds a predecessor RPC method to its Edition-2 action,
// selector mode, same-state policy, and graph observation profile.
type MethodBinding struct {
	Action    string `json:"action"`
	Selector  string `json:"selector"`
	SameState string `json:"same_state"`
	Blockers  string `json:"blockers"`
	Children  string `json:"children"`
}

// LegacyWorkflow stores per-workflow compatibility bindings lowered from
// edition-1 definitions.
type LegacyWorkflow struct {
	Methods    map[string]MethodBinding `json:"methods"`
	ReadyOrder []SortField              `json:"ready_order,omitempty"`
}

// LegacyType stores per-type compatibility metadata lowered from edition-1.
type LegacyType struct {
	ReadyEligible *bool       `json:"ready_eligible,omitempty"`
	ReadyOrder    []SortField `json:"ready_order,omitempty"`
}

// LegacyGateKind preserves an edition-1 gate kind definition for lowered
// Format-G stores with legacy_gate_indicators enabled.
type LegacyGateKind struct {
	Resolver  string         `json:"resolver"`
	Count     string         `json:"count,omitempty"`
	Timeout   string         `json:"timeout,omitempty"`
	OnTimeout string         `json:"on_timeout,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	Archived  bool           `json:"archived,omitempty"`
}

// Compatibility is compiler-injected compatibility metadata for lowered
// predecessor editions (U0, U1, D, N, P). Public authors cannot supply it.
type Compatibility struct {
	SourceEdition           string                      `json:"source_edition"`
	FieldEpoch              string                      `json:"field_epoch"`
	SourceDigest            string                      `json:"source_digest,omitempty"`
	SourceSnapshotDigest    string                      `json:"source_snapshot_digest,omitempty"`
	LegacyGateIndicators    bool                        `json:"legacy_gate_indicators,omitempty"`
	GateKinds               map[string]LegacyGateKind   `json:"gate_kinds,omitempty"`
	Statuses                map[string]StatusProvenance `json:"statuses,omitempty"`
	Workflows               map[string]LegacyWorkflow   `json:"workflows,omitempty"`
	Types                   map[string]LegacyType       `json:"types,omitempty"`
	ScopeCategoryProvenance map[string][]string         `json:"scope_category_provenance,omitempty"`
}

// EnvelopeCompatibility carries trusted compiler-injected compatibility
// bindings for a base catalog and its overlays.
type EnvelopeCompatibility struct {
	Base                 *Compatibility            `json:"base,omitempty"`
	Overlays             map[string]*Compatibility `json:"overlays,omitempty"`
	SourceSnapshotDigest string                    `json:"source_snapshot_digest,omitempty"`
}

// Envelope is a compiled plug.ontology/2 source envelope with a base catalog
// and compiled effective catalogs per canonical scope key.
type Envelope struct {
	Format               string                     `json:"format"`
	Base                 *Catalog                   `json:"base"`
	Overlays             map[string]*Catalog        `json:"overlays,omitempty"`
	OverlayPatches       map[string]json.RawMessage `json:"-"`
	SourceEnvelopeJSON   json.RawMessage            `json:"-"`
	Compat               *EnvelopeCompatibility     `json:"-"`
	DeclarationDigest    string                     `json:"-"`
	SourceSnapshotDigest string                     `json:"-"`
	CompilationDigest    string                     `json:"-"`
	EffectiveDigests     map[string]string          `json:"-"`
}

// EffectiveForScope returns the compiled effective catalog for scopeKey, or
// Base when scopeKey has no named overlay.
func (e *Envelope) EffectiveForScope(scopeKey string) *Catalog {
	if e == nil {
		return nil
	}
	if scopeKey != "" {
		if overlay, ok := e.Overlays[scopeKey]; ok {
			return overlay
		}
	}
	return e.Base
}

// Validate checks basic Compatibility structure before compiler injection.
func (c *Compatibility) Validate() error {
	if c == nil {
		return nil
	}
	switch c.SourceEdition {
	case "U0", "U1", "D", "N", "P":
	default:
		return fmt.Errorf("compatibility: unsupported source_edition %q", c.SourceEdition)
	}
	switch c.FieldEpoch {
	case "unmarked", "marked":
	default:
		return fmt.Errorf("compatibility: unsupported field_epoch %q", c.FieldEpoch)
	}
	return nil
}

package ontology

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// ScopeType binds a selector type to an ordinary node type and the statuses
// in which a node of that type may receive active membership edges.
type ScopeType struct {
	NodeType string        `json:"node_type"`
	Active   ScopeActivity `json:"active"`
	Archived bool          `json:"archived,omitempty"`
}
type ScopeActivity struct {
	StatusCategories []Category `json:"status_categories"`
	StatusIn         []string   `json:"status_in,omitempty"`
}
type ScopeRelation struct {
	SourceTypes      []string            `json:"source_types"`
	TargetScopeTypes []string            `json:"target_scope_types"`
	Directed         bool                `json:"directed"`
	EdgeKind         string              `json:"edge_kind"`
	Indexes          []EdgePropertyIndex `json:"indexes,omitempty"`
	Membership       ScopeMembership     `json:"membership"`
	Archived         bool                `json:"archived,omitempty"`
}
type ScopeMembership struct {
	Active            ScopeCardinality `json:"active"`
	Predicates        []ScopePredicate `json:"predicates,omitempty"`
	Overlay           ScopeOverlay     `json:"overlay"`
	AllowNestedScopes bool             `json:"allow_nested_scopes,omitempty"`
}
type ScopeCardinality struct {
	Min int  `json:"min"`
	Max *int `json:"max,omitempty"`
}

func (b ScopeCardinality) Allows(count int) bool {
	return count >= b.Min && (b.Max == nil || count <= *b.Max)
}

// CheckUnscopedCreation checks an empty membership set against each applicable
// declaration. An auxiliary workflow link or a legacy project label supplies
// no certified membership for a newly issued item.
func (e Effective) CheckUnscopedCreation(typ string) error {
	if e.Edition2Mode() {
		return e.gCheckUnscopedCreation(typ)
	}
	for _, name := range keys(e.document.ScopeRelations) {
		rel := e.document.ScopeRelations[name]
		if rel.Archived || !slices.Contains(rel.SourceTypes, typ) {
			continue
		}
		if !rel.Membership.Active.Allows(0) || slices.ContainsFunc(rel.Membership.Predicates, func(p ScopePredicate) bool { return p.Min > 0 }) {
			return &model.Error{Data: model.ErrorData{Code: model.CodeUnsupported, Hint: "creating this type requires an atomic membership for relation " + name}}
		}
	}
	return nil
}

type ScopePredicate struct {
	Property string `json:"property"`
	Equals   any    `json:"equals"`
	Min      int    `json:"min"`
	Max      *int   `json:"max,omitempty"`
}
type ScopeOverlay struct {
	Mode     string `json:"mode"`
	Property string `json:"property,omitempty"`
	Equals   any    `json:"equals,omitempty"`
}

const (
	ScopeOverlayFromPredicate = "from_predicate"
	ScopeOverlayAllAgree      = "all_agree"
	ScopeOverlaySelected      = "selected"
)

// Matches uses the canonical stored value and the canonical typed literal
// verified by the compiler. A missing property never matches a predicate.
func (p ScopePredicate) Matches(properties model.LinkProperties) bool {
	raw, ok := properties[p.Property]
	data, err := json.Marshal(p.Equals)
	return ok && err == nil && bytes.Equal(raw, data)
}

func validateScopeDefinitions(doc Document, prefix string, add func(string, string)) {
	nodeTypes := map[string]string{}
	for _, name := range keys(doc.ScopeTypes) {
		s := doc.ScopeTypes[name]
		path := prefix + ".scope_types." + name
		checkKey(name, path, add)
		if s.Archived {
			continue
		}
		if typ, ok := doc.Types[s.NodeType]; !ok || typ.Archived {
			add(path+".node_type", "scope must name an active node type")
		}
		if prior, ok := nodeTypes[s.NodeType]; ok {
			add(path+".node_type", "scope members of this node type already resolve as "+prior)
		}
		nodeTypes[s.NodeType] = name
		if len(s.Active.StatusCategories) == 0 {
			add(path+".active.status_categories", "scope must declare active status categories")
		}
		seen := map[Category]bool{}
		for _, c := range s.Active.StatusCategories {
			switch c {
			case Triage, Backlog, Unstarted, Started, Completed, Canceled, Active, WIP, Done, Frozen:
			default:
				add(path+".active.status_categories", "unknown category "+string(c))
			}
			if seen[c] {
				add(path+".active.status_categories", "duplicate category "+string(c))
			}
			seen[c] = true
		}
	}
	owners := map[[2]string]string{}
	for _, name := range keys(doc.ScopeRelations) {
		r := doc.ScopeRelations[name]
		path := prefix + ".scope_relations." + name
		checkKey(name, path, add)
		if r.Archived {
			continue
		}
		edge, ok := doc.EdgeKinds[r.EdgeKind]
		if !ok || edge.Archived {
			add(path+".edge_kind", "relation must bind an active declared edge kind")
		}
		if !r.Directed {
			add(path+".directed", "scope relations require directed edges")
		}
		if len(r.SourceTypes) == 0 || len(r.TargetScopeTypes) == 0 {
			add(path, "source_types and target_scope_types must be nonempty")
		}
		sources, targets := map[string]bool{}, map[string]bool{}
		for _, source := range r.SourceTypes {
			t, ok := doc.Types[source]
			if !ok || t.Archived || sources[source] {
				add(path+".source_types", "unknown, archived or duplicate source type "+source)
			}
			sources[source] = true
			if _, isScope := nodeTypes[source]; isScope && !r.Membership.AllowNestedScopes {
				add(path+".membership.allow_nested_scopes", "scope source requires nested membership")
			}
		}
		for _, target := range r.TargetScopeTypes {
			st, ok := doc.ScopeTypes[target]
			if !ok || st.Archived || targets[target] {
				add(path+".target_scope_types", "unknown, archived or duplicate scope type "+target)
			}
			targets[target] = true
			for source := range sources {
				pair := [2]string{source, st.NodeType}
				if prior, exists := owners[pair]; exists && prior != name {
					add(path, "ambiguous source/target pair also declared by "+prior)
				}
				owners[pair] = name
			}
		}
		validateMembership(edge, r.Membership, path+".membership", add)
		validateRelationIndexes(edge, r.Indexes, path+".indexes", add)
	}
}

func validateScopeEquality(edge EdgeKind, property string, value any, path string, add func(string, string)) {
	field, ok := edge.Properties[property]
	raw, err := json.Marshal(value)
	if !ok || err != nil || !validValue(field, value) || model.ValidateLinkProperties(model.LinkProperties{property: raw}) != nil {
		add(path, "equality must match the declared property type and canonical value")
	}
}

func validateMembership(edge EdgeKind, m ScopeMembership, path string, add func(string, string)) {
	if !m.Active.Allows(m.Active.Min) || m.Active.Min < 0 {
		add(path+".active", "invalid active cardinality")
	}
	seen := map[[2]string]bool{}
	exactOverlay := false
	for i, p := range m.Predicates {
		pp := fmt.Sprintf("%s.predicates[%d]", path, i)
		validateScopeEquality(edge, p.Property, p.Equals, pp, add)
		if p.Min < 0 || p.Max != nil && *p.Max < p.Min || m.Active.Max != nil && p.Min > *m.Active.Max {
			add(pp, "invalid predicate cardinality")
		}
		raw, _ := json.Marshal(p.Equals)
		key := [2]string{p.Property, string(raw)}
		if seen[key] {
			add(pp, "duplicate property predicate")
		}
		seen[key] = true
		if p.Property == m.Overlay.Property && sameValue(p.Equals, m.Overlay.Equals) && p.Min == 1 && p.Max != nil && *p.Max == 1 {
			exactOverlay = true
		}
	}
	switch m.Overlay.Mode {
	case ScopeOverlayFromPredicate:
		validateScopeEquality(edge, m.Overlay.Property, m.Overlay.Equals, path+".overlay", add)
		if !exactOverlay {
			add(path+".overlay", "from_predicate requires an exactly-one matching cardinality rule")
		}
	case ScopeOverlayAllAgree, ScopeOverlaySelected:
		if m.Overlay.Property != "" || m.Overlay.Equals != nil {
			add(path+".overlay", "overlay mode does not accept a property predicate")
		}
	default:
		add(path+".overlay.mode", "unknown scope overlay selection mode")
	}
}

func validateRelationIndexes(edge EdgeKind, indexes []EdgePropertyIndex, path string, add func(string, string)) {
	names := map[string]bool{}
	for i, index := range indexes {
		ip := fmt.Sprintf("%s[%d]", path, i)
		checkKey(index.Name, ip+".name", add)
		if names[index.Name] {
			add(ip+".name", "duplicate relation index")
		}
		names[index.Name] = true
		if len(index.Key) != 1 || index.Key[0] != "source_ref" && index.Key[0] != "target_ref" {
			add(ip+".key", "relation index requires a source_ref or target_ref key")
		}
		if len(index.Include) > 1 || len(index.Include) == 1 && (index.Include[0] != "target_ref" && index.Include[0] != "source_ref" || slices.Contains(index.Key, index.Include[0])) {
			add(ip+".include", "include may cover the other endpoint")
		}
		if index.Property != "" || len(index.Predicate) == 0 {
			add(ip+".predicate", "relation index requires an explicit predicate")
		}
		for key, value := range index.Predicate {
			if key == "active" {
				if active, ok := value.(bool); !ok || !active {
					add(ip+".predicate.active", "only active membership is indexed")
				}
			} else if prop, ok := strings.CutPrefix(key, "properties."); ok {
				validateScopeEquality(edge, prop, value, ip+".predicate."+key, add)
			} else {
				add(ip+".predicate."+key, "unknown relation index path")
			}
		}
	}
}

func (e Effective) RequiresScopeCoverage() bool {
	if e.Edition2Mode() {
		return e.gRequiresScopeCoverage()
	}
	for _, r := range e.document.ScopeRelations {
		if !r.Archived {
			return true
		}
	}
	for _, t := range e.document.ScopeTypes {
		if !t.Archived {
			return true
		}
	}
	return false
}
func (s Snapshot) RequiresScopeCoverage() bool {
	if s.base.RequiresScopeCoverage() {
		return true
	}
	for _, e := range s.projects {
		if e.RequiresScopeCoverage() {
			return true
		}
	}
	return false
}

// ScopeTypesForNode returns the declared selector keys for a node type.
// A scope's selector key can differ from its node type.
func (e Effective) ScopeTypesForNode(nodeType string) []string {
	if e.Edition2Mode() {
		return e.gScopeTypesForNode(nodeType)
	}
	var names []string
	for key, scope := range e.document.ScopeTypes {
		if !scope.Archived && scope.NodeType == nodeType {
			names = append(names, key)
		}
	}
	slices.Sort(names)
	return names
}

func (e Effective) ScopeType(name string) (ScopeType, bool) {
	if e.Edition2Mode() {
		return e.gScopeType(name)
	}
	scope, ok := e.document.ScopeTypes[name]
	scope.Active.StatusCategories = slices.Clone(scope.Active.StatusCategories)
	return scope, ok && !scope.Archived
}

// UniqueScopeRelation resolves the relation named implicitly by a public scope
// address. A declaration per source/target type pair does not guarantee a
// unique relation for queries that span several source types.
func (e Effective) UniqueScopeRelation(targetType string) (string, bool) {
	if e.Edition2Mode() {
		return e.gUniqueScopeRelation(targetType)
	}
	var name string
	for key, relation := range e.document.ScopeRelations {
		if relation.Archived || !slices.Contains(relation.TargetScopeTypes, targetType) {
			continue
		}
		if name != "" {
			return "", false
		}
		name = key
	}
	return name, name != ""
}

func (e Effective) ScopeRelation(name string) (ScopeRelation, bool) {
	if e.Edition2Mode() {
		return e.gScopeRelation(name)
	}
	relation, ok := e.document.ScopeRelations[name]
	if !ok || relation.Archived {
		return ScopeRelation{}, false
	}
	relation.SourceTypes = slices.Clone(relation.SourceTypes)
	relation.TargetScopeTypes = slices.Clone(relation.TargetScopeTypes)
	relation.Indexes = CloneEdgeIndexes(relation.Indexes)
	m := &relation.Membership
	if m.Active.Max != nil {
		n := *m.Active.Max
		m.Active.Max = &n
	}
	m.Overlay.Equals = cloneEdgeValue(m.Overlay.Equals)
	m.Predicates = slices.Clone(m.Predicates)
	for i, p := range m.Predicates {
		m.Predicates[i].Equals = cloneEdgeValue(p.Equals)
		if p.Max != nil {
			n := *p.Max
			m.Predicates[i].Max = &n
		}
	}
	return relation, true
}

// ActiveScope checks the selector's declared node type, workflow and category
// on this effective ontology. The caller supplies the node's archive state.
func (e Effective) ActiveScope(name, nodeType, status string) bool {
	if e.Edition2Mode() {
		return e.edition2G.ActiveScope(name, nodeType, status)
	}
	scope, ok := e.document.ScopeTypes[name]
	return ok && e.AdmitsScopeNode(scope, nodeType, status)
}

// AdmitsScopeNode uses the target's workflow when the membership declaration
// comes from a different overlay.
func (e Effective) AdmitsScopeNode(scope ScopeType, nodeType, status string) bool {
	if e.Edition2Mode() {
		return e.gAdmitsScopeNode(scope, nodeType, status)
	}
	t := e.document.Types[nodeType]
	w := e.document.Workflows[t.Workflow]
	s, known := e.document.Statuses[status]
	return !scope.Archived && scope.NodeType == nodeType && !t.Archived && !w.Archived &&
		known && !s.Archived && slices.Contains(w.Statuses, status) && slices.Contains(scope.Active.StatusCategories, s.Category)
}

// ScopeOverlays lists the base and configured partitions carrying declarations.
func (s Snapshot) ScopeOverlays() []string {
	overlays := []string{""}
	for name := range s.projects {
		overlays = append(overlays, name)
	}
	slices.Sort(overlays)
	return overlays
}

// EffectiveOverlay returns the effective declaration partition used by Effective.
func (s Snapshot) EffectiveOverlay(project string) string {
	if _, ok := s.projects[project]; ok {
		return project
	}
	return ""
}

// ScopeSource identifies whether a relation can contribute more ancestors in
// this partition, without cloning its compiled edge schemas.
func (e Effective) ScopeSource(relation, kind, nodeType string) bool {
	r, ok := e.document.ScopeRelations[relation]
	return ok && !r.Archived && r.EdgeKind == kind && slices.Contains(r.SourceTypes, nodeType)
}

// UnversionedFieldImage contains the provider slots that can supply a typed
// field. The provider stores its title, labels and explicit blocked flag
// separately from the field map.
type UnversionedFieldImage struct {
	Type, Title string
	Labels      []string
	Blocked     bool
	Fields      map[string]any
}

type UnversionedFieldChange struct {
	Before, After UnversionedFieldImage
}

// A provider partition carries no certified scope membership. Ownership in
// any effective overlay therefore protects the field. The flag records
// whether creating the type requires the owner to supply that field.
type UnversionedFieldPolicy struct {
	owners map[string]map[string]bool
}

func (s Snapshot) UnversionedFieldPolicy() UnversionedFieldPolicy {
	var policy UnversionedFieldPolicy
	if s.migrationRevision == "" {
		return policy
	}
	policy.owners = map[string]map[string]bool{}
	collect := func(e Effective) {
		for typ, definition := range e.document.Types {
			for name, field := range definition.Fields {
				if field.Owner == "" {
					continue
				}
				if policy.owners[typ] == nil {
					policy.owners[typ] = map[string]bool{}
				}
				policy.owners[typ][name] = policy.owners[typ][name] || field.Required
			}
		}
	}
	collect(s.base)
	for _, overlay := range s.projects {
		collect(overlay)
	}
	return policy
}

func (p UnversionedFieldPolicy) CheckChange(change UnversionedFieldChange) error {
	// Checking both directions detects omission from a full replacement. A
	// type change releases the old field and acquires a new field contract.
	retyped := change.Before.Type != change.After.Type
	changesOwnedValue := func(image, other UnversionedFieldImage, creating bool) bool {
		for key, required := range p.owners[image.Type] {
			if creating && required {
				return true
			}
			if value, present := image.Fields[key]; present {
				prior, existed := other.Fields[key]
				if retyped || !existed || !sameValue(value, prior) {
					return true
				}
			}
			switch key {
			case "title":
				if image.Title != "" && (retyped || image.Title != other.Title) {
					return true
				}
			case "labels":
				if len(image.Labels) != 0 && (retyped || !slices.Equal(image.Labels, other.Labels)) {
					return true
				}
			case "blocked":
				if image.Blocked && (retyped || !other.Blocked) {
					return true
				}
			}
		}
		return false
	}
	if changesOwnedValue(change.After, change.Before, retyped) || changesOwnedValue(change.Before, change.After, false) {
		return fmt.Errorf("unversioned provider cannot assign or remove an owner-controlled node field")
	}
	return nil
}

// ScopeMembershipIndex selects the declared target lookup for complete active membership.
func ScopeMembershipIndex(relation ScopeRelation) (EdgePropertyIndex, bool) {
	expected := map[string]any{"active": true}
	for _, predicate := range relation.Membership.Predicates {
		if predicate.Min > 0 {
			expected["properties."+predicate.Property] = predicate.Equals
		}
	}
	for _, index := range relation.Indexes {
		// Membership is selected by target_ref and returns source_ref. A
		// source-keyed index cannot provide the required target lookup plan,
		// even when its predicate happens to be identical.
		if len(index.Key) != 1 || index.Key[0] != "target_ref" || len(index.Include) != 1 || index.Include[0] != "source_ref" || !membershipIndexMatches(index, expected) {
			continue
		}
		return index, true
	}
	return EdgePropertyIndex{}, false
}

func membershipIndexMatches(index EdgePropertyIndex, expected map[string]any) bool {
	if index.Name == "" || len(index.Key) != 1 || len(index.Include) != 1 {
		return false
	}
	if !((index.Key[0] == "source_ref" && index.Include[0] == "target_ref") || (index.Key[0] == "target_ref" && index.Include[0] == "source_ref")) {
		return false
	}
	if len(index.Predicate) != len(expected) {
		return false
	}
	for path, want := range expected {
		got, ok := index.Predicate[path]
		if !ok {
			return false
		}
		left, _ := json.Marshal(got)
		right, _ := json.Marshal(want)
		if string(left) != string(right) {
			return false
		}
	}
	return true
}

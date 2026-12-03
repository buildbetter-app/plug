package gateattest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/gowebpki/jcs"
)

// Definition limits. MaxDefinitionBytes and MaxJSONDepth bound the strict
// decoder. MaxLeaves and MaxTreeDepth bound the success and failure trees of
// one policy together; MaxLeafMin is the design's bound of 5,000 distinct
// candidate participants. MaxCollapseDepth bounds a relation collapse.
const (
	MaxDefinitionBytes = 64 << 10
	MaxJSONDepth       = 24
	MaxLeaves          = 32
	MaxTreeDepth       = 8
	MaxLeafMin         = 5000
	MaxCollapseDepth   = 8
	MaxKeyBytes        = 128
)

// Disclosure is a finite disclosure profile of a statement or of a policy's
// decision summary.
type Disclosure string

const (
	DisclosurePrivateAudit   Disclosure = "private_audit"
	DisclosureParticipants   Disclosure = "participants"
	DisclosureVisibleSummary Disclosure = "visible_summary"
)

// Valid reports whether d is one of the three disclosure profiles.
func (d Disclosure) Valid() bool {
	switch d {
	case DisclosurePrivateAudit, DisclosureParticipants, DisclosureVisibleSummary:
		return true
	}
	return false
}

// ExclusionKey selects which sealed duty key an exclusion compares.
type ExclusionKey string

const (
	// ExcludeActor compares the raw duty actor.
	ExcludeActor ExclusionKey = "actor"
	// ExcludePerson compares the raw duty actor and its resolved person: a
	// user itself, or an agent's issuing user sponsor.
	ExcludePerson ExclusionKey = "person_or_issuing_user_sponsor"
)

// Valid reports whether k is a declared exclusion key.
func (k ExclusionKey) Valid() bool { return k == ExcludeActor || k == ExcludePerson }

// Disposition is the timeout disposition of a policy.
type Disposition string

const (
	DispositionFailure  Disposition = "failure"
	DispositionEscalate Disposition = "escalate"
	DispositionStale    Disposition = "stale"
)

// ScalarKind is the JSON domain of a protected-field equality literal.
type ScalarKind string

const (
	ScalarString  ScalarKind = "string"
	ScalarBoolean ScalarKind = "boolean"
	ScalarInteger ScalarKind = "integer"
)

// Scalar is a typed scalar equality literal: a string, a boolean or an
// integer. Value holds the string itself, "true"/"false", or the canonical
// base-10 integer. Equality is exact on kind and value, so the string "1"
// never equals the integer 1.
type Scalar struct {
	Kind  ScalarKind
	Value string
}

// StringScalar, BoolScalar and IntScalar construct typed literals.
func StringScalar(v string) Scalar { return Scalar{Kind: ScalarString, Value: v} }
func BoolScalar(v bool) Scalar     { return Scalar{Kind: ScalarBoolean, Value: strconv.FormatBool(v)} }
func IntScalar(v int64) Scalar     { return Scalar{Kind: ScalarInteger, Value: strconv.FormatInt(v, 10)} }

// Equal reports exact typed equality.
func (s Scalar) Equal(o Scalar) bool { return s.Kind == o.Kind && s.Value == o.Value }

// Validate checks that the literal is in its declared domain. Integers must
// be canonical and exactly representable as an IEEE 754 double, the number
// domain of the RFC 8785 canonical form.
func (s Scalar) Validate() error {
	switch s.Kind {
	case ScalarString:
		if !utf8.ValidString(s.Value) {
			return errors.New("string literal is not valid UTF-8")
		}
		return nil
	case ScalarBoolean:
		if s.Value != "true" && s.Value != "false" {
			return errors.New("boolean literal must be true or false")
		}
		return nil
	case ScalarInteger:
		v, err := strconv.ParseInt(s.Value, 10, 64)
		if err != nil || strconv.FormatInt(v, 10) != s.Value || !exactDouble(v) {
			return errors.New("integer literal must be canonical and exactly representable as an IEEE 754 double")
		}
		return nil
	}
	return fmt.Errorf("unknown scalar kind %q", s.Kind)
}

func (s Scalar) canonical() any {
	switch s.Kind {
	case ScalarBoolean:
		return s.Value == "true"
	case ScalarInteger:
		return json.Number(s.Value)
	}
	return s.Value
}

// Statement is one statement class a policy admits.
type Statement struct {
	Issuers        []string
	Installations  []string
	EvidenceKinds  []string
	Visibility     Disclosure
	ExclusiveGroup string
}

// Eligible restricts which counted principals a leaf admits. Every entry
// must match: principal type, each protected field by exact typed equality,
// and membership of the branch-zero member_of node.
type Eligible struct {
	PrincipalTypes []string
	ProtectedField map[string]Scalar
	MemberOf       *model.Ref
}

// Collapse is "self" (the zero value) or a bounded principal-relation
// traversal to a terminal type. Relation collapse is decoded and validated;
// Admit refuses it in V1 with ClassCollapseUnsupported.
type Collapse struct {
	Relation     string
	TerminalType string
	MaxDepth     int
}

// IsSelf reports whether the leaf counts the attesting principal itself.
func (c Collapse) IsSelf() bool { return c == Collapse{} }

// Exclusion removes attesters bound to a sealed duty of the gate instance.
type Exclusion struct {
	Duty string
	Key  ExclusionKey
}

// Leaf counts distinct eligible keys for one statement class.
//
// The V1 decoder requires require_presence (it is always explicit, so its
// presence is never erased) and refuses an explicit require_live_session
// false, which the typed model could not distinguish from omission.
type Leaf struct {
	ID                 string
	Min                int
	Statement          string
	Eligible           Eligible
	CollapseVia        Collapse
	Exclude            []Exclusion
	RequirePresence    bool
	RequireLiveSession bool
}

// Node is one success or failure tree node: exactly one of AllOf, AnyOf or
// Leaf is set. A combinator slice that is set must not be empty.
type Node struct {
	AllOf []Node
	AnyOf []Node
	Leaf  *Leaf
}

// Timeout is the policy timeout. AfterNS is positive; a failure disposition
// requires Action and the other dispositions forbid it.
type Timeout struct {
	AfterNS     uint64
	Disposition Disposition
	Action      string
}

// Policy is one typed attestation policy: {statements, success, failure?,
// distinct_duties?, on_success, on_failure?, timeout?, disclosure}.
// OnSuccess, OnFailure and Timeout.Action name actions of the gate type's
// workflow.
type Policy struct {
	Statements     map[string]Statement
	Success        Node
	Failure        *Node
	DistinctDuties [][]string
	OnSuccess      string
	OnFailure      string
	Timeout        *Timeout
	Disclosure     Disclosure
}

// PolicyLeaf is one leaf of a policy with its tree and JSON pointer.
type PolicyLeaf struct {
	Leaf    Leaf
	Failure bool
	Path    string
}

// DefinitionCode classifies a definition refusal.
type DefinitionCode string

const (
	CodeSyntax        DefinitionCode = "syntax"
	CodeSize          DefinitionCode = "size"
	CodeDepth         DefinitionCode = "depth"
	CodeTrailing      DefinitionCode = "trailing"
	CodeDuplicate     DefinitionCode = "duplicate_member"
	CodeUnknownMember DefinitionCode = "unknown_member"
	CodeMissingMember DefinitionCode = "missing_member"
	CodeType          DefinitionCode = "type"
	CodeValue         DefinitionCode = "value"
	CodeReference     DefinitionCode = "reference"
	CodeLimit         DefinitionCode = "limit"
	CodeConflict      DefinitionCode = "conflict"
)

// DefinitionError is a typed decode or validation refusal. Path is the RFC
// 6901 JSON pointer of the offending member ("" is the whole document).
type DefinitionError struct {
	Code   DefinitionCode
	Path   string
	Reason string
}

func (e *DefinitionError) Error() string {
	return fmt.Sprintf("gateattest: %s at %q: %s", e.Code, e.Path, e.Reason)
}

func defErr(code DefinitionCode, path, format string, args ...any) error {
	return &DefinitionError{Code: code, Path: path, Reason: fmt.Sprintf(format, args...)}
}

// DecodePolicy strictly decodes one attestation policy definition: exactly
// one JSON document to EOF, at most MaxDefinitionBytes and MaxJSONDepth,
// valid UTF-8 with paired surrogate escapes, duplicate members refused after
// unescaping, closed objects at every level, numbers kept as their literal
// text, and null nowhere. The decoded policy is then validated.
func DecodePolicy(data []byte) (Policy, error) {
	root, err := parseDocument(data)
	if err != nil {
		return Policy{}, err
	}
	p, err := decodePolicy(root)
	if err != nil {
		return Policy{}, err
	}
	if err := p.validateAt(root.path); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// UnmarshalJSON decodes with DecodePolicy.
func (p *Policy) UnmarshalJSON(data []byte) error {
	decoded, err := DecodePolicy(data)
	if err != nil {
		return err
	}
	*p = decoded
	return nil
}

// MarshalJSON returns CanonicalJSON.
func (p Policy) MarshalJSON() ([]byte, error) { return p.CanonicalJSON() }

// Validate checks every semantic rule of a policy:
//   - at least one statement; nonempty unique issuer and installation sets,
//     unique evidence kinds, a declared visibility and a key exclusive group;
//   - each tree node is exactly one of all_of, any_of or a leaf, combinators
//     are nonempty, at most MaxTreeDepth levels and MaxLeaves leaves in all;
//   - leaf IDs are unique keys, min is 1..MaxLeafMin, the statement is
//     declared, principal types are a nonempty set, protected_field is
//     nonempty with valid literals, member_of is a branch-zero ID ref, the
//     collapse is self or a bounded relation, exclusions name a duty with
//     key actor or person_or_issuing_user_sponsor and do not repeat;
//   - one statement class is never counted under mixed require_presence by
//     leaves whose principal types overlap;
//   - on_success is a key, and failure and on_failure come together;
//   - a timeout is positive and exactly representable, its disposition is
//     failure (with an action), escalate or stale (without one);
//   - each distinct_duties group names at least two distinct known leaves;
//   - disclosure is a declared profile.
func (p Policy) Validate() error { return p.validateAt("") }

func (p Policy) validateAt(base string) error {
	if len(p.Statements) == 0 {
		return defErr(CodeValue, base+"/statements", "a policy declares at least one statement")
	}
	for _, name := range sortedKeys(p.Statements) {
		path := base + "/statements/" + escapePointer(name)
		if !validKey(name) {
			return defErr(CodeValue, path, "statement name %q is not a valid key", name)
		}
		if err := validateStatement(p.Statements[name], path); err != nil {
			return err
		}
	}
	v := &policyValidator{policy: &p, ids: map[string]string{}}
	if err := v.node(p.Success, base+"/success", 1, false); err != nil {
		return err
	}
	if p.Failure != nil {
		if err := v.node(*p.Failure, base+"/failure", 1, true); err != nil {
			return err
		}
	}
	for i, a := range v.leaves {
		for _, b := range v.leaves[:i] {
			if a.Leaf.Statement != b.Leaf.Statement || a.Leaf.RequirePresence == b.Leaf.RequirePresence {
				continue
			}
			if shared, ok := firstShared(a.Leaf.Eligible.PrincipalTypes, b.Leaf.Eligible.PrincipalTypes); ok {
				return defErr(CodeConflict, a.Path+"/require_presence",
					"statement %q is counted by leaves %q and %q under mixed presence requirements for overlapping principal type %q",
					a.Leaf.Statement, b.Leaf.ID, a.Leaf.ID, shared)
			}
		}
	}
	if p.OnSuccess == "" {
		return defErr(CodeMissingMember, base+"/on_success", "a policy requires on_success")
	}
	if !validKey(p.OnSuccess) {
		return defErr(CodeValue, base+"/on_success", "on_success %q is not a valid key", p.OnSuccess)
	}
	switch {
	case p.Failure != nil && p.OnFailure == "":
		return defErr(CodeMissingMember, base+"/on_failure", "a failure rule requires on_failure")
	case p.Failure == nil && p.OnFailure != "":
		return defErr(CodeMissingMember, base+"/failure", "on_failure requires a failure rule")
	}
	if p.OnFailure != "" && !validKey(p.OnFailure) {
		return defErr(CodeValue, base+"/on_failure", "on_failure %q is not a valid key", p.OnFailure)
	}
	if t := p.Timeout; t != nil {
		path := base + "/timeout"
		if t.AfterNS == 0 || t.AfterNS > math.MaxInt64 || !exactDoubleUnsigned(t.AfterNS) {
			return defErr(CodeValue, path+"/after_ns", "after_ns must be a positive duration within int64 that is exactly representable as an IEEE 754 double")
		}
		switch t.Disposition {
		case DispositionFailure:
			if t.Action == "" {
				return defErr(CodeMissingMember, path+"/action", "a failure timeout requires an action")
			}
		case DispositionEscalate, DispositionStale:
			if t.Action != "" {
				return defErr(CodeConflict, path+"/action", "a %s timeout forbids an action", t.Disposition)
			}
		default:
			return defErr(CodeValue, path+"/disposition", "disposition %q is not failure, escalate or stale", t.Disposition)
		}
		if t.Action != "" && !validKey(t.Action) {
			return defErr(CodeValue, path+"/action", "timeout action %q is not a valid key", t.Action)
		}
	}
	for gi, group := range p.DistinctDuties {
		path := fmt.Sprintf("%s/distinct_duties/%d", base, gi)
		if len(group) < 2 {
			return defErr(CodeValue, path, "a distinct-duty group names at least two leaves")
		}
		seen := map[string]bool{}
		for i, id := range group {
			if seen[id] {
				return defErr(CodeValue, fmt.Sprintf("%s/%d", path, i), "leaf %q repeats in the group", id)
			}
			seen[id] = true
			if _, ok := v.ids[id]; !ok {
				return defErr(CodeReference, fmt.Sprintf("%s/%d", path, i), "distinct_duties names unknown leaf %q", id)
			}
		}
	}
	if !p.Disclosure.Valid() {
		return defErr(CodeValue, base+"/disclosure", "disclosure %q is not private_audit, participants or visible_summary", p.Disclosure)
	}
	return nil
}

type policyValidator struct {
	policy *Policy
	ids    map[string]string
	leaves []PolicyLeaf
}

func (v *policyValidator) node(n Node, path string, depth int, failure bool) error {
	arms := 0
	for _, set := range []bool{n.AllOf != nil, n.AnyOf != nil, n.Leaf != nil} {
		if set {
			arms++
		}
	}
	if arms != 1 {
		return defErr(CodeValue, path, "a rule is exactly one of all_of, any_of or a leaf")
	}
	if depth > MaxTreeDepth {
		return defErr(CodeLimit, path, "rule tree exceeds the depth budget of %d", MaxTreeDepth)
	}
	if n.Leaf != nil {
		return v.leaf(*n.Leaf, path, failure)
	}
	name, children := "all_of", n.AllOf
	if n.AnyOf != nil {
		name, children = "any_of", n.AnyOf
	}
	if len(children) == 0 {
		return defErr(CodeValue, path+"/"+name, "%s must name at least one rule", name)
	}
	for i, child := range children {
		if err := v.node(child, fmt.Sprintf("%s/%s/%d", path, name, i), depth+1, failure); err != nil {
			return err
		}
	}
	return nil
}

func (v *policyValidator) leaf(l Leaf, path string, failure bool) error {
	if len(v.leaves) >= MaxLeaves {
		return defErr(CodeLimit, path, "policy exceeds the budget of %d leaves", MaxLeaves)
	}
	if !validKey(l.ID) {
		return defErr(CodeValue, path+"/id", "leaf id %q is not a valid key", l.ID)
	}
	if previous, dup := v.ids[l.ID]; dup {
		return defErr(CodeValue, path+"/id", "leaf id %q repeats the leaf at %s", l.ID, previous)
	}
	if l.Min < 1 || l.Min > MaxLeafMin {
		return defErr(CodeValue, path+"/min", "min %d is not from 1 to %d", l.Min, MaxLeafMin)
	}
	if _, ok := v.policy.Statements[l.Statement]; !ok {
		return defErr(CodeReference, path+"/statement", "statement %q is not declared by the policy", l.Statement)
	}
	if err := keySet(l.Eligible.PrincipalTypes, path+"/eligible/principal_types", true); err != nil {
		return err
	}
	if fields := l.Eligible.ProtectedField; fields != nil {
		if len(fields) == 0 {
			return defErr(CodeValue, path+"/eligible/protected_field", "protected_field must not be empty")
		}
		for _, name := range sortedKeys(fields) {
			fp := path + "/eligible/protected_field/" + escapePointer(name)
			if !validKey(name) {
				return defErr(CodeValue, fp, "protected field %q is not a valid key", name)
			}
			if err := fields[name].Validate(); err != nil {
				return defErr(CodeValue, fp, "%v", err)
			}
		}
	}
	if m := l.Eligible.MemberOf; m != nil {
		if m.Validate() != nil || !m.IsID() || !validText(m.ID) || !m.Branch.IsZero() {
			return defErr(CodeValue, path+"/eligible/member_of", "member_of must be a nonempty ID ref on branch zero")
		}
	}
	if c := l.CollapseVia; !c.IsSelf() {
		cp := path + "/collapse_via"
		if !validKey(c.Relation) || !validKey(c.TerminalType) {
			return defErr(CodeValue, cp, "a relation collapse names a relation key and a terminal type key")
		}
		if c.MaxDepth < 1 || c.MaxDepth > MaxCollapseDepth {
			return defErr(CodeValue, cp+"/max_depth", "max_depth %d is not from 1 to %d", c.MaxDepth, MaxCollapseDepth)
		}
	}
	for i, ex := range l.Exclude {
		ep := fmt.Sprintf("%s/exclude/%d", path, i)
		if !validKey(ex.Duty) {
			return defErr(CodeValue, ep+"/duty", "duty %q is not a valid key", ex.Duty)
		}
		if !ex.Key.Valid() {
			return defErr(CodeValue, ep+"/key", "exclusion key %q is not actor or person_or_issuing_user_sponsor", ex.Key)
		}
		if slices.Contains(l.Exclude[:i], ex) {
			return defErr(CodeValue, ep, "exclusion %s/%s repeats", ex.Duty, ex.Key)
		}
	}
	v.ids[l.ID] = path
	v.leaves = append(v.leaves, PolicyLeaf{Leaf: l, Failure: failure, Path: path})
	return nil
}

func validateStatement(s Statement, path string) error {
	if err := keySet(s.Issuers, path+"/issuers", true); err != nil {
		return err
	}
	if err := keySet(s.Installations, path+"/installations", true); err != nil {
		return err
	}
	if err := keySet(s.EvidenceKinds, path+"/evidence_kinds", false); err != nil {
		return err
	}
	if !s.Visibility.Valid() {
		return defErr(CodeValue, path+"/visibility", "visibility %q is not private_audit, participants or visible_summary", s.Visibility)
	}
	if s.ExclusiveGroup != "" && !validKey(s.ExclusiveGroup) {
		return defErr(CodeValue, path+"/exclusive_group", "exclusive_group %q is not a valid key", s.ExclusiveGroup)
	}
	return nil
}

// keySet checks a finite set of keys: valid, unique and, where required,
// nonempty.
func keySet(values []string, path string, nonEmpty bool) error {
	if nonEmpty && len(values) == 0 {
		return defErr(CodeValue, path, "set must not be empty")
	}
	for i, value := range values {
		if !validKey(value) {
			return defErr(CodeValue, fmt.Sprintf("%s/%d", path, i), "%q is not a valid key", value)
		}
		if slices.Contains(values[:i], value) {
			return defErr(CodeValue, fmt.Sprintf("%s/%d", path, i), "%q repeats in the set", value)
		}
	}
	return nil
}

// Leaves returns every leaf in declaration order: the success tree, then
// the failure tree, each depth first.
func (p Policy) Leaves() []PolicyLeaf {
	var out []PolicyLeaf
	collectLeaves(p.Success, "/success", false, &out)
	if p.Failure != nil {
		collectLeaves(*p.Failure, "/failure", true, &out)
	}
	return out
}

func collectLeaves(n Node, path string, failure bool, out *[]PolicyLeaf) {
	if n.Leaf != nil {
		*out = append(*out, PolicyLeaf{Leaf: *n.Leaf, Failure: failure, Path: path})
		return
	}
	name, children := "all_of", n.AllOf
	if n.AnyOf != nil {
		name, children = "any_of", n.AnyOf
	}
	for i, child := range children {
		collectLeaves(child, fmt.Sprintf("%s/%s/%d", path, name, i), failure, out)
	}
}

// Leaf returns the leaf with the given ID.
func (p Policy) Leaf(id string) (PolicyLeaf, bool) {
	for _, l := range p.Leaves() {
		if l.Leaf.ID == id {
			return l, true
		}
	}
	return PolicyLeaf{}, false
}

// Clone returns a deep copy that shares no slice or map with p.
func (p Policy) Clone() Policy {
	out := p
	if p.Statements != nil {
		out.Statements = make(map[string]Statement, len(p.Statements))
		for name, s := range p.Statements {
			s.Issuers = slices.Clone(s.Issuers)
			s.Installations = slices.Clone(s.Installations)
			s.EvidenceKinds = slices.Clone(s.EvidenceKinds)
			out.Statements[name] = s
		}
	}
	out.Success = p.Success.clone()
	if p.Failure != nil {
		failure := p.Failure.clone()
		out.Failure = &failure
	}
	if p.DistinctDuties != nil {
		out.DistinctDuties = make([][]string, len(p.DistinctDuties))
		for i, group := range p.DistinctDuties {
			out.DistinctDuties[i] = slices.Clone(group)
		}
	}
	if p.Timeout != nil {
		timeout := *p.Timeout
		out.Timeout = &timeout
	}
	return out
}

func (n Node) clone() Node {
	out := Node{}
	if n.AllOf != nil {
		out.AllOf = make([]Node, len(n.AllOf))
		for i, child := range n.AllOf {
			out.AllOf[i] = child.clone()
		}
	}
	if n.AnyOf != nil {
		out.AnyOf = make([]Node, len(n.AnyOf))
		for i, child := range n.AnyOf {
			out.AnyOf[i] = child.clone()
		}
	}
	if n.Leaf != nil {
		leaf := *n.Leaf
		leaf.Eligible.PrincipalTypes = slices.Clone(leaf.Eligible.PrincipalTypes)
		leaf.Eligible.ProtectedField = maps.Clone(leaf.Eligible.ProtectedField)
		if leaf.Eligible.MemberOf != nil {
			ref := *leaf.Eligible.MemberOf
			leaf.Eligible.MemberOf = &ref
		}
		leaf.Exclude = slices.Clone(leaf.Exclude)
		out.Leaf = &leaf
	}
	return out
}

// CanonicalJSON returns the RFC 8785 (JCS) form of the validated policy. It
// uses the design member names; issuer, installation, evidence-kind and
// principal-type sets are sorted; leaves, exclusions and distinct-duty
// groups keep declaration order; optional members appear only when
// present; member_of keeps the ref codec's explicit branch presence; and
// every integer is exactly representable, so the JCS number form is exact.
// Member order, whitespace and string escapes of a source document never
// change it.
func (p Policy) CanonicalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	value, err := p.canonicalValue()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("gateattest: canonical policy encoding: %w", err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, fmt.Errorf("gateattest: canonical policy encoding: %w", err)
	}
	return canonical, nil
}

// Digest is the lowercase hex SHA-256 of CanonicalJSON; it equals
// gatestate.PolicyDigest of the canonical bytes.
func (p Policy) Digest() (string, error) {
	canonical, err := p.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return gatestate.PolicyDigest(canonical), nil
}

func (p Policy) canonicalValue() (map[string]any, error) {
	statements := make(map[string]any, len(p.Statements))
	for name, s := range p.Statements {
		value := map[string]any{
			"issuers":        sortedCopy(s.Issuers),
			"installations":  sortedCopy(s.Installations),
			"evidence_kinds": sortedCopy(s.EvidenceKinds),
			"visibility":     string(s.Visibility),
		}
		if s.ExclusiveGroup != "" {
			value["exclusive_group"] = s.ExclusiveGroup
		}
		statements[name] = value
	}
	success, err := canonicalNode(p.Success)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"statements": statements,
		"success":    success,
		"on_success": p.OnSuccess,
		"disclosure": string(p.Disclosure),
	}
	if p.Failure != nil {
		failure, err := canonicalNode(*p.Failure)
		if err != nil {
			return nil, err
		}
		out["failure"] = failure
		out["on_failure"] = p.OnFailure
	}
	if len(p.DistinctDuties) > 0 {
		groups := make([]any, len(p.DistinctDuties))
		for i, group := range p.DistinctDuties {
			groups[i] = slices.Clone(group)
		}
		out["distinct_duties"] = groups
	}
	if t := p.Timeout; t != nil {
		timeout := map[string]any{
			"after_ns":    json.Number(strconv.FormatUint(t.AfterNS, 10)),
			"disposition": string(t.Disposition),
		}
		if t.Action != "" {
			timeout["action"] = t.Action
		}
		out["timeout"] = timeout
	}
	return out, nil
}

func canonicalNode(n Node) (any, error) {
	if n.Leaf == nil {
		name, children := "all_of", n.AllOf
		if n.AnyOf != nil {
			name, children = "any_of", n.AnyOf
		}
		items := make([]any, len(children))
		for i, child := range children {
			value, err := canonicalNode(child)
			if err != nil {
				return nil, err
			}
			items[i] = value
		}
		return map[string]any{name: items}, nil
	}
	l := *n.Leaf
	eligible := map[string]any{"principal_types": sortedCopy(l.Eligible.PrincipalTypes)}
	if l.Eligible.ProtectedField != nil {
		fields := make(map[string]any, len(l.Eligible.ProtectedField))
		for name, value := range l.Eligible.ProtectedField {
			fields[name] = value.canonical()
		}
		eligible["protected_field"] = fields
	}
	if l.Eligible.MemberOf != nil {
		ref, err := l.Eligible.MemberOf.MarshalJSON()
		if err != nil {
			return nil, fmt.Errorf("gateattest: canonical member_of: %w", err)
		}
		eligible["member_of"] = json.RawMessage(ref)
	}
	var collapse any = "self"
	if !l.CollapseVia.IsSelf() {
		collapse = map[string]any{
			"relation":      l.CollapseVia.Relation,
			"terminal_type": l.CollapseVia.TerminalType,
			"max_depth":     l.CollapseVia.MaxDepth,
		}
	}
	out := map[string]any{
		"id":               l.ID,
		"min":              l.Min,
		"statement":        l.Statement,
		"eligible":         eligible,
		"collapse_via":     collapse,
		"require_presence": l.RequirePresence,
	}
	if len(l.Exclude) > 0 {
		exclude := make([]any, len(l.Exclude))
		for i, ex := range l.Exclude {
			exclude[i] = map[string]any{"duty": ex.Duty, "key": string(ex.Key)}
		}
		out["exclude"] = exclude
	}
	if l.RequireLiveSession {
		out["require_live_session"] = true
	}
	return out, nil
}

// decodePolicy builds the typed policy from a parsed node. It enforces the
// closed shapes, JSON kinds and number literals; validateAt enforces the
// semantic rules.
func decodePolicy(n *node) (Policy, error) {
	m, err := n.object("attestation policy",
		[]string{"statements", "success", "on_success", "disclosure"},
		"failure", "distinct_duties", "on_failure", "timeout")
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	statements := m["statements"]
	if statements.kind != kindObject {
		return Policy{}, typeErr(statements, "an object of statements")
	}
	p.Statements = make(map[string]Statement, len(statements.members))
	for _, member := range statements.members {
		s, err := decodeStatement(member.value)
		if err != nil {
			return Policy{}, err
		}
		p.Statements[member.name] = s
	}
	if p.Success, err = decodeNode(m["success"]); err != nil {
		return Policy{}, err
	}
	if node := m["failure"]; node != nil {
		failure, err := decodeNode(node)
		if err != nil {
			return Policy{}, err
		}
		p.Failure = &failure
	}
	if node := m["distinct_duties"]; node != nil {
		if node.kind != kindArray {
			return Policy{}, typeErr(node, "an array of leaf-ID groups")
		}
		if len(node.items) == 0 {
			return Policy{}, defErr(CodeValue, node.path, "an empty distinct_duties is the default; omit the member")
		}
		p.DistinctDuties = make([][]string, len(node.items))
		for i, item := range node.items {
			if p.DistinctDuties[i], err = stringList(item); err != nil {
				return Policy{}, err
			}
		}
	}
	if p.OnSuccess, err = presentString(m["on_success"]); err != nil {
		return Policy{}, err
	}
	if node := m["on_failure"]; node != nil {
		if p.OnFailure, err = presentString(node); err != nil {
			return Policy{}, err
		}
	}
	if node := m["timeout"]; node != nil {
		if p.Timeout, err = decodeTimeout(node); err != nil {
			return Policy{}, err
		}
	}
	disclosure, err := stringValue(m["disclosure"])
	if err != nil {
		return Policy{}, err
	}
	p.Disclosure = Disclosure(disclosure)
	return p, nil
}

func decodeStatement(n *node) (Statement, error) {
	m, err := n.object("statement", []string{"issuers", "installations", "evidence_kinds", "visibility"}, "exclusive_group")
	if err != nil {
		return Statement{}, err
	}
	var s Statement
	if s.Issuers, err = stringList(m["issuers"]); err != nil {
		return Statement{}, err
	}
	if s.Installations, err = stringList(m["installations"]); err != nil {
		return Statement{}, err
	}
	if s.EvidenceKinds, err = stringList(m["evidence_kinds"]); err != nil {
		return Statement{}, err
	}
	visibility, err := stringValue(m["visibility"])
	if err != nil {
		return Statement{}, err
	}
	s.Visibility = Disclosure(visibility)
	if node := m["exclusive_group"]; node != nil {
		if s.ExclusiveGroup, err = presentString(node); err != nil {
			return Statement{}, err
		}
	}
	return s, nil
}

// decodeNode decodes {"all_of":[...]}, {"any_of":[...]} or one leaf object.
func decodeNode(n *node) (Node, error) {
	if n.kind != kindObject {
		return Node{}, typeErr(n, "a rule object")
	}
	allOf, anyOf := n.member("all_of"), n.member("any_of")
	switch {
	case allOf != nil && anyOf != nil:
		return Node{}, defErr(CodeConflict, anyOf.path, "a rule has exactly one of all_of or any_of")
	case allOf != nil:
		children, err := decodeRuleList(n, "all_of")
		return Node{AllOf: children}, err
	case anyOf != nil:
		children, err := decodeRuleList(n, "any_of")
		return Node{AnyOf: children}, err
	}
	leaf, err := decodeLeaf(n)
	if err != nil {
		return Node{}, err
	}
	return Node{Leaf: &leaf}, nil
}

func decodeRuleList(n *node, name string) ([]Node, error) {
	m, err := n.object(name+" rule", []string{name})
	if err != nil {
		return nil, err
	}
	list := m[name]
	if list.kind != kindArray {
		return nil, typeErr(list, "an array of rules")
	}
	out := make([]Node, 0, len(list.items))
	for _, item := range list.items {
		child, err := decodeNode(item)
		if err != nil {
			return nil, err
		}
		out = append(out, child)
	}
	return out, nil
}

func decodeLeaf(n *node) (Leaf, error) {
	m, err := n.object("leaf",
		[]string{"id", "min", "statement", "eligible", "collapse_via", "require_presence"},
		"exclude", "require_live_session")
	if err != nil {
		return Leaf{}, err
	}
	var l Leaf
	if l.ID, err = stringValue(m["id"]); err != nil {
		return Leaf{}, err
	}
	min, err := integerValue(m["min"])
	if err != nil {
		return Leaf{}, err
	}
	if min < 1 || min > MaxLeafMin {
		return Leaf{}, defErr(CodeValue, m["min"].path, "min %d is not from 1 to %d", min, MaxLeafMin)
	}
	l.Min = int(min)
	if l.Statement, err = stringValue(m["statement"]); err != nil {
		return Leaf{}, err
	}
	if l.Eligible, err = decodeEligible(m["eligible"]); err != nil {
		return Leaf{}, err
	}
	if l.CollapseVia, err = decodeCollapse(m["collapse_via"]); err != nil {
		return Leaf{}, err
	}
	if node := m["exclude"]; node != nil {
		if node.kind != kindArray {
			return Leaf{}, typeErr(node, "an array of exclusions")
		}
		if len(node.items) == 0 {
			return Leaf{}, defErr(CodeValue, node.path, "an empty exclude is the default; omit the member")
		}
		for _, item := range node.items {
			em, err := item.object("exclusion", []string{"duty", "key"})
			if err != nil {
				return Leaf{}, err
			}
			duty, err := stringValue(em["duty"])
			if err != nil {
				return Leaf{}, err
			}
			key, err := stringValue(em["key"])
			if err != nil {
				return Leaf{}, err
			}
			l.Exclude = append(l.Exclude, Exclusion{Duty: duty, Key: ExclusionKey(key)})
		}
	}
	if l.RequirePresence, err = boolValue(m["require_presence"]); err != nil {
		return Leaf{}, err
	}
	if node := m["require_live_session"]; node != nil {
		live, err := boolValue(node)
		if err != nil {
			return Leaf{}, err
		}
		if !live {
			return Leaf{}, defErr(CodeValue, node.path, "require_live_session false is the default; omit the member")
		}
		l.RequireLiveSession = true
	}
	return l, nil
}

func decodeEligible(n *node) (Eligible, error) {
	m, err := n.object("eligible", []string{"principal_types"}, "protected_field", "member_of")
	if err != nil {
		return Eligible{}, err
	}
	var e Eligible
	if e.PrincipalTypes, err = stringList(m["principal_types"]); err != nil {
		return Eligible{}, err
	}
	if node := m["protected_field"]; node != nil {
		if node.kind != kindObject {
			return Eligible{}, typeErr(node, "an object of protected field literals")
		}
		e.ProtectedField = make(map[string]Scalar, len(node.members))
		for _, member := range node.members {
			value, err := decodeScalar(member.value)
			if err != nil {
				return Eligible{}, err
			}
			e.ProtectedField[member.name] = value
		}
	}
	if node := m["member_of"]; node != nil {
		ref, err := decodeRef(node)
		if err != nil {
			return Eligible{}, err
		}
		e.MemberOf = &ref
	}
	return e, nil
}

func decodeScalar(n *node) (Scalar, error) {
	switch n.kind {
	case kindString:
		return StringScalar(n.text), nil
	case kindBool:
		return Scalar{Kind: ScalarBoolean, Value: n.text}, nil
	case kindNumber:
		v, err := integerValue(n)
		if err != nil {
			return Scalar{}, err
		}
		return IntScalar(v), nil
	}
	return Scalar{}, typeErr(n, "a string, boolean or integer literal")
}

// decodeRef decodes a member_of ref {id, branch?}. Key refs are refused.
// The branch keeps its explicit presence, exactly as the model ref codec
// does, so {"id":X} and {"id":X,"branch":0} stay distinguishable.
func decodeRef(n *node) (model.Ref, error) {
	m, err := n.object("member_of ref", []string{"id"}, "branch")
	if err != nil {
		return model.Ref{}, err
	}
	id, err := stringValue(m["id"])
	if err != nil {
		return model.Ref{}, err
	}
	var branch model.Natural
	if node := m["branch"]; node != nil {
		v, err := integerValue(node)
		if err != nil {
			return model.Ref{}, err
		}
		if v < 0 {
			return model.Ref{}, defErr(CodeValue, node.path, "branch must not be negative")
		}
		branch = model.Natural(strconv.FormatInt(v, 10))
	}
	return model.RefByID(id, branch), nil
}

func decodeCollapse(n *node) (Collapse, error) {
	switch n.kind {
	case kindString:
		if n.text != "self" {
			return Collapse{}, defErr(CodeValue, n.path, `collapse_via is "self" or a relation object, not %q`, n.text)
		}
		return Collapse{}, nil
	case kindObject:
		m, err := n.object("relation collapse", []string{"relation", "terminal_type", "max_depth"})
		if err != nil {
			return Collapse{}, err
		}
		var c Collapse
		if c.Relation, err = presentString(m["relation"]); err != nil {
			return Collapse{}, err
		}
		if c.TerminalType, err = presentString(m["terminal_type"]); err != nil {
			return Collapse{}, err
		}
		depth, err := integerValue(m["max_depth"])
		if err != nil {
			return Collapse{}, err
		}
		if depth < 1 || depth > MaxCollapseDepth {
			return Collapse{}, defErr(CodeValue, m["max_depth"].path, "max_depth %d is not from 1 to %d", depth, MaxCollapseDepth)
		}
		c.MaxDepth = int(depth)
		return c, nil
	}
	return Collapse{}, typeErr(n, `"self" or a relation collapse object`)
}

func decodeTimeout(n *node) (*Timeout, error) {
	m, err := n.object("timeout", []string{"after_ns", "disposition"}, "action")
	if err != nil {
		return nil, err
	}
	after := m["after_ns"]
	if after.kind != kindNumber {
		return nil, typeErr(after, "an integer")
	}
	if !integerLiteral(after.text, false) {
		return nil, defErr(CodeValue, after.path, "after_ns %s is not a canonical nonnegative integer", after.text)
	}
	ns, err := strconv.ParseUint(after.text, 10, 64)
	if err != nil {
		return nil, defErr(CodeValue, after.path, "after_ns %s is out of range", after.text)
	}
	disposition, err := stringValue(m["disposition"])
	if err != nil {
		return nil, err
	}
	t := &Timeout{AfterNS: ns, Disposition: Disposition(disposition)}
	if node := m["action"]; node != nil {
		if t.Action, err = presentString(node); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// jsonKind is the JSON value kind of a parsed node.
type jsonKind uint8

const (
	kindNull jsonKind = iota + 1
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

func (k jsonKind) String() string {
	switch k {
	case kindNull:
		return "null"
	case kindBool:
		return "a boolean"
	case kindNumber:
		return "a number"
	case kindString:
		return "a string"
	case kindArray:
		return "an array"
	case kindObject:
		return "an object"
	}
	return "an unknown value"
}

// node is one parsed JSON value with its JSON pointer. Object members keep
// wire order; numbers keep their literal text.
type node struct {
	kind    jsonKind
	path    string
	text    string
	items   []*node
	members []member
}

type member struct {
	name  string
	value *node
}

func (n *node) member(name string) *node {
	for _, m := range n.members {
		if m.name == name {
			return m.value
		}
	}
	return nil
}

// object checks a closed object shape and returns its members by name.
func (n *node) object(what string, required []string, optional ...string) (map[string]*node, error) {
	if n.kind != kindObject {
		return nil, typeErr(n, "an object ("+what+")")
	}
	out := make(map[string]*node, len(n.members))
	for _, m := range n.members {
		if !slices.Contains(required, m.name) && !slices.Contains(optional, m.name) {
			return nil, defErr(CodeUnknownMember, m.value.path, "%s has no member %q", what, m.name)
		}
		out[m.name] = m.value
	}
	for _, name := range required {
		if out[name] == nil {
			return nil, defErr(CodeMissingMember, n.path+"/"+escapePointer(name), "%s requires member %q", what, name)
		}
	}
	return out, nil
}

func typeErr(n *node, want string) error {
	return defErr(CodeType, n.path, "expected %s, found %s", want, n.kind)
}

func stringValue(n *node) (string, error) {
	if n.kind != kindString {
		return "", typeErr(n, "a string")
	}
	return n.text, nil
}

// presentString reads an optional string member that, when present, must
// be nonempty: the typed model represents omission as "", so an explicit
// empty string would be erased.
func presentString(n *node) (string, error) {
	value, err := stringValue(n)
	if err != nil {
		return "", err
	}
	if value == "" {
		return "", defErr(CodeValue, n.path, "an explicit empty string is not admitted; omit the member")
	}
	return value, nil
}

func boolValue(n *node) (bool, error) {
	if n.kind != kindBool {
		return false, typeErr(n, "a boolean")
	}
	return n.text == "true", nil
}

func stringList(n *node) ([]string, error) {
	if n.kind != kindArray {
		return nil, typeErr(n, "an array of strings")
	}
	out := make([]string, 0, len(n.items))
	for _, item := range n.items {
		value, err := stringValue(item)
		if err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, nil
}

// integerValue reads a JSON number written as a canonical integer literal
// (no fraction, exponent or leading zero) that is exactly representable as
// an IEEE 754 double. Equivalent spellings such as 1.0 or 1e0 are refused
// rather than normalized, so the typed value never erases the spelling.
func integerValue(n *node) (int64, error) {
	if n.kind != kindNumber {
		return 0, typeErr(n, "an integer")
	}
	if !integerLiteral(n.text, true) {
		return 0, defErr(CodeValue, n.path, "%s is not a canonical integer literal", n.text)
	}
	v, err := strconv.ParseInt(n.text, 10, 64)
	if err != nil || !exactDouble(v) {
		return 0, defErr(CodeValue, n.path, "%s is not exactly representable as an IEEE 754 double", n.text)
	}
	if v == 0 && n.text != "0" {
		return 0, defErr(CodeValue, n.path, "-0 is not a canonical integer literal")
	}
	return v, nil
}

// integerLiteral reports whether text is a base-10 integer literal without
// fraction, exponent or leading zero, with a minus sign only when signed.
func integerLiteral(text string, signed bool) bool {
	if signed {
		text = strings.TrimPrefix(text, "-")
	}
	if text == "" || len(text) > 1 && text[0] == '0' {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

func exactDouble(v int64) bool {
	f := float64(v)
	if f >= 0x1p63 || f < -0x1p63 {
		return false
	}
	return int64(f) == v
}

func exactDoubleUnsigned(v uint64) bool {
	f := float64(v)
	if f >= 0x1p64 {
		return false
	}
	return uint64(f) == v
}

// parseDocument parses exactly one JSON document into a node tree.
func parseDocument(data []byte) (*node, error) {
	if len(data) > MaxDefinitionBytes {
		return nil, defErr(CodeSize, "", "definition is %d bytes; the limit is %d", len(data), MaxDefinitionBytes)
	}
	if !utf8.Valid(data) {
		return nil, defErr(CodeSyntax, "", "definition is not valid UTF-8")
	}
	if err := checkSurrogateEscapes(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	root, err := parseValue(dec, "", 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, defErr(CodeTrailing, "", "definition must contain exactly one JSON document")
	}
	return root, nil
}

func parseValue(dec *json.Decoder, path string, depth int) (*node, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, syntaxErr(path, err)
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			if depth+1 > MaxJSONDepth {
				return nil, defErr(CodeDepth, path, "definition exceeds the JSON depth limit of %d", MaxJSONDepth)
			}
			n := &node{kind: kindObject, path: path}
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, syntaxErr(path, err)
				}
				name, ok := keyTok.(string)
				if !ok {
					return nil, defErr(CodeSyntax, path, "object member name is not a string")
				}
				childPath := path + "/" + escapePointer(name)
				if seen[name] {
					return nil, defErr(CodeDuplicate, childPath, "member %q repeats after unescaping", name)
				}
				seen[name] = true
				child, err := parseValue(dec, childPath, depth+1)
				if err != nil {
					return nil, err
				}
				n.members = append(n.members, member{name: name, value: child})
			}
			if err := closeDelim(dec, '}', path); err != nil {
				return nil, err
			}
			return n, nil
		case '[':
			if depth+1 > MaxJSONDepth {
				return nil, defErr(CodeDepth, path, "definition exceeds the JSON depth limit of %d", MaxJSONDepth)
			}
			n := &node{kind: kindArray, path: path}
			for dec.More() {
				child, err := parseValue(dec, path+"/"+strconv.Itoa(len(n.items)), depth+1)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, child)
			}
			if err := closeDelim(dec, ']', path); err != nil {
				return nil, err
			}
			return n, nil
		}
		return nil, defErr(CodeSyntax, path, "unexpected delimiter %q", v)
	case string:
		return &node{kind: kindString, path: path, text: v}, nil
	case json.Number:
		return &node{kind: kindNumber, path: path, text: v.String()}, nil
	case bool:
		return &node{kind: kindBool, path: path, text: strconv.FormatBool(v)}, nil
	case nil:
		return &node{kind: kindNull, path: path}, nil
	}
	return nil, defErr(CodeSyntax, path, "unexpected JSON token")
}

func closeDelim(dec *json.Decoder, want json.Delim, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return syntaxErr(path, err)
	}
	if tok != want {
		return defErr(CodeSyntax, path, "expected %q", want)
	}
	return nil
}

func syntaxErr(path string, err error) error {
	if err == io.EOF {
		return defErr(CodeSyntax, path, "unexpected end of definition")
	}
	return defErr(CodeSyntax, path, "%v", err)
}

// checkSurrogateEscapes refuses a \u escape that encodes an unpaired UTF-16
// surrogate. encoding/json would silently replace it with U+FFFD, erasing
// the encoded value. Other syntax errors are left to the decoder.
func checkSurrogateEscapes(data []byte) error {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(data) {
				return nil
			}
			if data[i+1] != 'u' {
				i++
				continue
			}
			r, ok := hex4(data, i+2)
			if !ok {
				return nil
			}
			i += 5
			switch {
			case r >= 0xD800 && r <= 0xDBFF:
				if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
					return defErr(CodeSyntax, "", "unpaired UTF-16 surrogate escape")
				}
				low, ok := hex4(data, i+3)
				if !ok || low < 0xDC00 || low > 0xDFFF {
					return defErr(CodeSyntax, "", "unpaired UTF-16 surrogate escape")
				}
				i += 6
			case r >= 0xDC00 && r <= 0xDFFF:
				return defErr(CodeSyntax, "", "unpaired UTF-16 surrogate escape")
			}
		}
	}
	return nil
}

func hex4(data []byte, at int) (rune, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(data[at:at+4]), 16, 32)
	if err != nil {
		return 0, false
	}
	return rune(v), true
}

// escapePointer escapes one RFC 6901 reference token.
func escapePointer(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}

// validKey is the definition key grammar: the ontology key grammar, valid
// UTF-8 without control characters or surrounding space, at most
// MaxKeyBytes.
func validKey(s string) bool {
	return validText(s) && model.ValidOntologyKey(s)
}

// validText is a nonempty bounded UTF-8 string without control characters
// or surrounding space, such as an opaque node ID.
func validText(s string) bool {
	return s != "" && len(s) <= MaxKeyBytes && utf8.ValidString(s) && strings.TrimSpace(s) == s &&
		!strings.ContainsFunc(s, unicode.IsControl)
}

func firstShared(a, b []string) (string, bool) {
	for _, value := range a {
		if slices.Contains(b, value) {
			return value, true
		}
	}
	return "", false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedCopy(values []string) []string {
	out := append(make([]string, 0, len(values)), values...)
	sort.Strings(out)
	return out
}

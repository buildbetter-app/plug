package gateattest

import (
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Class is a closed ineligibility class of a refused submission.
type Class string

const (
	// Statement-level classes, checked first and in this order.
	ClassIssuer       Class = "issuer"
	ClassInstallation Class = "installation"
	// ClassStatementClass: no leaf of the policy counts the statement (the
	// writer also uses it for a statement the sealed instance does not
	// admit).
	ClassStatementClass Class = "statement_class"
	// Leaf-level classes, in check order.
	ClassPrincipalType       Class = "principal_type"
	ClassField               Class = "field"
	ClassMembership          Class = "membership"
	ClassCollapseUnsupported Class = "collapse_unsupported"
	ClassDutyUnknown         Class = "duty_unknown"
	ClassExcluded            Class = "excluded"
	// ClassInactive is assigned by the writer to a caller whose principal
	// binding is not active; Admit never returns it.
	ClassInactive Class = "inactive"
)

// leafStage orders leaf-level classes by how far a submission got through a
// leaf's checks. When no leaf admits a submission, Admit reports the class
// of the leaf it got furthest in, ties broken by declaration order.
func (c Class) leafStage() int {
	switch c {
	case ClassPrincipalType:
		return 1
	case ClassField:
		return 2
	case ClassMembership:
		return 3
	case ClassCollapseUnsupported:
		return 4
	case ClassDutyUnknown, ClassExcluded:
		return 5
	}
	return 0
}

// Facts are the host-derived attributes of the submitting caller at the
// writer's pinned instant. Only the actor's kind and ID are used; its
// sponsor and caveats never change the counted key under self collapse.
type Facts struct {
	Actor         model.PrincipalRef
	Installation  string
	Issuer        string
	PrincipalType string
	Fields        map[string]Scalar
	MemberOf      []model.Ref
}

// ActorKey is the counted identity of a principal under self collapse:
// "kind:id", the same spelling as the store's receipt principal key.
func ActorKey(p model.PrincipalRef) (string, bool) {
	bare := model.PrincipalRef{Kind: p.Kind, ID: p.ID}
	if bare.Validate() != nil || !validText(p.ID) {
		return "", false
	}
	return p.Kind + ":" + p.ID, true
}

// PersonKey resolves the person a principal stands for: a user without a
// sponsor is itself, and an agent is its issuing user sponsor. Any other
// shape has no determinate person.
func PersonKey(actor model.PrincipalRef, sponsor *model.PrincipalRef) (string, bool) {
	switch {
	case actor.Kind == "user" && sponsor == nil:
		return ActorKey(actor)
	case actor.Kind == "agent" && sponsor != nil && sponsor.Kind == "user":
		if _, ok := ActorKey(actor); !ok {
			return "", false
		}
		return ActorKey(*sponsor)
	}
	return "", false
}

// DutyKeys returns the keys an exclusion {duty, key} compares against the
// attester and its counted key. The duty must appear exactly once among the
// sealed duties with a valid actor and consistent sponsor presence. Key
// actor yields the raw duty actor; person_or_issuing_user_sponsor yields
// the raw duty actor and its PersonKey. An unknown, repeated or
// unresolvable duty returns false and holds every leaf that names it.
func DutyKeys(duties []gatestate.Duty, duty string, key ExclusionKey) ([]string, bool) {
	var found *gatestate.Duty
	for i := range duties {
		if duties[i].Name != duty {
			continue
		}
		if found != nil {
			return nil, false
		}
		found = &duties[i]
	}
	if found == nil || found.SponsorPresent != (found.Sponsor != nil) {
		return nil, false
	}
	actor, ok := ActorKey(found.Actor)
	if !ok {
		return nil, false
	}
	switch key {
	case ExcludeActor:
		return []string{actor}, true
	case ExcludePerson:
		person, ok := PersonKey(found.Actor, found.Sponsor)
		if !ok {
			return nil, false
		}
		if person == actor {
			return []string{actor}, true
		}
		return []string{actor, person}, true
	}
	return nil, false
}

// Counted is one leaf an observation counts toward and its counted key.
type Counted struct {
	Leaf     string `json:"leaf"`
	CountKey string `json:"countKey"`
}

// Ineligible is the refusal of a submission. Leaf names the leaf that set a
// leaf-level class.
type Ineligible struct {
	Class Class
	Leaf  string
}

// Admission is the eligibility of one submission, recorded at submission
// and never recomputed for a stored observation.
type Admission struct {
	Statement string
	// Leaves lists every leaf that counts the submission, in declaration
	// order, with its counted key.
	Leaves []Counted
	// Adverse is set when a counted leaf belongs to the failure tree.
	Adverse bool
	// RequiresPresence is set when a counted leaf requires presence; a
	// presence proof is superfluous otherwise.
	RequiresPresence bool
	// NeedsPresence is set when RequiresPresence holds and the submission
	// carried no proof; the writer must refuse it.
	NeedsPresence bool
	// Refusal is set when no leaf counts the submission.
	Refusal *Ineligible
}

// Admitted reports whether the submission counts toward at least one leaf
// with the assurance it carried.
func (a Admission) Admitted() bool {
	return a.Refusal == nil && len(a.Leaves) > 0 && !a.NeedsPresence
}

// ErrUnknownStatement refuses a statement the policy does not declare.
var ErrUnknownStatement = errors.New("gateattest: statement is not declared by the policy")

// Admit decides which leaves count a submission of statement by the caller
// described by f, against the sealed duties of the gate instance. presence
// reports whether the request carries a host-issued presence proof; Admit
// only records the need, the writer consumes the proof. Checks run in a
// fixed order: issuer, installation, then for each leaf counting the
// statement in declaration order: principal type, protected fields,
// membership, collapse (self only in V1), exclusions against the raw actor
// and the counted key, and presence. It is pure and deterministic.
func Admit(p Policy, statement string, f Facts, duties []gatestate.Duty, presence bool) (Admission, error) {
	if err := p.Validate(); err != nil {
		return Admission{}, err
	}
	st, ok := p.Statements[statement]
	if !ok {
		return Admission{}, fmt.Errorf("%w: %q", ErrUnknownStatement, statement)
	}
	actorKey, ok := ActorKey(f.Actor)
	if !ok {
		return Admission{}, errors.New("gateattest: admission facts carry no valid actor")
	}
	admission := Admission{Statement: statement}
	if !slices.Contains(st.Issuers, f.Issuer) {
		admission.Refusal = &Ineligible{Class: ClassIssuer}
		return admission, nil
	}
	if !slices.Contains(st.Installations, f.Installation) {
		admission.Refusal = &Ineligible{Class: ClassInstallation}
		return admission, nil
	}
	var refusal *Ineligible
	for _, pl := range p.Leaves() {
		if pl.Leaf.Statement != statement {
			continue
		}
		countKey, class := admitLeaf(pl.Leaf, f, actorKey, duties)
		if class != "" {
			if refusal == nil || class.leafStage() > refusal.Class.leafStage() {
				refusal = &Ineligible{Class: class, Leaf: pl.Leaf.ID}
			}
			continue
		}
		admission.Leaves = append(admission.Leaves, Counted{Leaf: pl.Leaf.ID, CountKey: countKey})
		if pl.Failure {
			admission.Adverse = true
		}
		if pl.Leaf.RequirePresence {
			admission.RequiresPresence = true
			admission.NeedsPresence = !presence
		}
	}
	if len(admission.Leaves) == 0 {
		if refusal == nil {
			refusal = &Ineligible{Class: ClassStatementClass}
		}
		admission.Refusal = refusal
	}
	return admission, nil
}

// admitLeaf returns the counted key, or the class of the first failed check.
func admitLeaf(l Leaf, f Facts, actorKey string, duties []gatestate.Duty) (string, Class) {
	if !slices.Contains(l.Eligible.PrincipalTypes, f.PrincipalType) {
		return "", ClassPrincipalType
	}
	for _, name := range sortedKeys(l.Eligible.ProtectedField) {
		got, ok := f.Fields[name]
		if !ok || !got.Equal(l.Eligible.ProtectedField[name]) {
			return "", ClassField
		}
	}
	if want := l.Eligible.MemberOf; want != nil && !slices.ContainsFunc(f.MemberOf, func(ref model.Ref) bool { return sameRef(ref, *want) }) {
		return "", ClassMembership
	}
	if !l.CollapseVia.IsSelf() {
		return "", ClassCollapseUnsupported
	}
	countKey := actorKey
	for _, ex := range l.Exclude {
		keys, ok := DutyKeys(duties, ex.Duty, ex.Key)
		if !ok {
			return "", ClassDutyUnknown
		}
		if slices.Contains(keys, actorKey) || slices.Contains(keys, countKey) {
			return "", ClassExcluded
		}
	}
	return countKey, ""
}

// sameRef compares two refs by selected arm, ID or key, and canonical
// branch, so {"id":X} and {"id":X,"branch":0} name the same node.
func sameRef(a, b model.Ref) bool {
	if a.Validate() != nil || b.Validate() != nil || a.IsID() != b.IsID() {
		return false
	}
	if !a.IsID() {
		return a.Key == b.Key
	}
	order, err := a.Branch.Compare(b.Branch)
	return err == nil && order == 0 && a.ID == b.ID
}

// Tallied is one stored observation as the evaluator sees it: its key, its
// statement, the leaves and counted keys recorded at submission, and
// whether its positive contribution is still live at this evaluation.
type Tallied struct {
	Key       string
	Statement string
	Leaves    []Counted
	Live      bool
}

// Outcome is the evaluated state of a gate epoch.
type Outcome string

const (
	OutcomePending Outcome = "pending"
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
)

// LeafResult is the evaluated count of one leaf. Keys are the distinct
// counted keys, sorted; Count is their number.
type LeafResult struct {
	ID        string   `json:"id"`
	Min       int      `json:"min"`
	Count     int      `json:"count"`
	Satisfied bool     `json:"satisfied"`
	Keys      []string `json:"keys"`
}

// Result is the outcome and the per-leaf counts in declaration order.
type Result struct {
	Outcome Outcome
	Leaves  []LeafResult
}

var (
	// ErrSharedDomain refuses an evaluation in which a tree holds only by
	// counting one key toward two leaves of a distinct_duties group. V1
	// supports statically disjoint domains only and has no matcher, so it
	// refuses rather than choosing an assignment.
	ErrSharedDomain = errors.New("gateattest: distinct duties share a counted key; V1 has no matcher")
	// ErrInvalidTally refuses observations inconsistent with the policy.
	ErrInvalidTally = errors.New("gateattest: tally is inconsistent with the policy")
)

// Evaluate counts distinct counted keys per leaf and settles the epoch.
// Success-tree leaves count only Live observations; failure-tree leaves
// count every recorded eligible observation, so a veto stays sticky after
// its contributor lapses. all_of needs every child, any_of needs one. When
// both trees hold, failure wins. A tree that holds while two leaves of one
// distinct_duties group share a counted key returns ErrSharedDomain. It is
// pure and deterministic: observation order never changes the result.
func Evaluate(p Policy, observations []Tallied) (Result, error) {
	if err := p.Validate(); err != nil {
		return Result{}, err
	}
	leaves := p.Leaves()
	index := make(map[string]int, len(leaves))
	keys := make([]map[string]bool, len(leaves))
	for i, pl := range leaves {
		index[pl.Leaf.ID] = i
		keys[i] = map[string]bool{}
	}
	seen := map[string]bool{}
	for _, o := range observations {
		if o.Key == "" || seen[o.Key] {
			return Result{}, fmt.Errorf("%w: observation key %q is empty or repeats", ErrInvalidTally, o.Key)
		}
		seen[o.Key] = true
		if _, ok := p.Statements[o.Statement]; !ok {
			return Result{}, fmt.Errorf("%w: observation %q has undeclared statement %q", ErrInvalidTally, o.Key, o.Statement)
		}
		counted := map[string]bool{}
		for _, c := range o.Leaves {
			i, ok := index[c.Leaf]
			if !ok || leaves[i].Leaf.Statement != o.Statement || c.CountKey == "" || counted[c.Leaf] {
				return Result{}, fmt.Errorf("%w: observation %q counts leaf %q inconsistently", ErrInvalidTally, o.Key, c.Leaf)
			}
			counted[c.Leaf] = true
			if !leaves[i].Failure && !o.Live {
				continue
			}
			keys[i][c.CountKey] = true
		}
	}
	result := Result{Outcome: OutcomePending, Leaves: make([]LeafResult, len(leaves))}
	satisfied := make(map[string]bool, len(leaves))
	for i, pl := range leaves {
		sorted := make([]string, 0, len(keys[i]))
		for key := range keys[i] {
			sorted = append(sorted, key)
		}
		sort.Strings(sorted)
		result.Leaves[i] = LeafResult{ID: pl.Leaf.ID, Min: pl.Leaf.Min, Count: len(sorted), Satisfied: len(sorted) >= pl.Leaf.Min, Keys: sorted}
		satisfied[pl.Leaf.ID] = result.Leaves[i].Satisfied
	}
	shared := map[bool]bool{}
	for _, group := range p.DistinctDuties {
		for a := range group {
			for b := a + 1; b < len(group); b++ {
				ia, ib := index[group[a]], index[group[b]]
				for key := range keys[ia] {
					if keys[ib][key] {
						shared[leaves[ia].Failure] = true
						shared[leaves[ib].Failure] = true
						break
					}
				}
			}
		}
	}
	if p.Failure != nil && holds(*p.Failure, satisfied) {
		if shared[true] {
			return Result{}, ErrSharedDomain
		}
		result.Outcome = OutcomeFailure
		return result, nil
	}
	if holds(p.Success, satisfied) {
		if shared[false] {
			return Result{}, ErrSharedDomain
		}
		result.Outcome = OutcomeSuccess
	}
	return result, nil
}

func holds(n Node, satisfied map[string]bool) bool {
	switch {
	case n.Leaf != nil:
		return satisfied[n.Leaf.ID]
	case n.AllOf != nil:
		for _, child := range n.AllOf {
			if !holds(child, satisfied) {
				return false
			}
		}
		return len(n.AllOf) > 0
	default:
		for _, child := range n.AnyOf {
			if holds(child, satisfied) {
				return true
			}
		}
		return false
	}
}

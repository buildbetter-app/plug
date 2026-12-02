// Package authzpermits is the provisional generalized-ontology V1 permit
// component. It is a rule set of explicit tuples, installed by the trusted
// host next to the fixed CP7 component in the authz.Chain that typed
// decisions evaluate (untyped routes never consult it). It
// grants only the exact create, typed transition and attest tuples it was
// constructed with: there is no wildcard principal, type, scope, action,
// statement or issuer, and it contributes nothing to list, read or claim
// filters.
package authzpermits

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Principal names one exact authenticated principal. Sponsor is the exact
// sponsor the caller must carry; a nil Sponsor requires explicit absence.
type Principal struct {
	Kind    string     `json:"kind"`
	ID      string     `json:"id"`
	Sponsor *Principal `json:"sponsor,omitempty"`
}

// Tuple is one explicit permit. Every member is exact.
//
//   - Create: Principal may create one node of Type in Project. The host
//     checks one Create per created node, including a generated gate.
//   - Transition: Principal may dispatch the typed action TransitionAction on
//     a node of Type in Project. The host still evaluates the action's
//     source state, guards and any obligation.
//   - Attest: Principal may submit Statement as Issuer on a gate node of Type
//     in Project. It confers no presence, eligibility or decision.
type Tuple struct {
	Principal        Principal    `json:"principal"`
	Action           authz.Action `json:"action"`
	Type             string       `json:"type"`
	Project          model.Ref    `json:"project"`
	TransitionAction string       `json:"transitionAction,omitempty"`
	Statement        string       `json:"statement,omitempty"`
	Issuer           string       `json:"issuer,omitempty"`
}

func (p Principal) validate(depth int) error {
	switch p.Kind {
	case "user", "agent", "service":
	default:
		return fmt.Errorf("unsupported permit principal kind %q", p.Kind)
	}
	if !authz.ValidID(p.ID) {
		return errors.New("invalid permit principal id")
	}
	if p.Sponsor != nil {
		if depth > 0 {
			return errors.New("permit sponsor chains are limited to one sponsor")
		}
		if p.Kind == "user" {
			return errors.New("a user permit principal cannot carry a sponsor")
		}
		return p.Sponsor.validate(depth + 1)
	}
	return nil
}

// Validate refuses incomplete or wildcard-shaped tuples.
func (t Tuple) Validate() error {
	if err := t.Principal.validate(0); err != nil {
		return err
	}
	if !authz.ValidID(t.Type) {
		return errors.New("invalid permit type")
	}
	if err := authz.CanonicalRef(t.Project); err != nil {
		return fmt.Errorf("invalid permit project scope: %w", err)
	}
	transition, attest := t.TransitionAction != "", t.Statement != "" || t.Issuer != ""
	switch t.Action {
	case authz.Create:
		if transition || attest {
			return errors.New("create permit cannot name an action, statement or issuer")
		}
	case authz.Transition:
		if !authz.ValidID(t.TransitionAction) || attest {
			return errors.New("transition permit requires exactly one typed action")
		}
	case authz.Attest:
		if transition || !authz.ValidID(t.Statement) || !authz.ValidID(t.Issuer) {
			return errors.New("attest permit requires one statement class and one issuer")
		}
	default:
		return fmt.Errorf("unsupported permit action %q", t.Action)
	}
	return nil
}

func (t Tuple) key() string {
	parts := []string{string(t.Action), t.Principal.Kind, t.Principal.ID}
	if t.Principal.Sponsor != nil {
		parts = append(parts, t.Principal.Sponsor.Kind, t.Principal.Sponsor.ID)
	} else {
		parts = append(parts, "", "")
	}
	parts = append(parts, t.Type, t.Project.ID, t.TransitionAction, t.Statement, t.Issuer)
	return authz.Encode(parts...)
}

// RuleSet is the installed finite permit component.
type RuleSet struct {
	namespace authz.Namespace
	tuples    []Tuple
}

// New validates every tuple and refuses duplicates. An empty tuple list is
// valid and grants nothing.
func New(namespace authz.Namespace, tuples []Tuple) (*RuleSet, error) {
	if err := namespace.Validate(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(tuples))
	owned := make([]Tuple, 0, len(tuples))
	for i, tuple := range tuples {
		if err := tuple.Validate(); err != nil {
			return nil, fmt.Errorf("permit %d: %w", i, err)
		}
		key := tuple.key()
		if seen[key] {
			return nil, fmt.Errorf("permit %d: duplicate tuple", i)
		}
		seen[key] = true
		owned = append(owned, cloneTuple(tuple))
	}
	sort.Slice(owned, func(i, j int) bool { return owned[i].key() < owned[j].key() })
	return &RuleSet{namespace: namespace, tuples: owned}, nil
}

// Tuples returns an owned copy of the installed tuples in canonical order.
func (r *RuleSet) Tuples() []Tuple {
	if r == nil {
		return nil
	}
	out := make([]Tuple, len(r.tuples))
	for i, tuple := range r.tuples {
		out[i] = cloneTuple(tuple)
	}
	return out
}

// Namespace returns the installation namespace this component is bound to.
func (r *RuleSet) Namespace() authz.Namespace { return r.namespace }

func cloneTuple(t Tuple) Tuple {
	if t.Principal.Sponsor != nil {
		sponsor := *t.Principal.Sponsor
		t.Principal.Sponsor = &sponsor
	}
	return t
}

// Compile grants nothing to list, read or claim filters.
func (r *RuleSet) Compile(q authz.ListRequest) (authz.FilterTemplate, error) {
	q, err := authz.FreezeList(q)
	if err != nil {
		return authz.FilterTemplate{}, err
	}
	return authz.FilterTemplate{Namespace: r.namespace, Request: q, Permit: authz.FilterExpr{Op: authz.False}, Forbid: authz.FilterExpr{Op: authz.False}}, nil
}

func typedRequest(q authz.CheckRequest) bool {
	if q.Resource.Kind != authz.Bead || authz.CanonicalRef(q.Resource.Ref) != nil {
		return false
	}
	if !authz.ValidID(q.Typed.Type) || authz.CanonicalRef(q.Typed.Project) != nil {
		return false
	}
	switch q.Action {
	case authz.Create:
		return q.Typed.Action == "" && q.Typed.Statement == "" && q.Typed.Issuer == ""
	case authz.Transition:
		return authz.ValidID(q.Typed.Action) && q.Typed.Statement == "" && q.Typed.Issuer == ""
	case authz.Attest:
		return q.Typed.Action == "" && authz.ValidID(q.Typed.Statement) && authz.ValidID(q.Typed.Issuer)
	}
	return false
}

func samePrincipal(want Principal, got model.PrincipalRef) bool {
	if want.Kind != got.Kind || want.ID != got.ID || len(got.Caveats) != 0 {
		return false
	}
	if want.Sponsor == nil || got.Sponsor == nil {
		return want.Sponsor == nil && got.Sponsor == nil
	}
	sponsor := got.Sponsor
	return want.Sponsor.Kind == sponsor.Kind && want.Sponsor.ID == sponsor.ID && sponsor.Sponsor == nil && len(sponsor.Caveats) == 0
}

func (t Tuple) matches(q authz.CheckRequest) bool {
	if t.Action != q.Action || t.Type != q.Typed.Type || t.Project.ID != q.Typed.Project.ID {
		return false
	}
	switch t.Action {
	case authz.Transition:
		if t.TransitionAction != q.Typed.Action {
			return false
		}
	case authz.Attest:
		if t.Statement != q.Typed.Statement || t.Issuer != q.Typed.Issuer {
			return false
		}
	}
	return samePrincipal(t.Principal, q.Caller.Principal)
}

// Eval allows only an exact tuple match whose project scope is active in the
// host's pinned authority snapshot. Everything else is NoDecision, so the
// chain denies unless another installed component permits it.
func (r *RuleSet) Eval(ctx context.Context, s authz.Slice, requests []authz.CheckRequest) ([]authz.Decision, error) {
	out := make([]authz.Decision, len(requests))
	if s == nil {
		return nil, errors.New("permit snapshot unavailable")
	}
	if s.Namespace() != r.namespace {
		return nil, errors.New("permit namespace changed")
	}
	for i, q := range requests {
		out[i].Effect = authz.NoDecision
		if !typedRequest(q) {
			continue
		}
		matched := false
		for _, tuple := range r.tuples {
			if tuple.matches(q) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		active, err := s.ProjectActive(ctx, q.Typed.Project)
		if err != nil {
			return nil, err
		}
		if active {
			out[i] = authz.Decision{Effect: authz.Allow, Reasons: []string{"v1permit." + strings.ToLower(string(q.Action))}}
		}
	}
	return out, nil
}

var _ authz.RuleSet = (*RuleSet)(nil)

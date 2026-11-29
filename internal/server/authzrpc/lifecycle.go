package authzrpc

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/core/service"
)

// LifecyclePolicyConfig is trusted installation state, not a public policy
// selector. The host maintains Ref through its administrative storage path.
type LifecyclePolicyConfig struct{ Ref model.Ref }

// LifecyclePolicy is the body of a host-owned lifecycle_policy record. Each
// grant is exact: there are no wildcard principals, statuses, projects or
// actions. Public bead operations cannot write this record kind.
type LifecyclePolicy struct {
	Namespace authz.Namespace  `json:"namespace"`
	Grants    []LifecycleGrant `json:"grants"`
}

type LifecycleGrant struct {
	Principal  model.PrincipalRef   `json:"principal"`
	Project    model.Ref            `json:"project,omitzero"`
	Scope      *model.ScopeSelector `json:"scope,omitempty"`
	Type       string               `json:"type"`
	FromStatus string               `json:"fromStatus"`
	ToStatus   string               `json:"toStatus"`
	Actions    []authz.Action       `json:"actions"`
	Effect     authz.Effect         `json:"effect"`
}

type lifecycleRuleSet struct {
	namespace authz.Namespace
	ref       model.Ref
}

func (r *lifecycleRuleSet) Compile(q authz.ListRequest) (authz.FilterTemplate, error) {
	// This rule grants only exact close checks. It adds no list/read/claim
	// permit and cannot widen the finite fixed component's compiled predicate.
	q, err := authz.FreezeList(q)
	if err != nil {
		return authz.FilterTemplate{}, err
	}
	return authz.FilterTemplate{Namespace: r.namespace, Request: q, Permit: authz.FilterExpr{Op: authz.False}, Forbid: authz.FilterExpr{Op: authz.False}}, nil
}

func closeCheck(q authz.CheckRequest) bool {
	return q.Resource.Kind == authz.Bead && (q.Method == "bead.close" || q.Method == "tx.apply") &&
		(q.Action == authz.Modify || q.Action == authz.Transition || q.Action == authz.OverrideGuard) &&
		(authz.ValidID(q.Transition.Project) || q.Transition.Scope.Validate() == nil) && authz.ValidID(q.Transition.Type) &&
		authz.ValidID(q.Transition.FromStatus) && authz.ValidID(q.Transition.ToStatus)
}

func (r *lifecycleRuleSet) Eval(ctx context.Context, source authz.Slice, requests []authz.CheckRequest) ([]authz.Decision, error) {
	out := make([]authz.Decision, len(requests))
	needed := false
	for i, q := range requests {
		out[i].Effect = authz.NoDecision
		needed = needed || closeCheck(q)
	}
	if !needed {
		return out, nil
	}
	// Mixed source/core proposals retain the same tracked authority snapshot.
	// Ordinary lifecycle grants still resolve their bead from that snapshot,
	// rather than from the source wrapper's provider project assignments.
	if active, ok := source.(*sourceWriteSlice); ok {
		source = active.Slice
	}
	s, ok := source.(*slice)
	if !ok || s == nil || s.snapshot == nil || s.Namespace() != r.namespace {
		return nil, fmt.Errorf("lifecycle policy snapshot unavailable")
	}
	// Get records both a hit's source revision and a missing policy on the
	// exact Writer reader. No cached or request-supplied policy is consulted.
	rows, err := s.snapshot.Get(ctx, []model.Ref{r.ref})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return out, nil
	}
	if len(rows) != 1 || rows[0].Kind != "lifecycle_policy" {
		return nil, fmt.Errorf("invalid lifecycle policy source")
	}
	var policy LifecyclePolicy
	if err := json.Unmarshal(rows[0].Body, &policy); err != nil {
		return nil, err
	}
	if policy.Namespace != r.namespace {
		return nil, fmt.Errorf("lifecycle policy namespace changed")
	}
	for _, grant := range policy.Grants {
		if grant.Principal.Kind != "user" || grant.Principal.Sponsor != nil || len(grant.Principal.Caveats) != 0 || !authz.ValidID(grant.Principal.ID) ||
			!grant.validScope(s.scopes != nil) || !authz.ValidID(grant.Type) || !authz.ValidID(grant.FromStatus) || !authz.ValidID(grant.ToStatus) ||
			(grant.Effect != authz.Allow && grant.Effect != authz.Deny) || len(grant.Actions) == 0 {
			return nil, fmt.Errorf("invalid lifecycle grant")
		}
		for _, action := range grant.Actions {
			if action != authz.Modify && action != authz.Transition && action != authz.OverrideGuard {
				return nil, fmt.Errorf("invalid lifecycle action")
			}
		}
	}
	for i, q := range requests {
		if !closeCheck(q) || q.Caller.Principal.Kind != "user" {
			continue
		}
		legacy, target, err := s.lifecycleScopes(ctx, q)
		if err != nil {
			return nil, err
		}
		for _, grant := range policy.Grants {
			match := grant.Project == legacy && legacy.ID != ""
			if s.scopes != nil && grant.Scope == nil {
				match = legacy.ID != "" && grant.Project.ID == legacy.ID
			}
			if grant.Scope != nil {
				match = *grant.Scope == target
			}
			if !match || !samePrincipal(grant.Principal, q.Caller.Principal) || grant.Type != q.Transition.Type || grant.FromStatus != q.Transition.FromStatus || grant.ToStatus != q.Transition.ToStatus {
				continue
			}
			for _, action := range grant.Actions {
				if action == q.Action && out[i].Effect != authz.Deny {
					out[i] = authz.Decision{Effect: grant.Effect, Reasons: []string{"native_lifecycle_policy"}}
				}
			}
		}
	}
	return out, nil
}

func (g LifecycleGrant) validScope(marked bool) bool {
	if g.Scope != nil {
		return marked && g.Project == (model.Ref{}) && g.Scope.Validate() == nil
	}
	return authz.CanonicalRef(g.Project) == nil
}

// Resolve both grant namespaces on the same snapshot as the pinned policy.
// A legacy grant matches only its original active registry ref. A native
// grant matches the active declared selector carried by the close proof.
func (s *slice) lifecycleScopes(ctx context.Context, q authz.CheckRequest) (model.Ref, model.ScopeSelector, error) {
	var legacy model.Ref
	var target model.ScopeSelector
	if s.scopes == nil {
		binding, err := s.ProjectForBead(ctx, q.Resource.Ref)
		if err != nil || !binding.Found || binding.Name != q.Transition.Project {
			return legacy, target, err
		}
		// Record the dependency before observing activity, including a miss.
		if err := s.observeLifecycleScope(ctx, authz.ProjectScope, binding.Ref); err != nil {
			return legacy, target, err
		}
		active, err := s.ProjectActive(ctx, binding.Ref)
		if active {
			legacy = binding.Ref
		}
		return legacy, target, err
	}
	current, found, err := s.targetBinding(ctx, q.Resource)
	if err != nil || !found || current != q.Transition.Scope {
		return legacy, target, err
	}
	if err := s.observeLifecycleScope(ctx, authz.NodeScope, model.Ref{ID: current.ID}); err != nil {
		return legacy, target, err
	}
	if p, ok := s.scopes.legacy[current.ID]; ok {
		if err := s.observeLifecycleScope(ctx, authz.ProjectScope, p.Ref); err != nil {
			return legacy, target, err
		}
		original, eligible, err := s.ScopeCaveat(ctx, q.Resource, "projects")
		if err != nil {
			return legacy, target, err
		}
		if eligible {
			legacy = original
		}
	}
	return legacy, current, nil
}

func (s *slice) observeLifecycleScope(ctx context.Context, kind authz.ScopeKind, ref model.Ref) error {
	dep, err := authz.GrantDependency(s.Namespace(), authz.Scope{Kind: kind, Ref: ref})
	if err != nil {
		return err
	}
	return s.Record(ctx, dep)
}

func (c *Checker) closeContext(ctx context.Context, s *slice, ref model.Ref) (authz.TransitionContext, error) {
	if c == nil || c.ontology == nil || s == nil || s.snapshot == nil {
		return authz.TransitionContext{}, fmt.Errorf("close authority unavailable")
	}
	rows, err := s.snapshot.Get(ctx, []model.Ref{ref})
	if err != nil {
		return authz.TransitionContext{}, err
	}
	if len(rows) != 1 || rows[0].Kind != "bead" {
		return authz.TransitionContext{}, fmt.Errorf("existing close target required")
	}
	if s.scopes != nil {
		proof, err := s.scopes.member(ctx, ref.ID, s.selected)
		if err != nil {
			if _, _, e := scopeDecision(proof.Scope, err); e != nil {
				return authz.TransitionContext{}, hierarchyUnavailable()
			}
			return authz.TransitionContext{}, forbidden("close target is outside the active scope")
		}
		doc, _, from, err := scopeprojection.MigratedDocument(rows[0])
		if err != nil {
			return authz.TransitionContext{}, err
		}
		to, ok := s.scopes.policy.CloseStatus(proof.Overlay, doc.Type)
		if !ok || proof.Scope.Validate() != nil {
			return authz.TransitionContext{}, forbidden("missing scope or close slot")
		}
		return authz.TransitionContext{Scope: proof.Scope, Project: proof.Overlay, Type: doc.Type, FromStatus: from, ToStatus: to}, nil
	}
	doc, err := pipeline.DecodeDocument(rows[0].Body)
	if err != nil {
		return authz.TransitionContext{}, err
	}
	_, target, ok := c.ontology.CloseSlots(doc.Project, doc.Type)
	from, statusOK := doc.Fields["status"].(string)
	if !ok || !statusOK {
		return authz.TransitionContext{}, fmt.Errorf("close status unavailable")
	}
	return authz.TransitionContext{Project: doc.Project, Type: doc.Type, FromStatus: from, ToStatus: target}, nil
}

// ObserveTransitionPermission obtains an exact target-status decision from the
// installed chain using the caller's tracked Writer reader.
func (c *Checker) ObserveTransitionPermission(ctx context.Context, q service.TransitionPermissionRequest, reader port.SnapshotReader) (service.TransitionPermissionObservation, error) {
	observation := service.TransitionPermissionObservation{AuthzInstalled: true}
	if q.Action != string(authz.Transition) || q.Resource.Kind != "bead" || reader == nil {
		return observation, forbidden("invalid transition observation")
	}
	caller, err := c.callerFor(ctx, q.Principal)
	if err != nil {
		return observation, authzError(err)
	}
	s, err := c.load(ctx, reader, caller)
	if err != nil {
		return observation, authzError(err)
	}
	transition := authz.TransitionContext{Project: q.Project, Type: q.Type, FromStatus: q.FromStatus, ToStatus: q.ToStatus}
	if c.lifecycle && s.scopes != nil && (q.Method == "bead.close" || q.Method == "tx.apply") {
		current, err := c.closeContext(ctx, s, q.Resource.Ref)
		if err != nil {
			return observation, authzError(err)
		}
		if current.Type != q.Type || current.FromStatus != q.FromStatus || current.ToStatus != q.ToStatus || q.Project != "" && current.Project != q.Project {
			return observation, forbidden("transition differs from the current scoped close")
		}
		transition = current
	}
	requests := []authz.CheckRequest{{Caller: caller, Action: authz.Transition, Resource: authz.Resource{Kind: authz.Bead, Ref: q.Resource.Ref}, Method: q.Method, Transition: transition}}
	decisions, err := c.chain.Check(ctx, s, requests)
	if err != nil {
		return observation, authzError(err)
	}
	if len(decisions) != 1 {
		return observation, forbidden("invalid transition decision")
	}
	allowed := decisions[0].Effect == authz.Allow
	observation.Permission = &allowed
	return observation, nil
}

// The Writer stamps revision and updatedAt after authorization. Both must
// still match the stored body here. Status is the sole new mutable core field.
func validateScopedLifecycleImage(before, after model.Record, transition authz.TransitionContext, by model.PrincipalRef, caller authz.Caller, setters map[string]string) error {
	if transition.Scope.Validate() != nil || before.Body["status"] != transition.FromStatus || after.Body["status"] != transition.ToStatus {
		return forbidden("scoped lifecycle status changed outside the authorized transition")
	}
	for _, body := range []map[string]any{before.Body, after.Body} {
		fields, ok := body["fields"].(map[string]any)
		if _, present := fields["status"]; !ok || present {
			return forbidden("invalid scoped lifecycle fields")
		}
	}
	after.Body = maps.Clone(after.Body)
	// Preserve the stored absence for comparison when the Writer encodes its null slug.
	if _, hadSlug := before.Body["slug"]; !hadSlug && after.Body["slug"] == nil {
		delete(after.Body, "slug")
	}
	after.Body["status"] = before.Body["status"]
	return validateLifecycleImage(before, after, by, caller, setters)
}

// Lifecycle checks do not widen the existing CP7 Agent adapter. This narrow
// User-close guard verifies the stored/prepared images independently and
// rejects every permission-bearing reassignment and deputy mutation.
func validateLifecycleImage(before, after model.Record, by model.PrincipalRef, caller authz.Caller, setters map[string]string) error {
	if by.Kind != "user" || !samePrincipal(by, caller.Principal) || authz.CanonicalRef(before.Ref) != nil || before.Ref != after.Ref || before.Kind != "bead" || after.Kind != before.Kind || before.Revision.IsZero() || before.Body == nil || after.Body == nil {
		return forbidden("invalid lifecycle images or setter")
	}
	for _, owner := range setters {
		if owner != "request" && owner != "core" {
			return forbidden("lifecycle deputy mutation is unsupported")
		}
	}
	for _, body := range []map[string]any{before.Body, after.Body} {
		if value, present := body["closeReason"]; present {
			if _, ok := value.(string); !ok {
				return forbidden("invalid lifecycle close reason")
			}
		}
	}
	beforeReason, beforeHasReason := before.Body["closeReason"]
	afterReason, afterHasReason := after.Body["closeReason"]
	// A first close may record an exact request reason, including an empty
	// one. A later close cannot replace or clear an existing first identity.
	if beforeHasReason && (!afterHasReason || beforeReason != afterReason) {
		return forbidden("lifecycle first close reason changed")
	}
	if !beforeHasReason && afterHasReason && setters["closeReason"] != "request" {
		return forbidden("invalid lifecycle close reason setter")
	}
	stableBefore, stableAfter := make(map[string]any), make(map[string]any)
	for key, value := range before.Body {
		stableBefore[key] = value
	}
	for key, value := range after.Body {
		stableAfter[key] = value
	}
	for _, key := range []string{"fields", "comments", "lease", "startedAt", "closedAt", "closeReason"} {
		delete(stableBefore, key)
		delete(stableAfter, key)
	}
	if !reflect.DeepEqual(stableBefore, stableAfter) {
		return forbidden("lifecycle reassignment is unsupported")
	}
	beforeFields, bok := before.Body["fields"].(map[string]any)
	afterFields, aok := after.Body["fields"].(map[string]any)
	if !bok || !aok {
		return forbidden("invalid lifecycle fields")
	}
	stableBefore, stableAfter = make(map[string]any), make(map[string]any)
	for key, value := range beforeFields {
		if key != "status" {
			stableBefore[key] = value
		}
	}
	for key, value := range afterFields {
		if key != "status" {
			stableAfter[key] = value
		}
	}
	if !reflect.DeepEqual(stableBefore, stableAfter) {
		return forbidden("lifecycle field mutation is unsupported")
	}
	return nil
}

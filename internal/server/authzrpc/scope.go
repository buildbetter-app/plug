package authzrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type scopePolicy interface {
	MigrationRevision() model.Revision
	SourceScope(string) (scopemigration.NodeRef, bool)
	Target(context.Context, model.ScopeSelector) (scopeclosure.Node, error)
	ReadyTarget(context.Context, model.ScopeSelector) (scopeclosure.Node, error)
	Member(context.Context, string, *model.ScopeSelector) (scopeclosure.MemberPolicy, error)
	NodeType(context.Context, string) (string, error)
	ProviderPartition(context.Context, string) (string, bool, error)
	CloseStatus(string, string) (string, bool)
	Inventory() map[string]uint64
}
type scopeFactsView struct {
	// Snapshot-local graph proofs. Caller, grants and caveats are evaluated
	// for every request; no decision or observation survives a rebind.
	targets  sync.Map
	members  sync.Map
	policy   scopePolicy
	legacy   map[string]authzfixed.Project // graph node ID -> original registry row
	expected map[string]string             // legacy registry ID -> sealed node type
	native   map[string]string             // graph node ID -> registered node type
	grants   map[string][]authz.Grant      // graph node ID -> original, qualified tuple
}

func scopeFacts(policy scopePolicy, facts authzfixed.Facts) *scopeFactsView {
	v := &scopeFactsView{policy: policy, legacy: map[string]authzfixed.Project{}, expected: map[string]string{}, native: map[string]string{}, grants: map[string][]authz.Grant{}}
	targets := map[string]string{}
	for _, p := range facts.Projects {
		scope, ok := policy.SourceScope(p.Name)
		if !ok {
			continue
		}
		v.legacy[scope.ID] = p
		v.expected[p.Ref.ID] = scope.Type
		targets[p.Ref.ID] = scope.ID
	}
	for _, n := range facts.NodeScopes {
		v.native[n.Ref.ID] = n.Type
	}
	for _, g := range facts.Grants {
		var id string
		switch g.Scope.Kind {
		case authz.ProjectScope:
			id = targets[g.Scope.Ref.ID]
		case authz.NodeScope:
			id = g.Scope.Ref.ID
		}
		if id != "" {
			v.grants[id] = append(v.grants[id], g)
		}
	}
	return v
}
func (v *scopeFactsView) activeTarget(ctx context.Context, selector model.ScopeSelector) (scopeclosure.Node, error) {
	if err := ctx.Err(); err != nil {
		return scopeclosure.Node{}, err
	}
	if n, ok := v.targets.Load(selector); ok {
		return n.(scopeclosure.Node), nil
	}
	n, err := v.policy.Target(ctx, selector)
	if err == nil {
		v.targets.Store(selector, n)
	}
	return n, err
}
func (v *scopeFactsView) member(ctx context.Context, id string, selector *model.ScopeSelector) (scopeclosure.MemberPolicy, error) {
	if err := ctx.Err(); err != nil {
		return scopeclosure.MemberPolicy{}, err
	}
	key := struct {
		ID    string
		Scope model.ScopeSelector
	}{ID: id}
	if selector != nil {
		key.Scope = *selector
	}
	if found, ok := v.members.Load(key); ok {
		return found.(scopeclosure.MemberPolicy), nil
	}
	proof, err := v.policy.Member(ctx, id, selector)
	if err == nil {
		v.members.Store(key, proof)
	}
	return proof, err
}

func (v *scopeFactsView) eligible(ctx context.Context, ref model.Ref) (bool, error) {
	typ, err := v.policy.NodeType(ctx, ref.ID)
	p := v.legacy[ref.ID]
	return typ != "" && (v.native[ref.ID] == typ || p.Active && v.expected[p.Ref.ID] == typ), err
}
func (v *scopeFactsView) involved(ctx context.Context, sub authz.SubjectRef, ref model.Ref, role string) (bool, error) {
	typ, err := v.policy.NodeType(ctx, ref.ID)
	if err != nil {
		return false, err
	}
	p := v.legacy[ref.ID]
	for _, g := range v.grants[ref.ID] {
		if g.Subject != sub || g.Role != role {
			continue
		}
		if g.Scope.Kind == authz.NodeScope && v.native[ref.ID] == typ || g.Scope.Kind == authz.ProjectScope && p.Active && v.expected[p.Ref.ID] == typ {
			return true, nil
		}
	}
	return false, nil
}

func (s *slice) targetBinding(ctx context.Context, r authz.Resource) (model.ScopeSelector, bool, error) {
	if s.scopes == nil || (r.Kind != authz.Project && r.Kind != authz.Bead) {
		return model.ScopeSelector{}, false, nil
	}
	selected := s.selected
	if prospective, ok := s.proposedScopes[r.Ref.ID]; ok && r.Kind == authz.Bead {
		_, err := s.scopes.activeTarget(ctx, prospective)
		return scopeDecision(prospective, err)
	}
	if r.Kind == authz.Project || s.directTarget && selected != nil && selected.ID == r.Ref.ID {
		if selected == nil || selected.ID != r.Ref.ID {
			return model.ScopeSelector{}, false, nil
		}
		if s.certifiedReadyTarget {
			_, err := s.scopes.policy.ReadyTarget(ctx, *selected)
			return scopeDecision(*selected, err)
		}
		_, err := s.scopes.activeTarget(ctx, *selected)
		return scopeDecision(*selected, err)
	}
	member, err := s.scopes.member(ctx, r.Ref.ID, selected)
	return scopeDecision(member.Scope, err)
}

func scopeDecision(target model.ScopeSelector, err error) (model.ScopeSelector, bool, error) {
	if errors.Is(err, scopeclosure.ErrNotMember) || errors.Is(err, scopeclosure.ErrInvalid) {
		return model.ScopeSelector{}, false, nil
	}
	return target, err == nil && target.ID != "" && target.Type != "", err
}

func (s *slice) AdmitResource(ctx context.Context, r authz.Resource) (bool, error) {
	if s.scopes == nil || r.Kind == authz.History {
		return true, nil
	}
	if r.Kind == authz.Bead && workflowItemRef(r.Ref) {
		_, found, err := s.providerPartition(ctx, r.Ref)
		if err != nil || !found {
			return false, err
		}
	}
	if s.selected == nil && r.Kind != authz.Project {
		return true, nil
	}
	_, ok, err := s.targetBinding(ctx, r)
	return ok, err
}

func (s *slice) ScopeCaveatsEnabled() bool { return s.scopes != nil && s.selected != nil }

func (s *slice) ScopeCaveat(ctx context.Context, r authz.Resource, key string) (model.Ref, bool, error) {
	if s.scopes == nil {
		return model.Ref{}, false, nil
	}
	target, ok, err := s.targetBinding(ctx, r)
	if err != nil || !ok {
		return model.Ref{}, false, err
	}
	if key == "scopes" {
		return model.Ref{ID: target.ID}, true, nil
	}
	p, ok := s.scopes.legacy[target.ID]
	if !ok || !p.Active {
		return model.Ref{}, false, nil
	}
	typ, err := s.scopes.policy.NodeType(ctx, target.ID)
	return p.Ref, s.scopes.expected[p.Ref.ID] == typ, err
}

// SourceBeadReference extends the legacy slash-free namespace only through a
// current, certified graph target. All scoped checks subsequently prove its
// membership; this hook itself supplies neither a grant nor a resource read.
func (s *slice) SourceBeadReference(ref model.Ref) bool {
	return s.scopes != nil && workflowItemRef(ref) && authz.CanonicalRef(ref) == nil
}

// authorizeClaimNextScope applies the fixed queue permit on the caller's
// snapshot, including the terminal Writer probe. It grants no scope Read.
func (c *Checker) authorizeClaimNextScope(ctx context.Context, by model.PrincipalRef, r driver.Reader, scope model.ScopeSelector) error {
	if _, err := model.EffectiveScope(ctx, &scope); err != nil {
		return err
	}
	ctx = model.WithScope(ctx, scope)
	caller, err := c.callerFor(ctx, by)
	if err != nil {
		return authzError(err)
	}
	facts, err := c.load(ctx, r, caller)
	if err != nil || facts.scopes == nil {
		return hierarchyUnavailable()
	}
	return c.checkWorkflowProject(ctx, facts, caller, model.RefByID(scope.ID, "0"))
}

// ResolveScopeOverlay checks the target as an ordinary readable node on the
// supplied current authority reader. The caller has a separate response fence
// when a historical or longer-running operation uses the resulting partition.
func (s *GuardedService) ResolveScopeOverlay(ctx context.Context, by model.PrincipalRef, r driver.Reader, scope model.ScopeSelector) (string, error) {
	return s.checker.resolveScopeOverlay(ctx, by, r, scope)
}

func (c *Checker) resolveScopeOverlay(ctx context.Context, by model.PrincipalRef, r driver.Reader, scope model.ScopeSelector) (string, error) {
	if _, err := model.EffectiveScope(ctx, &scope); err != nil {
		return "", err
	}
	ctx = model.WithScope(ctx, scope)
	caller, err := c.callerFor(ctx, by)
	if err != nil {
		return "", authzError(err)
	}
	facts, err := c.load(ctx, r, caller)
	if err != nil {
		return "", hierarchyUnavailable()
	}
	if facts.scopes == nil {
		return "", notFound()
	}
	facts.directTarget = true
	n, err := facts.scopes.activeTarget(ctx, scope)
	if err != nil {
		if errors.Is(err, scopeclosure.ErrInvalid) {
			return "", notFound()
		}
		return "", hierarchyUnavailable()
	}
	decisions, err := c.chain.Check(ctx, facts, []authz.CheckRequest{{Caller: caller, Action: authz.Read, Resource: authz.Resource{Kind: authz.Bead, Ref: model.Ref{ID: scope.ID}}, Method: "bead.get"}})
	if err != nil {
		return "", authzError(err)
	}
	if len(decisions) != 1 || decisions[0].Effect != authz.Allow {
		return "", notFound()
	}
	binding, err := c.readAuthorityBinding(ctx, caller, facts, r)
	if err != nil {
		return "", err
	}
	if err := c.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return "", err
	}
	if n.Overlay == "" {
		return n.ID, nil
	}
	return n.Overlay, nil
}

func (c *Checker) AuthorizeScopeCreate(ctx context.Context, by model.PrincipalRef, target model.ScopeSelector, r port.SnapshotReader) error {
	ctx = model.WithScope(ctx, target)
	caller, err := c.callerFor(ctx, by)
	if err != nil {
		return authzError(err)
	}
	facts, err := c.load(ctx, r, caller)
	if err != nil {
		return hierarchyUnavailable()
	}
	if facts.scopes == nil {
		return forbidden("scoped creation requires a migrated authority")
	}
	if facts.selected != nil && *facts.selected != target {
		return forbidden("create target differs from request scope")
	}
	facts.selected = &target
	return c.scopeRequests(ctx, facts, []authz.CheckRequest{{Caller: caller, Action: authz.Modify, Resource: authz.Resource{Kind: authz.Project, Ref: model.Ref{ID: target.ID}}, Method: "bead.create"}})
}

func (c *Checker) scopeRequests(ctx context.Context, s *slice, reqs []authz.CheckRequest) error {
	chain := c.hierarchyChain()
	decisions, err := chain.Check(ctx, s, reqs)
	if err != nil {
		return authzError(err)
	}
	if len(decisions) != len(reqs) {
		return hierarchyUnavailable()
	}
	for _, d := range decisions {
		if d.Effect != authz.Allow {
			return forbidden("scope permission denied")
		}
	}
	return nil
}

func scopedCreateTarget(change port.Change, meta model.WriteMeta) (*model.ScopeSelector, bool) {
	if change.Op.Kind != model.OpCreate || change.Op.Create == nil {
		return nil, false
	}
	target := meta.Scope
	if m := change.Op.Create.Membership; m != nil && m.Target != nil {
		target = m.Target
	}
	return target, target != nil
}

func (c *Checker) authorizeScopeCreates(ctx context.Context, stage port.AuthorizationStage, p port.ProposedChange, r port.SnapshotReader) error {
	if p.Meta.Method != "bead.create" && p.Meta.Method != "tx.apply" {
		return forbidden("unsupported scoped create method")
	}
	caller, err := c.callerFor(ctx, p.Principal)
	if err != nil {
		return authzError(err)
	}
	loadCtx := ctx
	if p.Meta.Scope != nil {
		loadCtx = model.WithScope(ctx, *p.Meta.Scope)
	} else {
		for _, change := range p.Changes {
			if target, ok := scopedCreateTarget(change, p.Meta); ok {
				loadCtx = model.WithScope(ctx, *target)
				break
			}
		}
	}
	s, err := c.load(loadCtx, r, caller)
	if err != nil {
		return hierarchyUnavailable()
	}
	if s.scopes == nil {
		return forbidden("scoped create requires a migrated authority")
	}
	for _, ch := range p.Changes {
		target, ok := scopedCreateTarget(ch, p.Meta)
		if !ok || ch.Resource.Kind != "bead" || authz.CanonicalRef(ch.Resource.Ref) != nil || ch.Op.Create.Project != "" ||
			(p.Meta.Scope != nil && *target != *p.Meta.Scope) {
			return forbidden("invalid scoped create composition")
		}
		s.selected = target
		s.proposedScopes = nil
		ref := ch.Resource.Ref
		rows, err := r.Get(ctx, []model.Ref{ref})
		if err != nil {
			return hierarchyUnavailable()
		}
		if stage == port.AuthorizeReplay {
			if len(rows) != 1 {
				return forbidden("scoped create replay requires a current member")
			}
			_, ok, err := s.targetBinding(ctx, authz.Resource{Kind: authz.Bead, Ref: ref})
			if err != nil {
				return hierarchyUnavailable()
			}
			if !ok {
				return forbidden("scoped create membership changed")
			}
		} else {
			before := bytes.TrimSpace(ch.Before)
			if len(rows) != 0 || len(before) != 0 && !bytes.Equal(before, []byte("null")) {
				return forbidden("scoped create requires a new member")
			}
			s.proposedScopes = map[string]model.ScopeSelector{ref.ID: *target}
		}
		refs := []authz.Resource{{Kind: authz.Project, Ref: model.Ref{ID: target.ID}}, {Kind: authz.Bead, Ref: ref}}
		if parent := ch.Op.Create.Parent; parent != nil {
			refs = append(refs, authz.Resource{Kind: authz.Bead, Ref: *parent})
		}
		if len(ch.After) > 0 && !bytes.Equal(bytes.TrimSpace(ch.After), []byte("null")) {
			rec, err := recordImage(driver.Record{Ref: ref, Kind: "bead"}, ch.After)
			if err != nil {
				return forbidden("invalid scoped create image")
			}
			for _, key := range []string{"project", "owner", "assignee", "restricted", "labels"} {
				if _, present := rec.Body[key]; present {
					return forbidden("unsupported permission-bearing create assignment")
				}
			}
			if rec.Body["type"] != ch.Op.Create.Type || rec.Body["id"] != ref.ID {
				return forbidden("scoped create identity changed")
			}
			var parent *model.Ref
			if value := rec.Body["parent"]; value != nil {
				raw, err := json.Marshal(value)
				if err != nil || json.Unmarshal(raw, &parent) != nil || parent == nil || authz.CanonicalRef(*parent) != nil {
					return forbidden("invalid scoped create parent")
				}
			}
			if !sameHierarchyParent(parent, ch.Op.Create.Parent) {
				return forbidden("scoped create parent changed")
			}
		}
		for _, exp := range p.Expect {
			refs = append(refs, authz.Resource{Kind: authz.Bead, Ref: exp.Ref})
		}
		reqs := make([]authz.CheckRequest, 0, len(refs))
		for _, res := range refs {
			reqs = append(reqs, authz.CheckRequest{Caller: caller, Action: authz.Modify, Resource: res, Method: p.Meta.Method})
		}
		if err := c.scopeRequests(ctx, s, reqs); err != nil {
			return err
		}
	}
	return nil
}

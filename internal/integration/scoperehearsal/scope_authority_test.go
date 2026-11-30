package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// The legacy registry has a different ID from the graph node. The second
// registry deliberately collides with that node ID. Neither display names
// nor a coincidentally equal legacy ref can authorize the wrong scope.
func TestSealedScopeGrantsUseCurrentMembershipAndCaveats(t *testing.T) {
	ctx := context.Background()
	path, _, _ := migratedShadow(t, 2)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "scope-authz", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ref := func(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: ref("authority")}
	old, other, team := ref("old-registry"), ref("scope-now"), ref("sponsors")
	sub := authz.SubjectRef{Kind: "user", ID: "operator"}
	g := func(who authz.SubjectRef, kind authz.ScopeKind, r model.Ref, role string) authz.Grant {
		return authz.Grant{Subject: who, Scope: authz.Scope{Kind: kind, Ref: r}, Role: role}
	}
	base := authzfixed.Facts{Namespace: ns, Projects: []authzfixed.Project{{Ref: old, InstallationID: "fixed", Name: "Current", Active: true}, {Ref: other, InstallationID: "fixed", Name: "Former", Active: true}}, Teams: []authzfixed.Team{{Ref: team, InstallationID: "fixed", Active: true}}}
	base.Grants = []authz.Grant{g(sub, authz.ProjectScope, old, "involved")}
	facts, err := authzrpc.NewMutableFacts(base)
	if err != nil {
		t.Fatal(err)
	}
	check, err := authzrpc.NewChecker(ctx, store, lease, service.NewOntology(nil), authzrpc.AuthorityConfig{Facts: facts, Namespace: ns})
	if err != nil {
		t.Fatal(err)
	}
	target := model.ScopeSelector{Type: "group", ID: "scope-now"}
	actor := model.PrincipalRef{Kind: "agent", ID: "worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "operator"}}
	checkMember := func(by model.PrincipalRef, scope model.ScopeSelector, want bool) {
		t.Helper()
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		bound := model.WithScope(ctx, scope)
		a, m := authz.Modify, "bead.update"
		if by.Kind == "user" {
			a, m = authz.Read, "bead.get"
		}
		b, err := check.BindAuthorization(bound, r, by, a, authz.Bead, m)
		if err != nil {
			t.Fatal(err)
		}
		got, err := b.Check(bound, []model.Ref{ref("task-1")})
		if err != nil || len(got) != 1 || got[0] != want {
			t.Fatalf("member scope=%+v, actor=%+v, allowed=%v, want %v, err=%v", scope, by, got, want, err)
		}
	}
	checkTarget := func(want bool) {
		t.Helper()
		r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		err = check.AuthorizeScopeCreate(ctx, actor, target, r)
		var failure *model.Error
		if want && err != nil || !want && (!errors.As(err, &failure) || failure.Data.Code != "forbidden") {
			t.Fatalf("target create allowed=%v err=%v", want, err)
		}
	}
	checkMember(actor, target, true)
	checkTarget(true)
	checkMember(actor, model.ScopeSelector{Type: "team", ID: "scope-now"}, false)
	checkMember(actor, model.ScopeSelector{Type: "group", ID: "scope-old"}, false)
	checkMember(actor, model.ScopeSelector{Type: "group", ID: "absent"}, false)
	viewer := model.PrincipalRef{Kind: "user", ID: "history-reader", Caveats: map[string]any{"projects": []model.Ref{old}, "refs": []model.Ref{ref("task-1")}}}
	checkMember(viewer, target, true)
	viewer.Caveats["projects"] = []model.Ref{other}
	checkMember(viewer, target, false)
	viewer.Caveats = map[string]any{"scopes": []model.Ref{ref("scope-now")}}
	checkMember(viewer, target, true)
	actor.Sponsor.Caveats = map[string]any{"projects": []model.Ref{other}}
	checkMember(actor, target, false)
	actor.Sponsor.Caveats = nil

	base.Grants = []authz.Grant{g(sub, authz.TeamScope, team, "member"), g(authz.SubjectRef{Kind: "team", ID: team.ID}, authz.ProjectScope, old, "involved")}
	if err := facts.Replace(base); err != nil {
		t.Fatal(err)
	}
	checkMember(actor, target, true)
	checkTarget(true)
	base.Teams[0].Active = false
	if err := facts.Replace(base); err != nil {
		t.Fatal(err)
	}
	checkMember(actor, target, false)
	base.Teams[0].Active = true
	base.Projects[0].Active = false
	if err := facts.Replace(base); err != nil {
		t.Fatal(err)
	}
	checkTarget(false)
	base.NodeScopes = []authzfixed.NodeScope{{Ref: ref(target.ID), Type: "team", InstallationID: "fixed"}}
	base.Grants = []authz.Grant{g(sub, authz.NodeScope, ref(target.ID), "involved")}
	if err := facts.Replace(base); err != nil {
		t.Fatal(err)
	}
	checkMember(actor, target, true)
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	bound := model.WithScope(ctx, target)
	oldBinding, err := check.ReadAuthorityBinding(bound, actor, r)
	if err != nil {
		t.Fatal(err)
	}
	base.Grants = nil
	if err := facts.Replace(base); err != nil {
		t.Fatal(err)
	}
	if err := check.ValidateReadAuthorityBinding(bound, actor, oldBinding); err == nil {
		t.Fatal("stale authority accepted after grant revocation")
	}
	checkMember(actor, target, false)
	checkTarget(false)
}

func TestScopePolicyUsesSealedMappingAtCutoverAndLaterHeads(t *testing.T) {
	path, report, _ := migratedShadow(t, 1)
	ctx := context.Background()
	store := openSQLite(t, path)
	defer store.Close()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := model.Natural64(report.Commitment.Revision - 1)
	pre, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &rev})
	if err != nil {
		t.Fatal(err)
	}
	defer pre.Close()
	if graph, err := scopemigration.PolicyAt(ctx, store, pre); err != nil || graph != nil {
		t.Fatalf("unmarked snapshot=%v/%v", graph, err)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	graph, err := scopemigration.PolicyAt(ctx, store, r)
	if err != nil || graph == nil {
		t.Fatalf("missing marked policy: %v", err)
	}
	want := model.ScopeSelector{Type: "group", ID: "scope-now"}
	m, err := graph.Member(ctx, "task-1", &want)
	if err != nil || m.Scope != want || m.Overlay != "Current" || m.Depth != 1 {
		t.Fatalf("member=%+v err=%v", m, err)
	}
	n, ok := graph.SourceScope("Current")
	if !ok || n.Type != "team" || n.ID != want.ID {
		t.Fatalf("sealed scope %+v", n)
	}
	if _, ok := graph.SourceScope("scope-now"); ok {
		t.Fatal("interpreted a node ID as a legacy registry name")
	}
}

func TestMigratedLifecycleGrantsBindExactScopeAndStatus(t *testing.T) {
	ctx := context.Background()
	path, _, doc := migratedShadow(t, 1)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "lifecycle-authz", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: ref("authority")}
	task, original, collision, policyRef := ref("task-1"), ref("old-registry"), ref("scope-now"), ref("lifecycle/policy")
	graph := model.ScopeSelector{Type: "group", ID: "scope-now"}
	wrong := model.ScopeSelector{Type: "team", ID: "scope-now"}
	target := doc.Workflows[doc.Types["issue"].Workflow].Slots[ontology.Close]
	if target == "" {
		t.Fatal("missing close slot")
	}
	factDoc := authzfixed.Facts{Namespace: ns, Projects: []authzfixed.Project{
		{Ref: original, Name: "Current", InstallationID: "fixed", Active: true},
		{Ref: collision, Name: "Former", InstallationID: "fixed", Active: true},
	}}
	facts, err := authzrpc.NewMutableFacts(factDoc)
	if err != nil {
		t.Fatal(err)
	}
	principal := func(id string) model.PrincipalRef { return model.PrincipalRef{ID: id, Kind: "user"} }
	grant := func(id string, project model.Ref, scope *model.ScopeSelector) authzrpc.LifecycleGrant {
		return authzrpc.LifecycleGrant{Principal: principal(id), Project: project, Scope: scope, Type: "issue", FromStatus: "todo", ToStatus: target,
			Effect: authz.Allow, Actions: []authz.Action{authz.Transition, authz.Modify}}
	}
	deny := grant("both", original, nil)
	deny.Effect = authz.Deny
	mismatch := grant("other-status", model.Ref{}, &graph)
	mismatch.FromStatus = "in_progress"
	policy := authzrpc.LifecyclePolicy{Namespace: ns, Grants: []authzrpc.LifecycleGrant{
		grant("registry", original, nil), grant("native", model.Ref{}, &graph),
		grant("wrong-scope", model.Ref{}, &wrong), grant("wrong-registry", collision, nil),
		grant("both", model.Ref{}, &graph), deny, mismatch,
	}}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Kind: "lifecycle_policy", Ref: policyRef, Op: model.OpCreate, Body: testJSON(t, policy)}}); err != nil {
		t.Fatal(err)
	}
	checker, err := authzrpc.NewChecker(ctx, store, lease, service.NewOntology(nil), authzrpc.AuthorityConfig{Namespace: ns, Facts: facts, LifecyclePolicy: &authzrpc.LifecyclePolicyConfig{Ref: policyRef}})
	if err != nil {
		t.Fatal(err)
	}
	bound := model.WithScope(ctx, graph)
	verify := func(id string, want bool) {
		t.Helper()
		r, err := store.Read(ctx, driver.View{Incarnation: ns.Incarnation})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		b, err := checker.BindAuthorization(bound, r, principal(id), authz.Modify, authz.Bead, "bead.close")
		if err != nil {
			t.Fatal(err)
		}
		got, err := b.Check(bound, []model.Ref{task})
		if err != nil || len(got) != 1 || got[0] != want {
			t.Fatalf("close for %s: %v / %v, want %v", id, got, err, want)
		}
		q := service.TransitionPermissionRequest{Principal: principal(id), Resource: model.ResourceRef{Kind: "bead", Ref: task}, Type: "issue", Method: "bead.close", Action: "transition", FromStatus: "todo", ToStatus: target}
		observed, err := checker.ObserveTransitionPermission(bound, q, r)
		if err != nil || observed.Permission == nil || *observed.Permission != want {
			t.Fatalf("transition for %s: %+v / %v, want %v", id, observed, err, want)
		}
		q.ToStatus = "another"
		if _, err := checker.ObserveTransitionPermission(bound, q, r); err == nil {
			t.Fatal("accepted an unbound close status")
		}
	}
	verify("registry", true)
	verify("native", true)
	verify("wrong-registry", false)
	verify("wrong-scope", false)
	verify("both", false)
	verify("other-status", false)
	factDoc.Projects[0].Active = false
	if err := facts.Replace(factDoc); err != nil {
		t.Fatal(err)
	}
	verify("registry", false)
	verify("native", true)

	r, err := store.Read(ctx, driver.View{Incarnation: ns.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rows, err := r.Get(ctx, []model.Ref{task})
	if err != nil || len(rows) != 1 {
		t.Fatalf("stored member: %v / %v", rows, err)
	}
	var after map[string]json.RawMessage
	if err := json.Unmarshal(rows[0].Body, &after); err != nil {
		t.Fatal(err)
	}
	if _, present := after["slug"]; present {
		t.Fatal("expected the migrated member to retain its absent slug")
	}
	after["slug"] = json.RawMessage("null") // Writer's representation on first update.
	after["status"] = testJSON(t, target)
	closeOp := model.Op{Kind: model.OpClose, Close: &model.CloseOp{Target: task}}
	ch := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: task}, Op: closeOp, Before: rows[0].Body, After: testJSON(t, after)}
	proposal := port.ProposedChange{Principal: principal("native"), Meta: model.WriteMeta{Method: "bead.close", Scope: &graph}, Changes: []port.Change{ch}}
	if err := checker.Authorize(ctx, port.AuthorizeAfter, proposal, r); err != nil {
		t.Fatalf("stored and proposed exact close: %v", err)
	}
	after["slug"] = testJSON(t, "untrusted")
	proposal.Changes[0].After = testJSON(t, after)
	if err := checker.Authorize(ctx, port.AuthorizeAfter, proposal, r); err == nil {
		t.Fatal("close grant permitted a slug assignment")
	}
	after["slug"] = json.RawMessage("null")
	after["owner"] = testJSON(t, "untrusted")
	proposal.Changes[0].After = testJSON(t, after)
	if err := checker.Authorize(ctx, port.AuthorizeAfter, proposal, r); err == nil {
		t.Fatal("close grant permitted an owner reassignment")
	}
	proposal.Meta.Method = "tx.apply"
	proposal.Changes = append(proposal.Changes, port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: ref("another")}, Op: model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue"}}})
	var refusal *model.Error
	if err := checker.Authorize(ctx, port.AuthorizeBefore, proposal, r); !errors.As(err, &refusal) || refusal.Data.Code != "forbidden" {
		t.Fatalf("mixed scoped create and close: %v", err)
	}
}

// This fixture policy permits the two transaction verbs only when the real
// fixed membership predicate admits this sponsored agent and target.
type hierarchyTransactionPolicy struct{ fixed authz.RuleSet }

func (p hierarchyTransactionPolicy) Eval(ctx context.Context, s authz.Slice, requests []authz.CheckRequest) ([]authz.Decision, error) {
	checks := append([]authz.CheckRequest(nil), requests...)
	for i := range checks {
		switch checks[i].Method {
		case "bead.close", "tx.apply":
			checks[i].Method = "bead.update"
		}
	}
	return p.fixed.Eval(ctx, s, checks)
}
func (p hierarchyTransactionPolicy) Compile(authz.ListRequest) (authz.FilterTemplate, error) {
	return authz.FilterTemplate{}, authz.ErrCheckOnly
}

func TestMarkedReparentCloseRequiresIndependentMembershipAndRechecksReplay(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1, func(s *ontology.Source) {
		w := s.Base.Workflows["issue"]
		w.Transitions = []ontology.Rule{{From: []string{w.Initial}, To: w.Slots[ontology.Close]}}
		s.Base.Workflows["issue"] = w
	})
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "mixed-scope", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	runtime := identityOntology(t, store)
	opts := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))
	seed := service.New(store, lease, pipeline.New(store, lease, opts...), service.WithOntology(runtime))
	current := model.ScopeSelector{Type: "group", ID: "scope-now"}
	former := model.ScopeSelector{Type: "group", ID: "scope-old"}
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	by := model.PrincipalRef{Kind: "agent", ID: "worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "owner"}}
	parent, err := seed.Create(ctx, *by.Sponsor, service.CreateRequest{Type: "issue", Name: "Parent", Membership: &model.CreateMembership{Relation: "assigned", Properties: model.LinkProperties{"primary": json.RawMessage("true")}}},
		model.WriteMeta{Scope: &former, IdempotencyKey: strings.Repeat("1b", 16)})
	if err != nil {
		t.Fatal(err)
	}
	parentRef := parent.Results[0].Ref
	child := ref("task-1")
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: ref("authority")}
	authority := authzfixed.Facts{Namespace: ns}
	for _, target := range []model.ScopeSelector{current, former} {
		authority.NodeScopes = append(authority.NodeScopes, authzfixed.NodeScope{Ref: ref(target.ID), Type: "team", InstallationID: "fixed"})
		authority.Grants = append(authority.Grants, authz.Grant{
			Subject: authz.SubjectRef{Kind: "user", ID: by.Sponsor.ID}, Scope: authz.Scope{Kind: authz.NodeScope, Ref: ref(target.ID)}, Role: "involved",
		})
	}
	facts, err := authzrpc.NewMutableFacts(authority)
	if err != nil {
		t.Fatal(err)
	}
	app, err := authzrpc.New(ctx, authzrpc.Config{Store: store, Lease: lease, Facts: facts, Namespace: ns, Ontology: runtime, Hierarchy: true,
		Provider: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})})
	if err != nil {
		t.Fatal(err)
	}
	cs := model.ChangeSet{Ops: []model.Op{
		{Kind: model.OpReparent, Reparent: &model.ReparentOp{Target: child, Parent: &parentRef}},
		{Kind: model.OpClose, Close: &model.CloseOp{Target: child}},
	}}
	request := model.WriteMeta{IdempotencyKey: strings.Repeat("2c", 16)}
	state := func() model.Revision {
		t.Helper()
		m, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return m.Head
	}
	refuse := func(m model.WriteMeta, codes ...string) {
		t.Helper()
		at := state()
		_, err := app.Service.ApplyWithOutcome(ctx, by, cs, m)
		var e *model.Error
		if !errors.As(err, &e) || !slices.Contains(codes, string(e.Data.Code)) || state() != at {
			t.Fatalf("expected %v and no publication, got %v", codes, err)
		}
	}
	// EP2's fixed hierarchy right does not grant the enclosing tx or close.
	refuse(request, "forbidden")
	app.Chain.Rules[0] = hierarchyTransactionPolicy{app.Chain.Rules[0]}
	for i, target := range []model.ScopeSelector{current, former} {
		selected := model.WriteMeta{Scope: &target, IdempotencyKey: fmt.Sprintf("%032x", i+51)}
		refuse(selected, "not_found", "forbidden")
	}
	revoke := func(index int) {
		t.Helper()
		changed := authority
		changed.Grants = []authz.Grant{authority.Grants[1-index]}
		if err := facts.Replace(changed); err != nil {
			t.Fatal(err)
		}
	}
	restore := func() {
		t.Helper()
		if err := facts.Replace(authority); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []int{0, 1} {
		revoke(i)
		refuse(request, "forbidden")
		restore()
	}
	t.Run("optional lifecycle authority refuses a mixed marked close", func(t *testing.T) {
		policy := ref("lifecycle/test")
		checker, err := authzrpc.NewChecker(ctx, store, lease, runtime, authzrpc.AuthorityConfig{Namespace: ns, Facts: authzrpc.StaticFacts{Facts: authority}, Hierarchy: true, LifecyclePolicy: &authzrpc.LifecyclePolicyConfig{Ref: policy}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := service.ReadAsOf(ctx, store, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		changes := []port.Change{{Op: cs.Ops[0], Resource: model.ResourceRef{Kind: "bead", Ref: child}}, {Op: cs.Ops[1], Resource: model.ResourceRef{Kind: "bead", Ref: child}}}
		p := port.ProposedChange{Principal: by, Meta: model.WriteMeta{Method: "tx.apply"}, Changes: changes}
		var refusal *model.Error
		if err := checker.Authorize(ctx, port.AuthorizeReplay, p, r); !errors.As(err, &refusal) || refusal.Data.Code != "forbidden" || !strings.Contains(refusal.Data.Hint, "compatible transaction policy") {
			t.Fatalf("optional lifecycle policy: %v", err)
		}
	})
	// No selector: each original grant independently covers an endpoint.
	// Closing and moving one record also exercises the Writer's bounded
	// event-context recheck of the final, projectless, core-status image.
	out, err := app.Service.ApplyWithOutcome(ctx, by, cs, request)
	if err != nil || out.Replayed || len(out.Commit.Results) != 2 {
		t.Fatalf("first mixed commit: %+v / %#v", out, err)
	}
	view, err := service.ReadAsOf(ctx, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := view.Get(ctx, []model.Ref{child})
	view.Close()
	var updated struct {
		Name, Status string
		Parent       model.Ref
		Project      *string
	}
	if err != nil || len(rows) != 1 || json.Unmarshal(rows[0].Body, &updated) != nil ||
		updated.Name == "" || updated.Status != "done" || updated.Parent.ID != parentRef.ID || updated.Project != nil {
		t.Fatalf("missing atomic marked move/close: %+v / %v", rows, err)
	}
	t.Run("guarded get selects the stored hierarchy format and checks current parent visibility", func(t *testing.T) {
		seen, err := app.Service.Get(ctx, *by.Sponsor, service.GetRequest{ID: child})
		if err != nil || seen.Bead.Parent != parentRef.ID || seen.Bead.ParentHidden {
			t.Fatalf("current parent: %+v / %v", seen.Bead, err)
		}
		hidden, err := app.Service.Get(model.WithScope(ctx, current), *by.Sponsor, service.GetRequest{ID: child})
		if err != nil || hidden.Bead.Parent != "" || !hidden.Bead.ParentHidden {
			t.Fatalf("scoped parent disclosure: %+v / %v", hidden.Bead, err)
		}
		historic, err := app.Service.Get(ctx, *by.Sponsor, service.GetRequest{ID: child, AsOf: &service.AsOf{Revision: model.Natural64(proof.Commitment.Revision - 1), Incarnation: ns.Incarnation}})
		if err != nil || historic.Bead.ID != child.ID || historic.Bead.Parent != "" || historic.Bead.ParentHidden {
			t.Fatalf("historical pre-cutover child: %+v / %v", historic.Bead, err)
		}
	})
	for _, i := range []int{0, 1} {
		revoke(i)
		refuse(request, "forbidden")
		restore()
	}
	at := state()
	replay, err := app.Service.ApplyWithOutcome(ctx, by, cs, request)
	if err != nil || !replay.Replayed || state() != at || !bytes.Equal(testJSON(t, out.Commit), testJSON(t, replay.Commit)) {
		t.Fatalf("receipt after restoring current grants: %+v / %v", replay, err)
	}
}

// Each barrier schedules the other complete operation after the caller has
// prepared its publication and before SQLite opens the write transaction.
type scopePublicationStore struct {
	*sqlite.Store
	beforeMember  func()
	beforeReceipt func(string, uint64, driver.CoreSnapshotExpectation)
}

func (s *scopePublicationStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	if s.beforeMember != nil {
		s.beforeMember()
	}
	return s.Store.Write(ctx, lease)
}

func (s *scopePublicationStore) SaveCheckpointAtHead(ctx context.Context, lease driver.ActiveLease, key string, generation uint64, payload []byte, head driver.CoreSnapshotExpectation) (driver.Checkpoint, error) {
	if s.beforeReceipt != nil {
		s.beforeReceipt(key, generation, head)
	}
	return s.Store.SaveCheckpointAtHead(ctx, lease, key, generation, payload, head)
}

type scopeMemberAuthorizer struct {
	*authzrpc.Checker
	permitted atomic.Int32
}

func (a *scopeMemberAuthorizer) Authorize(ctx context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, r port.SnapshotReader) error {
	err := a.Checker.Authorize(ctx, stage, proposal, r)
	if err == nil && stage == port.AuthorizeAfter && proposal.Meta.Method == "bead.update" && proposal.Meta.Scope != nil {
		a.permitted.Add(1)
	}
	return err
}

// The queue has no provider items. Its resource selector depends on the
// membership grant read at this core head.
type scopeReceiptFence struct {
	head driver.CoreSnapshotExpectation
}

func (f scopeReceiptFence) CheckpointHead() (driver.CoreSnapshotExpectation, bool) {
	return f.head, true
}

func (scopeReceiptFence) IsBlocked(_ context.Context, _ model.PrincipalRef, _ model.WriteMeta, ref model.Ref, _ string, _ *model.LinkMetadata) (bool, error) {
	return false, fmt.Errorf("unexpected dependency %v in empty workflow queue", ref)
}

func TestScopedMemberAndTerminalReceiptPublicationOrder(t *testing.T) {
	for _, order := range []string{"receipt_first", "member_first"} {
		t.Run(order, func(t *testing.T) {
			ctx := t.Context()
			path, _, _ := migratedShadow(t, 1)
			store := &scopePublicationStore{Store: openSQLite(t, path).(*sqlite.Store)}
			defer store.Close()
			lease, err := store.Lease(ctx, "scope-publication-order", driver.LeaseTTL)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Release(ctx)
			meta, err := store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
			task := model.RefByID("task-1", "0")
			by := model.PrincipalRef{Kind: "agent", ID: "worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "owner"}}
			scopeRef := model.RefByID(scope.ID, "0")
			ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", "0")}
			facts := authzfixed.Facts{Namespace: ns,
				NodeScopes: []authzfixed.NodeScope{{Ref: scopeRef, Type: "team", InstallationID: ns.InstallationID}},
				Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: by.Sponsor.ID},
					Scope: authz.Scope{Kind: authz.NodeScope, Ref: scopeRef}, Role: "involved"}},
			}
			runtime := identityOntology(t, store)
			checker, err := authzrpc.NewChecker(ctx, store, lease, runtime, authzrpc.AuthorityConfig{Namespace: ns, Facts: authzrpc.StaticFacts{Facts: facts}})
			if err != nil {
				t.Fatal(err)
			}
			auth := &scopeMemberAuthorizer{Checker: checker}
			writer, counters := pipeline.NewWithTelemetry(store, lease, append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime), pipeline.WithAuthorizer(auth))...)
			member := service.New(store, lease, writer, service.WithOntology(runtime))
			provider, err := workflow.New(pluginhost.NewDurableState(store, lease, workflow.Alias, "default"))
			if err != nil {
				t.Fatal(err)
			}
			provider.WithIdentity(workflow.Alias, "default", meta.Incarnation)
			const project = "Current"
			const description = "Changed by scoped member"
			key := strings.Repeat("a", 32)
			resources := []string{task.ID}
			identity, err := service.ClaimNextRequestIdentity(service.ClaimNextRequest{Project: project, Filter: &service.Filter{Resources: resources}})
			if err != nil {
				t.Fatal(err)
			}
			request := model.WriteMeta{Project: project, IdempotencyKey: strings.Repeat("b", 32), ClaimNextIdentity: identity}

			type graphState struct {
				head    model.Revision
				row     driver.Record
				receipt *driver.IdempotencyRecord
			}
			readGraph := func() graphState {
				t.Helper()
				r, err := service.ReadAsOf(ctx, store, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				rows, err := r.Get(ctx, []model.Ref{task})
				if err != nil || len(rows) != 1 {
					t.Fatalf("read scoped member: rows=%v err=%v", rows, err)
				}
				receipt, err := r.IdempotencyByKey(ctx, "agent:worker", "", "bead.update", key)
				if err != nil {
					t.Fatal(err)
				}
				return graphState{*r.Snapshot().At, rows[0], receipt}
			}
			checkpoint := func() driver.Checkpoint {
				t.Helper()
				cp, err := store.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
				if err != nil {
					t.Fatal(err)
				}
				return cp
			}
			replay := func(want bool) {
				t.Helper()
				_, found, hit, err := provider.ReplayClaimNext(ctx, by, project, nil, request)
				if err != nil || found || hit != want {
					t.Fatalf("terminal receipt: found=%t replay=%t want replay=%t err=%v", found, hit, want, err)
				}
			}
			update := func() model.Commit {
				t.Helper()
				result, err := member.Update(ctx, by, service.UpdateRequest{ID: task, Fields: map[string]any{"description": description}}, model.WriteMeta{Scope: &scope, IdempotencyKey: key})
				if err != nil {
					t.Fatalf("scoped member update: %v", err)
				}
				return result
			}
			authorizeReceipt := func() scopeReceiptFence {
				t.Helper()
				scoped := model.WithScope(ctx, scope)
				r, err := service.ReadAsOf(scoped, store, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				bound, err := checker.BindAuthorization(scoped, r, by, authz.Modify, authz.Bead, "bead.claimNext")
				if err != nil {
					t.Fatal(err)
				}
				granted, err := bound.Check(scoped, []model.Ref{task})
				if err != nil || len(granted) != 1 || !granted[0] {
					t.Fatalf("scoped terminal selector: granted=%v err=%v", granted, err)
				}
				snap := r.Snapshot()
				return scopeReceiptFence{driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: snap.Incarnation, Head: *snap.At}}
			}
			publish := func(decision scopeReceiptFence) error {
				t.Helper()
				_, found, hit, err := provider.ClaimNextWithResourcesWithResolver(ctx, by, project, nil, resources, request, decision)
				if found || hit {
					t.Fatalf("unexpected claimNext result: found=%t replay=%t err=%v", found, hit, err)
				}
				return err
			}

			before, original := readGraph(), checkpoint()
			replay(false)
			decision := authorizeReceipt()
			if before.receipt != nil || decision.head.Head != before.head {
				t.Fatal("member or receipt already published at starting head")
			}
			var commit model.Commit
			var published driver.Checkpoint
			switch order {
			case "receipt_first":
				attempts := 0
				store.beforeMember = func() {
					attempts++
					if auth.permitted.Load() != int32(attempts) {
						t.Fatalf("member publication %d missing fresh scoped authorization", attempts)
					}
					switch attempts {
					case 1:
						if err := publish(decision); err != nil {
							t.Fatalf("terminal publication at initial head: %v", err)
						}
						published = checkpoint()
					case 2:
						if counters.Snapshot().Conflicts[pipeline.ConflictStaleSnapshot] != 1 || !reflect.DeepEqual(readGraph(), before) || !reflect.DeepEqual(checkpoint(), published) {
							t.Fatal("stale member transaction leaked a change or missed the workflow generation conflict")
						}
					default:
						t.Fatalf("unexpected member publication attempt %d", attempts)
					}
				}
				commit = update()
				if attempts != 2 {
					t.Fatalf("member writer reached publication %d times, want stale and fresh attempts", attempts)
				}

			case "member_first":
				var afterMember graphState
				store.beforeReceipt = func(namespace string, generation uint64, head driver.CoreSnapshotExpectation) {
					store.beforeReceipt = nil
					if namespace != driver.SourcePlaneWorkflowNamespaceV1 || generation != original.Generation || head != decision.head {
						t.Fatalf("unexpected receipt fence: namespace=%q generation=%d head=%+v", namespace, generation, head)
					}
					commit = update()
					afterMember = readGraph()
				}
				var refusal *model.Error
				if err := publish(decision); !errors.As(err, &refusal) || refusal.Data.Code != "write_conflict" {
					t.Fatalf("stale head-bound terminal publication: %v", err)
				}
				if afterMember.receipt == nil || !reflect.DeepEqual(readGraph(), afterMember) || !reflect.DeepEqual(checkpoint(), original) {
					t.Fatal("stale receipt publication changed the member, its receipt or the workflow checkpoint")
				}
				replay(false)
				fresh := authorizeReceipt()
				if fresh.head.Head != afterMember.head || fresh.head.Head == decision.head.Head {
					t.Fatalf("fresh receipt did not bind member commit %s: %+v", afterMember.head, fresh.head)
				}
				if err := publish(fresh); err != nil {
					t.Fatalf("fresh same-key receipt publication: %v", err)
				}
				published = checkpoint()
				if !reflect.DeepEqual(readGraph(), afterMember) {
					t.Fatal("terminal receipt changed the committed member or graph head")
				}
			}
			final := readGraph()
			start, err := before.head.Uint64()
			if err != nil {
				t.Fatal(err)
			}
			doc, err := pipeline.DecodeDocument(final.row.Body)
			if err != nil || doc.Fields["description"] != description || final.head != model.Natural64(start+1) || final.row.Revision != final.head ||
				commit.Revision != final.head || final.receipt == nil || final.receipt.Commit.Revision != final.head {
				t.Fatalf("expected one committed member update and its receipt at head %s: row=%s commit=%s receipt=%+v err=%v", final.head, final.row.Body, commit.Revision, final.receipt, err)
			}
			replay(true)
			if authorizeReceipt().head.Head != final.head {
				t.Fatal("fresh scoped authorization missed the final graph head")
			}
			if published.Generation != original.Generation+1 || len(published.Payload) == 0 || !reflect.DeepEqual(checkpoint(), published) {
				t.Fatalf("expected one durable terminal publication: initial=%d published=%d", original.Generation, published.Generation)
			}
		})
	}
}

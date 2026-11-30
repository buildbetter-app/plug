package authzrpc

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// This test policy supplies the explicit Read/Project permit missing from the
// adopted CP7 rules. It uses real current registry/grant facts, not provider
// ownership or a request-supplied project ID, to grant workflow reads.
type workflowReadRules struct {
	namespace authz.Namespace
	imported  bool
	failure   error
	onEval    func() error
	checks    []authz.CheckRequest
}

func (r *workflowReadRules) Compile(req authz.ListRequest) (authz.FilterTemplate, error) {
	permit := authz.FilterExpr{Op: authz.False}
	kind := authz.Project
	if r.imported {
		kind = authz.Bead
	}
	if req.Action == authz.Read && req.ResourceKind == kind && (req.Method == "bead.get" || req.Method == "bead.ready" || req.Method == "bead.cycles") {
		permit = authz.And(
			authz.FilterExpr{Op: authz.PrincipalKind, Kind: "user"},
			authz.FilterExpr{Op: authz.ActiveProject},
			authz.FilterExpr{Op: authz.GrantExists, Subject: authz.CallerSubject, Scope: authz.ProjectBindingScope, Role: "involved"},
		)
	}
	return authz.FilterTemplate{Namespace: r.namespace, Request: req, Permit: permit, Forbid: authz.FilterExpr{Op: authz.False}}, nil
}

func (r *workflowReadRules) Eval(ctx context.Context, facts authz.Slice, reqs []authz.CheckRequest) ([]authz.Decision, error) {
	r.checks = append(r.checks, reqs...)
	if r.failure != nil {
		return nil, r.failure
	}
	if r.onEval != nil {
		if err := r.onEval(); err != nil {
			return nil, err
		}
	}
	out := make([]authz.Decision, len(reqs))
	for i, req := range reqs {
		template, err := r.Compile(authz.ListRequest{Caller: req.Caller, Action: req.Action, ResourceKind: req.Resource.Kind, Method: req.Method})
		if err != nil {
			return nil, err
		}
		allowed, err := template.Match(ctx, facts, req.Resource)
		if err != nil {
			return nil, err
		}
		out[i].Effect = authz.NoDecision
		if allowed {
			out[i].Effect = authz.Allow
		}
	}
	return out, nil
}

type workflowReadDelegate struct {
	rpc.Service
	getCalls int
	lastGet  service.GetRequest
	item     service.Bead
	page     service.BeadPage
	onGet    func() error
}

func (d *workflowReadDelegate) Get(_ context.Context, _ model.PrincipalRef, req service.GetRequest) (service.GetResult, error) {
	d.getCalls++
	d.lastGet = req
	if d.onGet != nil {
		if err := d.onGet(); err != nil {
			return service.GetResult{}, err
		}
	}
	return service.GetResult{Bead: d.item}, nil
}

func (d *workflowReadDelegate) Ready(context.Context, model.PrincipalRef, service.ReadyRequest) (service.BeadPage, error) {
	return d.page, nil
}

type workflowReadFixture struct {
	guarded  *GuardedService
	delegate *workflowReadDelegate
	rules    *workflowReadRules
	facts    authzfixed.Facts
	source   *MutableFacts
	by       model.PrincipalRef
}

func newWorkflowReadFixture(t *testing.T, engine string) *workflowReadFixture {
	t.Helper()
	ctx := context.Background()
	var store driver.Store
	if engine == "sqlite" {
		var err error
		store, err = (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "workflow-read.db")})
		if err != nil {
			t.Fatal(err)
		}
	} else {
		store = memory.New()
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "workflow-read-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(ctx) })
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "workflow-read-test", Authority: model.RefByID("authority", model.Natural64(0))}
	by := model.PrincipalRef{Kind: "user", ID: "workflow-reader"}
	alpha := model.RefByID("project:immutable-alpha", model.Natural64(0))
	facts := authzfixed.Facts{
		Namespace: ns,
		Projects: []authzfixed.Project{
			{Ref: alpha, Name: "alpha", InstallationID: ns.InstallationID, Active: true},
			{Ref: model.RefByID("project:immutable-beta", model.Natural64(0)), Name: "beta", InstallationID: ns.InstallationID, Active: true},
		},
		Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: by.Kind, ID: by.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: alpha}, Role: "involved"}},
	}
	source, err := NewMutableFacts(facts)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.bind(ctx, store, lease, ns); err != nil {
		t.Fatal(err)
	}
	rules := &workflowReadRules{namespace: ns}
	checker := &Checker{chain: authz.Chain{Namespace: ns, Rules: []authz.RuleSet{rules}}, source: source, caller: DefaultCallerSource(model.Natural64(1)), store: store, lease: lease}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	view := reader.Snapshot()
	_ = reader.Close()
	item := service.Bead{ID: "workflow:item/first", Kind: "workflow.item", Plane: "ephemeral", Project: "alpha"}
	delegate := &workflowReadDelegate{item: item, page: service.BeadPage{Items: []service.Bead{item}, AsOf: service.AsOf{Revision: *view.At, Incarnation: view.Incarnation}}}
	return &workflowReadFixture{guarded: &GuardedService{delegate: delegate, checker: checker, lease: lease}, delegate: delegate, rules: rules, facts: facts, source: source, by: by}
}

func workflowReadError(t *testing.T, err error, code model.ErrorCode) {
	t.Helper()
	var value *model.Error
	if !errors.As(err, &value) || value.Data.Code != code {
		t.Fatalf("error=%v, want %s", err, code)
	}
}

func TestWorkflowGetProjectAuthorization(t *testing.T) {
	for _, engine := range []string{"memory", "sqlite"} {
		t.Run(engine, func(t *testing.T) {
			f := newWorkflowReadFixture(t, engine)
			ctx := context.Background()
			req := service.GetRequest{ID: model.RefByID(f.delegate.item.ID, model.Natural64(0)), Project: "alpha", Agent: "same-agent"}
			got, err := f.guarded.Get(ctx, f.by, req)
			if err != nil || got.Bead.ID != req.ID.ID || f.delegate.lastGet.Project != "alpha" || f.delegate.lastGet.Agent != req.Agent {
				t.Fatalf("authorized Get=%+v err=%v delegate=%+v", got, err, f.delegate.lastGet)
			}
			if len(f.rules.checks) != 1 || f.rules.checks[0].Resource.Kind != authz.Project || f.rules.checks[0].Resource.Ref.ID != "project:immutable-alpha" || f.rules.checks[0].Method != "bead.get" {
				t.Fatalf("wrong project policy request: %+v", f.rules.checks)
			}
			for _, project := range []string{"", "unknown", "beta"} {
				req.Project = project
				_, err := f.guarded.Get(ctx, f.by, req)
				workflowReadError(t, err, "not_found")
			}
			if f.delegate.getCalls != 1 {
				t.Fatalf("denied project loaded payload: calls=%d", f.delegate.getCalls)
			}
			req.Project = "alpha"
			f.delegate.item.Project = "beta"
			_, err = f.guarded.Get(ctx, f.by, req)
			workflowReadError(t, err, "not_found")
		})
	}
}

func TestWorkflowReadyProjectAuthorizationBeforePagination(t *testing.T) {
	for _, engine := range []string{"memory", "sqlite"} {
		t.Run(engine, func(t *testing.T) {
			f := newWorkflowReadFixture(t, engine)
			foreign := f.delegate.item
			foreign.ID, foreign.Project = "workflow:item/foreign", "beta"
			second := f.delegate.item
			second.ID = "workflow:item/second"
			f.delegate.page.Items = []service.Bead{foreign, f.delegate.item, second}
			req := service.ReadyRequest{Project: "alpha", Limit: 1}
			first, err := f.guarded.Ready(context.Background(), f.by, req)
			if err != nil || len(first.Items) != 1 || first.Items[0].ID != f.delegate.item.ID || first.Next == nil || first.Next.Offset != 1 {
				t.Fatalf("first authorized page=%+v err=%v", first, err)
			}
			if len(f.rules.checks) != 1 || f.rules.checks[0].Resource.Ref.ID != "project:immutable-alpha" || f.rules.checks[0].Method != "bead.ready" {
				t.Fatalf("wrong ready policy request: %+v", f.rules.checks)
			}
			req.Position = first.Next
			last, err := f.guarded.Ready(context.Background(), f.by, req)
			if err != nil || len(last.Items) != 1 || last.Items[0].ID != second.ID || last.Next != nil {
				t.Fatalf("last authorized page=%+v err=%v", last, err)
			}
			for _, project := range []string{"", "unknown", "beta"} {
				page, err := f.guarded.Ready(context.Background(), f.by, service.ReadyRequest{Project: project, Limit: 1})
				if err != nil || len(page.Items) != 0 || page.Next != nil {
					t.Fatalf("denied project %q leaked page=%+v err=%v", project, page, err)
				}
			}
			f.facts.Grants = nil
			if err := f.source.Replace(f.facts); err != nil {
				t.Fatal(err)
			}
			_, err = f.guarded.Ready(context.Background(), f.by, req)
			workflowReadError(t, err, "cursor_invalid")
			page, err := f.guarded.Ready(context.Background(), f.by, service.ReadyRequest{Project: "alpha", Limit: 1})
			if err != nil || len(page.Items) != 0 || page.Next != nil {
				t.Fatalf("revoked project leaked page=%+v err=%v", page, err)
			}
		})
	}
}

func TestTypedWorkflowReadyUsesMemberScopeGrant(t *testing.T) {
	f := newWorkflowReadFixture(t, "memory")
	ctx := t.Context()
	// The core delegate proved this beta-partitioned item is a current
	// member of alpha. The principal has the alpha project permit only.
	item := f.delegate.item
	item.Project = "beta"
	f.delegate.page.Items = []service.Bead{item}
	f.delegate.page.ScopeCommitment = "certified-alpha"
	req := service.ReadyRequest{Project: "alpha", Scope: &service.ScopeSelector{Type: "team", ID: "alpha"}, Limit: 1}
	page, err := f.guarded.Ready(ctx, f.by, req)
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != item.ID || page.ScopeCommitment != f.delegate.page.ScopeCommitment {
		t.Fatalf("scope member lost its selected permit: %+v %v", page, err)
	}
	if len(f.rules.checks) != 1 || f.rules.checks[0].Resource.Ref.ID != "project:immutable-alpha" {
		t.Fatalf("read used the wrong workflow authority: %+v", f.rules.checks)
	}
	f.facts.Grants = nil
	if err := f.source.Replace(f.facts); err != nil {
		t.Fatal(err)
	}
	page, err = f.guarded.Ready(ctx, f.by, req)
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("revoked scope returned a workflow item: %+v %v", page, err)
	}
	f.delegate.page.ScopeCommitment = ""
	_, err = f.guarded.Ready(ctx, f.by, req)
	workflowReadError(t, err, "authz_unavailable")
}

type importedReadDelegate struct {
	*workflowReadDelegate
	partition string
}

func (d *importedReadDelegate) SourceRuntimeInstalled() bool { return true }

func (d *importedReadDelegate) SourceWorkflowProject(ref model.Ref) (string, bool) {
	return d.partition, ref.ID == d.item.ID
}

func TestTypedImportedReadyBindsPhysicalRouteAndSelectedGrant(t *testing.T) {
	f := newWorkflowReadFixture(t, "memory")
	ctx := t.Context()
	f.rules.imported = true
	source := &importedReadDelegate{workflowReadDelegate: f.delegate, partition: "beta"}
	f.guarded.delegate = source
	f.delegate.page.Items[0].Project = source.partition
	f.delegate.page.ScopeCommitment = "certified-alpha"
	req := service.ReadyRequest{Project: "alpha", Scope: &service.ScopeSelector{Type: "team", ID: "alpha"}}
	check := func(want int) {
		t.Helper()
		page, err := f.guarded.Ready(ctx, f.by, req)
		if err != nil || len(page.Items) != want {
			t.Fatalf("returned %d, want %d workflow items: %v", len(page.Items), want, err)
		}
	}
	check(1)
	source.partition = "other"
	check(0)
	source.partition = "beta"
	f.facts.Grants[0].Scope.Ref = f.facts.Projects[1].Ref
	if err := f.source.Replace(f.facts); err != nil {
		t.Fatal(err)
	}
	check(0)
}

// The graph producer owns membership and physical routing. Model its output as
// one certified, self-blocking workflow item. The guarded adapters provide the
// actual authorization callbacks and fence them against the store's current ACL.
type workflowReportDelegate struct {
	*workflowReadDelegate
	store          driver.Store
	imported       bool
	boundPartition string
}

func (d *workflowReportDelegate) SourceRuntimeInstalled() bool { return d.imported }

func (d *workflowReportDelegate) SourceWorkflowProject(ref model.Ref) (string, bool) {
	return d.boundPartition, ref == model.RefByID(d.item.ID, "0") && d.boundPartition != ""
}

func (d *workflowReportDelegate) BlockedWithFilter(ctx context.Context, _ model.PrincipalRef, _ service.ReadyRequest, allowed service.ReadyAuthorizer) (service.BlockedPage, error) {
	reader, err := d.store.Read(ctx, driver.View{Incarnation: d.page.AsOf.Incarnation})
	if err != nil {
		return service.BlockedPage{}, err
	}
	defer reader.Close()
	page := service.BlockedPage{ScopeCommitment: "certified-member"}
	visible, err := allowed(ctx, reader, d.item)
	if visible && err == nil {
		page.Items = []service.BlockedBead{{Bead: d.item, BlockedBy: []model.Ref{model.RefByID(d.item.ID, "0")}, BlockedByCount: 1}}
	}
	return page, err
}

func (d *workflowReportDelegate) ReadCyclesWithRouting(ctx context.Context, _ model.PrincipalRef, _ driver.Reader, _ service.CyclesRequest, allowed service.CycleAuthorizer) (service.CyclesResult, error) {
	ref := model.RefByID(d.item.ID, "0")
	result := service.CyclesResult{CycleCount: "0"}
	visible, err := allowed(ctx, ref, d.item.Project)
	if visible && err == nil {
		result.Items = []service.Cycle{{Path: []service.CycleMember{{Ref: &ref}}, MemberCount: "1", UnreadableCount: "0"}}
		result.CycleCount = "1"
	}
	return result, err
}

func TestGuardedScopedWorkflowReportsUseSelectedGrant(t *testing.T) {
	const selected, physical = "alpha", "beta"
	for _, engine := range []string{"memory", "sqlite"} {
		for _, tc := range []struct {
			name, bound                      string
			imported, grantPhysical, visible bool
		}{
			{name: "imported/selected-grant", bound: physical, imported: true, visible: true},
			{name: "imported/physical-grant-only", bound: physical, imported: true, grantPhysical: true},
			{name: "imported/physical-binding-mismatch", bound: selected, imported: true},
			{name: "native/selected-grant", visible: true},
			{name: "native/physical-grant-only", grantPhysical: true},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				f := newWorkflowReadFixture(t, engine)
				f.rules.imported = tc.imported
				f.guarded.delegate = &workflowReportDelegate{
					workflowReadDelegate: f.delegate, store: f.guarded.checker.store,
					imported: tc.imported, boundPartition: tc.bound,
				}
				f.delegate.item.Project = physical
				if tc.grantPhysical {
					f.facts.Grants[0].Scope.Ref = f.facts.Projects[1].Ref
					if err := f.source.Replace(f.facts); err != nil {
						t.Fatal(err)
					}
				}
				// The trusted RPC router resolved this selector's ID to alpha.
				scope := &service.ScopeSelector{Type: "team", ID: "selected-scope-id"}
				page, err := f.guarded.Blocked(t.Context(), f.by, service.ReadyRequest{Project: selected, Scope: scope})
				if err != nil {
					t.Fatal(err)
				}
				report, err := f.guarded.Cycles(t.Context(), f.by, service.CyclesRequest{Project: selected, Scope: scope, IncludeEphemeral: true})
				if err != nil {
					t.Fatal(err)
				}
				ref := model.RefByID(f.delegate.item.ID, "0")
				if tc.visible {
					if len(page.Items) != 1 || page.Items[0].Bead.ID != ref.ID || len(page.Items[0].BlockedBy) != 1 || page.Items[0].BlockedBy[0] != ref {
						t.Fatalf("blocked member was hidden: %+v", page)
					}
					if report.CycleCount != "1" || len(report.Items) != 1 || len(report.Items[0].Path) != 1 || report.Items[0].Path[0].Ref == nil || *report.Items[0].Path[0].Ref != ref {
						t.Fatalf("cycle member was hidden: %+v", report)
					}
				} else if len(page.Items) != 0 || report.CycleCount != "0" || len(report.Items) != 0 {
					t.Fatalf("denied member disclosed: blocked=%+v cycles=%+v", page, report)
				}
				if tc.imported && tc.bound != physical {
					if len(f.rules.checks) != 0 {
						t.Fatalf("unverified source partition reached policy: %+v", f.rules.checks)
					}
					return
				}
				resource := authz.Resource{Kind: authz.Project, Ref: f.facts.Projects[0].Ref}
				if tc.imported {
					resource = authz.Resource{Kind: authz.Bead, Ref: ref}
				}
				if len(f.rules.checks) != 2 {
					t.Fatalf("wrong number of report read checks: %+v", f.rules.checks)
				}
				for i, method := range []string{"bead.get", "bead.cycles"} {
					req := f.rules.checks[i]
					if req.Action != authz.Read || req.Resource != resource || req.Method != method {
						t.Fatalf("expected %s read of %+v, got %+v", method, resource, req)
					}
				}
			})
		}
	}
}

func TestWorkflowReadPolicyFailureAndRevocation(t *testing.T) {
	for _, engine := range []string{"memory", "sqlite"} {
		for _, scenario := range []string{"policy-failure", "final-fence", "fixed-policy-denies"} {
			t.Run(engine+"/"+scenario, func(t *testing.T) {
				f := newWorkflowReadFixture(t, engine)
				req := service.GetRequest{ID: model.RefByID(f.delegate.item.ID, model.Natural64(0)), Project: "alpha"}
				switch scenario {
				case "policy-failure":
					f.rules.failure = errors.New("policy unavailable")
					_, err := f.guarded.Get(context.Background(), f.by, req)
					workflowReadError(t, err, "authz_unavailable")
					if f.delegate.getCalls != 0 {
						t.Fatal("unavailable policy loaded workflow payload")
					}
					_, err = f.guarded.Ready(context.Background(), f.by, service.ReadyRequest{Project: "alpha"})
					workflowReadError(t, err, "authz_unavailable")
				case "final-fence":
					f.delegate.onGet = func() error {
						f.facts.Grants = nil
						return f.source.Replace(f.facts)
					}
					_, err := f.guarded.Get(context.Background(), f.by, req)
					workflowReadError(t, err, "authz_unavailable")
					if f.delegate.getCalls != 1 {
						t.Fatal("test did not revoke during workflow payload load")
					}
					_, err = f.guarded.Get(context.Background(), f.by, req)
					workflowReadError(t, err, "not_found")
					if f.delegate.getCalls != 1 {
						t.Fatal("revoked policy loaded workflow payload again")
					}
				case "fixed-policy-denies":
					fixed, err := authzfixed.New(f.facts.Namespace)
					if err != nil {
						t.Fatal(err)
					}
					f.guarded.checker.chain.Rules = []authz.RuleSet{fixed}
					_, err = f.guarded.Get(context.Background(), f.by, req)
					workflowReadError(t, err, "not_found")
					page, err := f.guarded.Ready(context.Background(), f.by, service.ReadyRequest{Project: "alpha"})
					if err != nil || len(page.Items) != 0 || f.delegate.getCalls != 0 {
						t.Fatalf("fixed policy acquired a workflow permit: page=%+v calls=%d err=%v", page, f.delegate.getCalls, err)
					}
				}
			})
		}
		t.Run(engine+"/ready-final-fence", func(t *testing.T) {
			f := newWorkflowReadFixture(t, engine)
			f.rules.onEval = func() error {
				f.facts.Grants = nil
				return f.source.Replace(f.facts)
			}
			_, err := f.guarded.Ready(context.Background(), f.by, service.ReadyRequest{Project: "alpha"})
			workflowReadError(t, err, "authz_unavailable")
		})
	}
}

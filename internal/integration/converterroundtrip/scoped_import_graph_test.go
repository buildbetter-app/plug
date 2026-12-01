package converterroundtrip_test

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/converterroundtrip"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func TestImportedWorkflowGraphUsesSelectedScope(t *testing.T) {
	ctx := t.Context()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "restored.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	lease, err := store.Lease(ctx, "scoped-import", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	owner := model.PrincipalRef{Kind: "user", ID: "user:restored-owner"}
	data := converterroundtrip.JointFixtureWithoutDependenciesForTest(t)
	profile := converterroundtrip.JointProfileForTest(t, data, store, lease, owner)
	report, err := converterroundtrip.RestoreImportWithLease(ctx, bytes.NewReader(data), store, lease, profile)
	if err != nil {
		t.Fatal(err)
	}
	defer report.Close()
	if report.SourcePlanes == nil || len(report.SourcePlanes.Providers) != 1 || report.Receipt == nil {
		t.Fatal("missing joint source receipt or provider binding")
	}
	capability, err := driver.RequireWorkflowCheckpointStore(store, lease)
	if err != nil {
		t.Fatal(err)
	}
	binding := report.SourcePlanes.Providers[0]
	state, err := pluginhost.NewSourceRuntimeState(ctx, capability, lease, binding)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflow.NewSourceRuntime(state, binding)
	if err != nil {
		t.Fatal(err)
	}
	const physical = "demo"
	member, found, err := provider.ResolveSourceRef(ctx, owner, physical, "demo-7", model.WriteMeta{})
	if err != nil || !found || member != model.RefByID("workflow:item/restored", "0") {
		t.Fatalf("resolve restored active source address: ref=%+v found=%v err=%v", member, found, err)
	}
	peer := model.RefByID("empty-1", "0")
	child := model.RefByID("demo-7", "0")
	for i, link := range []workflow.LinkRequest{
		{From: member, To: peer, Kind: "blocks"},
		{From: peer, To: member, Kind: "tracks"},
		{From: child, To: member, Kind: "parent-child"},
	} {
		if _, err := provider.Link(ctx, owner, link, model.WriteMeta{Method: "bead.link", Project: physical, IdempotencyKey: fmt.Sprintf("%032x", i+1)}); err != nil {
			t.Fatal(err)
		}
	}
	snap, source, scope := migratedImportScope(t, store, lease, profile, report)
	reader, err := store.Read(ctx, driver.View{Incarnation: report.Restored.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := scopemigration.IdentityEpoch(ctx, store, reader)
	if err != nil || epoch == nil {
		reader.Close()
		t.Fatalf("missing authenticated migration: %v", err)
	}
	routes, err := scopemigration.ReadScopeProjects(ctx, reader, epoch)
	if closeErr := reader.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	selected, found := routes.Project(scope.ID)
	if !found || selected != "empty" || selected == physical {
		t.Fatalf("scope %q has route %q, physical partition %q", scope.ID, selected, physical)
	}
	ns := authz.Namespace{StoreID: string(report.Restored.StoreID), Incarnation: report.Restored.Incarnation,
		InstallationID: "fixed", Authority: model.RefByID("authority", "0")}
	selectedRef, physicalRef := model.RefByID("selected-registry", "0"), model.RefByID("physical-registry", "0")
	facts := authzfixed.Facts{Namespace: ns, Projects: []authzfixed.Project{
		{Name: selected, Ref: selectedRef, InstallationID: ns.InstallationID, Active: true},
		{Name: physical, Ref: physicalRef, InstallationID: ns.InstallationID, Active: true},
	}}
	guard, err := authzrpc.New(ctx, authzrpc.Config{
		Store: store, Lease: lease, Provider: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }}),
		Namespace: ns, Facts: authzrpc.StaticFacts{Facts: facts}, DefaultProject: physical,
		Ontology: service.NewOntology(snap.Effective), HistoricalOntology: service.StaticOntologySource(source),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := guard.Service.InstallSourceWorkflow(ctx, provider, profile, *report.SourcePlanes, *report.Receipt); err != nil {
		t.Fatal(err)
	}

	// The core child and the imported parent share a physical project and a
	// primary scope. The parent's opaque ID is bound by the restore plan.
	primary := service.ScopeSelector{Type: "collection", ID: "scope-demo"}
	primaryRoute, found := routes.Project(primary.ID)
	if !found || primaryRoute != physical {
		t.Fatalf("primary scope route %q", primaryRoute)
	}
	for _, tc := range []struct {
		caller    model.PrincipalRef
		parent    string
		wantChild bool
	}{
		{owner, member.ID, true},
		{owner, "workflow:item/not-imported", false},
		{model.PrincipalRef{Kind: "user", ID: "user:other-owner"}, member.ID, false},
	} {
		page, err := guard.Service.Blocked(ctx, tc.caller, service.ReadyRequest{
			Project: primaryRoute, Scope: &primary, Filter: &service.Filter{Parent: tc.parent},
		})
		if err != nil {
			t.Fatal(err)
		}
		if tc.wantChild {
			if len(page.Items) != 1 || page.Items[0].Bead.ID != child.ID || page.Items[0].Bead.Parent != member.ID {
				t.Fatalf("imported parent did not select its blocked child: %+v", page)
			}
		} else if len(page.Items) != 0 {
			t.Fatalf("unseen parent selected a child: %+v", page)
		}
	}

	for _, tc := range []struct {
		name    string
		caller  model.PrincipalRef
		permit  model.Ref
		visible bool
	}{
		{"owner baseline", owner, model.Ref{}, true},
		{"selected scope only", owner, selectedRef, true},
		{"physical partition only", owner, physicalRef, false},
		{"another owner in the selected scope", model.PrincipalRef{Kind: "user", ID: "user:other-owner"}, selectedRef, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			by := tc.caller
			if tc.permit.IsID() {
				by.Caveats = map[string]any{"projects": []model.Ref{tc.permit}}
			}
			blocked, err := guard.Service.Blocked(t.Context(), by, service.ReadyRequest{Project: selected, Scope: &scope})
			cycleRequest := service.CyclesRequest{
				Project: selected, Scope: &scope, IncludeEphemeral: true, IncludeTracks: true,
			}
			if tc.permit == physicalRef {
				var blockedErr, cyclesErr *model.Error
				if !errors.As(err, &blockedErr) || blockedErr.Data.Code != "not_found" {
					t.Errorf("Blocked returned %v, want not_found", err)
				}
				_, err := guard.Service.Cycles(t.Context(), by, cycleRequest)
				if !errors.As(err, &cyclesErr) || cyclesErr.Data.Code != "not_found" {
					t.Errorf("Cycles returned %v, want not_found", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var blockedMatches int
			for _, item := range blocked.Items {
				if item.Bead.ID == member.ID {
					blockedMatches++
					if !tc.permit.IsID() && (len(item.BlockedBy) != 1 || item.BlockedBy[0] != peer) {
						t.Fatalf("owner's imported item has the wrong blocking peer: %+v", item)
					}
					if item.Bead.Project != physical || item.Bead.Kind != "workflow.item" || item.BlockedByCount != 1 {
						t.Fatalf("wrong blocked subject or reason count: %+v", item)
					}
				}
			}
			cycles, err := guard.Service.Cycles(t.Context(), by, cycleRequest)
			if err != nil {
				t.Fatal(err)
			}
			var cycleMatches int
			for _, item := range cycles.Items {
				for _, node := range item.Path {
					if node.Ref != nil && *node.Ref == member {
						cycleMatches++
						if item.MemberCount != "2" || !tc.permit.IsID() && item.Partial {
							t.Fatalf("wrong cycle for restored item: %+v", item)
						}
					}
				}
			}
			want := 0
			if tc.visible {
				want = 1
			}
			if blockedMatches != want || cycleMatches != want {
				t.Fatalf("restored item must appear %d time(s) in each report: blocked=%+v cycles=%+v", want, blocked, cycles)
			}
		})
	}
}

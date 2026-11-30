package scopequeryperf_test

import (
	"context"
	"maps"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func TestBlockedAndCycleAuthorizationObservePhysicalProviderPartition(t *testing.T) {
	ctx := t.Context()
	f, member := openFixtureWithWorkflowMember(t, "sqlite", 4, true)
	// Migration retained the primary membership in the original project. A
	// secondary membership in this folder puts the same item in another root's
	// certified closure without changing its checkpoint partition.
	head, err := storeMeta(t, f.store).Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	target := "one-leaf"
	edge := recordimage.Edge{
		Kind: kind, Relation: relation, Revision: head + 1,
		Source: recordimage.NodeRef{ID: member, Type: "issue"}, Target: recordimage.NodeRef{ID: target, Type: "folder"},
		Properties: model.LinkProperties{"enrolled": asJSON(t, false)},
	}
	if _, err := f.seedMigratedBatch(t, []conformance.FixtureChange{
		{Ref: edgeRef(member, target), Kind: "edge", Op: model.OpCreate, Body: asJSON(t, edge)},
	}, model.Natural64(head+1)); err != nil {
		t.Fatal(err)
	}
	peer := idFor("one", 1)
	provider := f.stockWorkflow(t)
	for _, link := range []struct{ from, to, kind, key string }{
		{member, peer, "blocks", "cedf0000000000000000000000000002"},
		{peer, member, "tracks", "cedf0000000000000000000000000003"},
	} {
		_, err := provider.Link(ctx, actor, workflow.LinkRequest{From: ref(link.from), To: ref(link.to), Kind: link.kind},
			model.WriteMeta{Method: "bead.link", Project: project, IdempotencyKey: link.key})
		if err != nil {
			t.Fatalf("write %s relation: %v", link.kind, err)
		}
	}
	f.publish(t, nil, lockedCheck{})
	scope := &service.ScopeSelector{Type: "collection", ID: "one-root"}
	route, err := f.service.ScopeProject(ctx, scope.ID)
	if err != nil || route != scope.ID || route == project {
		t.Fatalf("selected route %q, physical partition %q: %v", route, project, err)
	}

	for _, tc := range []struct {
		name  string
		by    model.PrincipalRef
		owner bool
	}{
		{"owner", actor, true},
		{"foreign owner", model.PrincipalRef{Kind: "user", ID: "user:foreign"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			blockedRoutes := map[string]string{}
			blocked, err := f.service.BlockedWithFilter(ctx, tc.by, service.ReadyRequest{Project: route, Scope: scope},
				func(_ context.Context, _ driver.Reader, bead service.Bead) (bool, error) {
					blockedRoutes[bead.ID] = bead.Project
					return true, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			if peerRoute, ok := blockedRoutes[peer]; !ok || peerRoute != "" {
				t.Fatalf("blocked authorization for ordinary peer %q observed %v", peer, blockedRoutes)
			}
			if tc.owner {
				if len(blocked.Items) != 1 || blocked.Items[0].Bead.ID != member ||
					len(blocked.Items[0].BlockedBy) != 1 || blocked.Items[0].BlockedBy[0].ID != peer || blockedRoutes[member] != project {
					t.Fatalf("expected workflow member blocked by %q in physical partition %q: result %+v, routes %v", peer, project, blocked, blockedRoutes)
				}
			} else if _, exposed := blockedRoutes[member]; exposed || len(blocked.Items) != 0 {
				t.Fatalf("foreign owner observed hidden blocked subject: result %+v, routes %v", blocked, blockedRoutes)
			}

			meta := storeMeta(t, f.store)
			reader, err := f.store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			cycleRoutes := map[string]string{}
			report, err := f.service.ReadCyclesWithRouting(ctx, tc.by, reader, service.CyclesRequest{
				Project: route, Scope: scope, IncludeEphemeral: true, IncludeTracks: true,
			}, func(_ context.Context, ref model.Ref, partition string) (bool, error) {
				cycleRoutes[ref.ID] = partition
				return true, nil
			})
			if err != nil || report.CycleCount != "1" || len(report.Items) != 1 || report.Items[0].MemberCount != "2" {
				t.Fatalf("expected one mixed cycle: %+v, %v", report, err)
			}
			cycle := report.Items[0]
			wantRoutes := map[string]string{peer: ""}
			if tc.owner {
				wantRoutes[member] = project
				if cycle.Partial || cycle.UnreadableCount != "0" {
					t.Fatalf("owner could not see both cycle members: %+v", cycle)
				}
			} else {
				var visible, hidden int
				for _, node := range cycle.Path {
					switch {
					case node.Ref == nil && node.Unreadable:
						hidden++
					case node.Ref != nil && node.Ref.ID == peer && !node.Unreadable:
						visible++
					default:
						t.Fatalf("unexpected foreign-owner cycle member: %+v", node)
					}
				}
				if !cycle.Partial || cycle.UnreadableCount != "1" || visible != 1 || hidden != 1 {
					t.Fatalf("expected one hidden workflow cycle member: %+v", cycle)
				}
			}
			if !maps.Equal(cycleRoutes, wantRoutes) {
				t.Fatalf("cycle authorization observed %v, want %v", cycleRoutes, wantRoutes)
			}
		})
	}
}

package scopequeryperf_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// Only the provider receives this wrapper. The service reads membership
// and its certificate from the original store's immutable core reader.
type checkpointReadStore struct {
	driver.Store
	driver.WorkflowCheckpointStore
	beforePin func()
}

func (s *checkpointReadStore) Persistent() bool {
	persistent, ok := s.Store.(driver.PersistentCheckpointStore)
	return ok && persistent.Persistent()
}

func (s *checkpointReadStore) ReadSourcePlaneSnapshot(ctx context.Context, view driver.View, keys []string) (driver.SourcePlaneSnapshot, error) {
	if advance := s.beforePin; advance != nil {
		s.beforePin = nil
		advance()
	}
	return s.WorkflowCheckpointStore.ReadSourcePlaneSnapshot(ctx, view, keys)
}

func TestScopedGraphReadsFenceWorkflowGeneration(t *testing.T) {
	scope := &service.ScopeSelector{Type: "collection", ID: "one-leaf", Relation: relation}
	reads := []struct {
		name string
		want model.ErrorCode
		read func(context.Context, *service.Service) (service.AsOf, error)
	}{
		{"blocked", "cursor_invalid", func(ctx context.Context, s *service.Service) (service.AsOf, error) {
			page, err := s.Blocked(ctx, actor, service.ReadyRequest{Project: scope.ID, Scope: scope})
			return page.AsOf, err
		}},
		{"cycles", "write_conflict", func(ctx context.Context, s *service.Service) (service.AsOf, error) {
			result, err := s.Cycles(ctx, actor, service.CyclesRequest{Project: scope.ID, Scope: scope, IncludeEphemeral: true})
			return result.AsOf, err
		}},
	}

	for _, engine := range []string{"memory", "sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			// Memory supports certified scope publication and process checkpoints.
			// The offline migration additionally requires SQL's retained inventory.
			f := openScopeStore(t, engine, 4, false, engine != "memory")
			cp, err := driver.RequireWorkflowCheckpointStore(f.store, f.lease)
			if err != nil {
				t.Fatal(err)
			}
			host := &checkpointReadStore{Store: f.store, WorkflowCheckpointStore: cp}
			provider, err := pluginhost.NewStockWorkflow(host, f.lease, storeMeta(t, f.store).Incarnation)
			if err != nil || provider == nil {
				t.Fatalf("bind stock provider: %v", err)
			}
			s := f.newService(t, service.WithWorkflow(provider))

			for i, tc := range reads {
				t.Run(tc.name, func(t *testing.T) {
					ctx := t.Context()
					if i > 0 {
						// Certify the checkpoint left by the previous case.
						f.publish(t, nil, lockedCheck{})
					}
					meta := storeMeta(t, f.store)
					asOf := service.AsOf{Incarnation: meta.Incarnation, Revision: meta.Head}
					if got, err := tc.read(ctx, s); err != nil || got != asOf {
						t.Fatalf("same-generation control: got %+v, %v; want %+v", got, err, asOf)
					}
					const key = driver.SourcePlaneWorkflowNamespaceV1
					before, err := cp.LoadCheckpoint(ctx, key)
					if err != nil {
						t.Fatal(err)
					}
					head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
					host.beforePin = func() {
						// Change only the physical generation. The logical workflow
						// state and its revision, namespace, and core Head stay equal.
						payload := before.Payload
						if before.Generation == 0 {
							payload = []byte(`{"values":{}}`)
						}
						after, err := cp.SaveCheckpointAtHead(ctx, f.lease, key, before.Generation, payload, head)
						if err != nil || after.Generation != before.Generation+1 {
							t.Fatalf("checkpoint-only publication: generation %d, %v", after.Generation, err)
						}
					}
					got, err := tc.read(ctx, s)
					if host.beforePin != nil {
						t.Fatal("service never requested the provider snapshot")
					}
					var refused *model.Error
					if !errors.As(err, &refused) || refused.Data.Code != tc.want || got != (service.AsOf{}) {
						t.Fatalf("mixed-generation result: got %+v, %v; want an empty result with %s", got, err, tc.want)
					}
					if current := storeMeta(t, f.store); head.Check(current) != nil {
						t.Fatalf("checkpoint publication changed core binding: %+v", current)
					}
				})
			}
		})
	}
}

// An existing certified member can become claimable on a checkpoint-only
// write after the last empty queue page. Neither the stale certificate nor
// the newly certified, now-ready item can justify a terminal null.
func TestScopedTerminalClaimNextRechecksMigratedWorkflowMember(t *testing.T) {
	ctx := t.Context()
	f, member := openFixtureWithWorkflowMember(t, "sqlite", 8, false)
	provider := f.stockWorkflow(t)
	scope := &service.ScopeSelector{Type: "collection", ID: "original-collection", Relation: relation}
	route, err := f.service.ScopeProject(ctx, scope.ID)
	if err != nil {
		t.Fatal(err)
	}
	before := storeMeta(t, f.store).Head
	_, err = provider.Update(ctx, actor, ref(member), map[string]any{"blocked": true},
		model.WriteMeta{Project: route, IdempotencyKey: "ad000000000000000000000000000001"})
	if err != nil || storeMeta(t, f.store).Head == before {
		t.Fatalf("expected a joint publication for the blocked member: %v", err)
	}

	filter := &service.Filter{Resources: []string{member}}
	ready := service.ReadyRequest{Scope: scope, Project: route, Filter: filter}
	page, err := f.service.ClaimNextReadyPage(ctx, actor, ready)
	if err != nil || len(page.Items) != 0 || page.ScopeCommitment == "" {
		t.Fatalf("blocked queue: %+v, %v", page, err)
	}
	ready.ScopeCommitment = page.ScopeCommitment
	req := service.ClaimNextRequest{Scope: scope, Project: route, Filter: filter}
	meta := model.WriteMeta{ScopeCommitment: page.ScopeCommitment, IdempotencyKey: "ad000000000000000000000000000002"}
	head := storeMeta(t, f.store).Head
	// Deliberately bypass the joint publisher for the detached image. This
	// isolates the provider generation fence while the graph Head is fixed.
	publishUncertifiedWorkflow(t, f, provider, func(staged *workflow.Provider) error {
		_, err := staged.Update(ctx, actor, ref(member), map[string]any{"blocked": false},
			model.WriteMeta{Project: route, IdempotencyKey: "ad000000000000000000000000000003"})
		return err
	})

	for _, certified := range []bool{false, true} {
		if certified {
			f.publish(t, nil, lockedCheck{})
			head = storeMeta(t, f.store).Head
		}
		probed := false
		_, err := f.service.CommitClaimNextEmpty(ctx, actor, req, meta, func(ctx context.Context, r driver.Reader) (bool, error) {
			probed = true
			items, err := f.service.ReadyCandidates(ctx, actor, ready, r)
			if certified && (err != nil || len(items) != 1 || items[0].ID != member) {
				t.Fatalf("certified terminal candidates: %+v, %v; want %s", items, err, member)
			}
			return len(items) > 0, err
		})
		if !probed || !errors.Is(err, port.ErrClaimNextReady) || storeMeta(t, f.store).Head != head {
			t.Fatalf("certified=%t: probed=%t, error=%v, expected a restart without publishing the null", certified, probed, err)
		}
	}
}

func TestCoverageRefreshRefusesMissingWorkflowMembershipEndpoint(t *testing.T) {
	ctx := t.Context()
	f, member := openFixtureWithWorkflowMember(t, "sqlite", 8, false)
	provider := f.stockWorkflow(t)
	route, err := f.service.ScopeProject(ctx, "original-collection")
	if err != nil {
		t.Fatal(err)
	}
	head := publishUncertifiedWorkflow(t, f, provider, func(staged *workflow.Provider) error {
		_, err := staged.Close(ctx, actor, ref(member), "remove the provider endpoint",
			model.WriteMeta{Method: "bead.close", Project: route, IdempotencyKey: "ad000000000000000000000000000004"})
		return err
	})
	publication, err := scopemigration.PrepareCoverageRefresh(ctx, f.store, head, nil, nil, nil)
	if publication != nil || err == nil || !strings.Contains(err.Error(), "missing or conflicting typed edge endpoint") {
		t.Fatalf("coverage refresh with an orphaned active membership: %v, %v", publication, err)
	}
}

func publishUncertifiedWorkflow(t *testing.T, f *fixture, provider *workflow.Provider, apply func(*workflow.Provider) error) driver.CoreSnapshotExpectation {
	t.Helper()
	ctx := t.Context()
	prepared, err := provider.PrepareOperations(ctx, apply)
	if err != nil {
		t.Fatal(err)
	}
	head, ok := prepared.CoreSnapshot()
	if !ok || prepared.Empty() {
		t.Fatal("missing detached checkpoint update")
	}
	mutation, err := prepared.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := f.store.(driver.HeadGuardedCheckpointStore).SaveCheckpointAtHead(ctx, f.lease, mutation.Key, mutation.Expected, mutation.Payload, head)
	if err != nil || cp.Generation != mutation.Expected+1 || head.Check(storeMeta(t, f.store)) != nil {
		t.Fatalf("checkpoint-only publication: generation %d, %v", cp.Generation, err)
	}
	return head
}

// Both receipt owners recheck the same current typed scope, including after a
// checkpoint-only provider write or an ordinary Head advance.
func TestScopedTerminalReceiptsRecheckTheMigratedScope(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			t.Run("direct", func(t *testing.T) { testScopedTerminalReceipts(t, engine, false) })
			t.Run("nested", func(t *testing.T) { testScopedTerminalReceipts(t, engine, true) })
		})
	}
}

func testScopedTerminalReceipts(t *testing.T, engine string, nested bool) {
	t.Helper()
	ctx := t.Context()
	f := openFixture(t, engine, 8, nested)
	scope := &service.ScopeSelector{Type: "collection", ID: "one-leaf"}
	if nested {
		scope = &service.ScopeSelector{Type: "folder", ID: "second-leaf"}
	}
	filter := &service.Filter{Resources: []string{"missing-queue-member"}}
	req := service.ClaimNextRequest{Project: scope.ID, Scope: scope, Filter: filter}
	coreMeta := model.WriteMeta{IdempotencyKey: "33334444555566667777888899990000"}
	before, err := storeMeta(t, f.store).Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	first, err := f.service.ClaimNextWithOutcome(ctx, actor, req, coreMeta)
	if err != nil || first == nil || !first.NullResult || first.Replayed || first.Commit.Revision != model.Natural64(before+1) {
		t.Fatalf("core terminal publication: %v, %v", first, err)
	}
	page, err := f.service.ClaimNextReadyPage(ctx, actor, service.ReadyRequest{Project: req.Project, Scope: scope, Filter: filter})
	if err != nil || len(page.Items) != 0 || page.ScopeCommitment == "" {
		t.Fatalf("empty queue membership: %v, %v", page, err)
	}
	providerMeta := model.WriteMeta{Project: req.Project, Method: "bead.claimNext", IdempotencyKey: "aaaa4444555566667777888899990000", ScopeCommitment: page.ScopeCommitment}
	providerMeta.ClaimNextIdentity, err = service.ClaimNextRequestIdentity(req)
	if err != nil {
		t.Fatal(err)
	}
	provider := f.stockWorkflow(t)
	if _, found, replay, err := provider.ClaimNextWithResources(ctx, actor, req.Project, nil, filter.Resources, providerMeta); err != nil || found || replay {
		t.Fatalf("provider terminal publication: found=%t replay=%t err=%v", found, replay, err)
	}
	// The receipt advances the active provider checkpoint generation. Rebind
	// its protected property inventory before comparing membership across it.
	f.publish(t, nil, lockedCheck{})
	current, err := f.service.ClaimNextReadyPage(ctx, actor, service.ReadyRequest{Project: req.Project, Scope: scope, Filter: filter})
	if err != nil || current.ScopeCommitment != page.ScopeCommitment {
		t.Fatalf("metadata-only provider generation changed scope: %q -> %q, %v", page.ScopeCommitment, current.ScopeCommitment, err)
	}
	checkReplay := func(unchanged bool) {
		t.Helper()
		head := storeMeta(t, f.store).Head
		for _, m := range []model.WriteMeta{coreMeta, providerMeta} {
			got, err := f.service.ClaimNextWithOutcome(ctx, actor, req, m)
			if unchanged {
				if err != nil || got == nil || !got.NullResult || !got.Replayed {
					t.Fatalf("unchanged scope replay: %v, %v", got, err)
				}
			} else {
				var typed *model.Error
				if got != nil || !errors.As(err, &typed) || typed.Data.Code != "precondition_failed" {
					t.Fatalf("changed scope replay: %v, %v", got, err)
				}
			}
			if storeMeta(t, f.store).Head != head {
				t.Fatal("terminal replay advanced Head")
			}
		}
	}
	checkReplay(true)

	if !nested {
		// A change to the target alone invalidates its original revision.
		if _, err := f.service.Update(ctx, actor, service.UpdateRequest{ID: ref(scope.ID), Fields: map[string]any{"description": "scope changed since the empty claim"}}, model.WriteMeta{Project: req.Project, IdempotencyKey: "bbbb4444555566667777888899990000"}); err != nil {
			t.Fatal(err)
		}
		checkReplay(false)
		return
	}

	// The member's primary edge stays in many-leaf. Move its secondary
	// edge away and back, preserving the overlay and target node revision.
	memberEdge := edgeRef(idFor("many", 1), scope.ID)
	for _, target := range []string{"one-leaf", scope.ID} {
		row := f.current(t, memberEdge)
		edge, err := recordimage.DecodeEdge(row.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(edge.Properties["enrolled"]) != "false" {
			t.Fatalf("expected a secondary membership: %+v", edge)
		}
		head, err := storeMeta(t, f.store).Head.Uint64()
		if err != nil {
			t.Fatal(err)
		}
		edge.Target.ID, edge.Revision = target, head+1
		row.Body = asJSON(t, edge)
		f.publish(t, &row, lockedCheck{})
		checkReplay(target == scope.ID)
	}
}

func TestIndexedScopedReadyReadBudget(t *testing.T) {
	const size, sparseSize, limit = 128, 120, 50
	f := openFixture(t, "sqlite", size, false)
	// Start with the other cohort, then include real nonmembers and IDs that
	// cannot contribute any ordinary Ready row.
	f.grantIDs["sparse"] = []string{"legacy-example", "workflow:item/not-a-bead", "absent-member"}
	for _, cohort := range []string{"one", "many"} {
		for i := range sparseSize {
			f.grantIDs["sparse"] = append(f.grantIDs["sparse"], idFor(cohort, i))
		}
	}
	f.issueCredentials(t)
	f.public = f.newGuarded(t)
	for _, tc := range []struct {
		visibility string
		size       int
	}{{"dense", size}, {"sparse", sparseSize}} {
		t.Run(tc.visibility, func(t *testing.T) {
			want := make(map[string]string)
			groups := make(map[string]int)
			for i := range tc.size {
				id := idFor("many", i)
				if typ, ready := f.groups[id]; ready {
					want[id] = typ
					groups[typ]++
				}
			}
			check := func(read *fixture) {
				t.Helper()
				cursor := ""
				seen := map[string]bool{}
				for range 2 {
					page, payloads, code := read.publicReady(t, "many", false, tc.visibility, limit, cursor, false)
					if code != "" || payloads > 60 || len(page.Items) != limit || page.NextCursor == "" {
						t.Fatalf("page size=%d code=%q payloads=%d cursor=%t", len(page.Items), code, payloads, page.NextCursor != "")
					}
					for _, item := range page.Items {
						if seen[item.ID] || want[item.ID] != item.Type {
							t.Fatalf("unexpected or repeated Ready item %+v", item)
						}
						seen[item.ID] = true
					}
					cursor = page.NextCursor
				}
				count, payloads, code := read.publicReady(t, "many", false, tc.visibility, limit, "", true)
				if code != "" || payloads > 10 || count.Count != len(want) || !maps.Equal(count.Groups, groups) || len(count.Items) != 0 {
					t.Fatalf("count=%d groups=%v code=%q payloads=%d", count.Count, count.Groups, code, payloads)
				}
			}
			check(f)
			cold := *f
			cold.public = cold.newGuarded(t)
			check(&cold)
		})
	}
	empty := actor
	empty.Caveats = map[string]any{"refs": []model.Ref{}}
	for _, by := range []model.PrincipalRef{empty, {Kind: "service", ID: "service:scope-ready-denied"}} {
		token, err := f.credentials.Issue(by, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		f.tokens["denied"] = token.Token
		for _, grouped := range []bool{false, true} {
			page, payloads, code := f.publicReady(t, "many", false, "denied", limit, "", grouped)
			if code != "" || len(page.Items) != 0 || page.Count != 0 || len(page.Groups) != 0 || page.NextCursor != "" || payloads > 10 {
				t.Fatalf("denied Ready for %s, grouped=%t: %+v, code=%q payloads=%d", by.Kind, grouped, page, code, payloads)
			}
		}
	}

	head, err := storeMeta(t, f.store).Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	rev, now := model.Natural64(head+1), time.Now().UTC()
	inactive := recordimage.Document{
		ID: "inactive-leaf", Name: "inactive-leaf", Type: "collection", Status: "done",
		CreatedAt: &now, CreatedBy: &actor, UpdatedAt: &now, Revision: rev,
		Fields: map[string]any{"title": "Inactive scope", "status": "done", "priority": 0, "template": false},
	}
	body, err := inactive.Body()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.seedMigratedBatch(t, []conformance.FixtureChange{{Ref: ref(inactive.ID), Kind: "bead", Op: model.OpCreate, Body: body}}, rev); err != nil {
		t.Fatal(err)
	}
	f.publish(t, nil, lockedCheck{})
	for _, visibility := range []string{"dense", "sparse"} {
		for _, grouped := range []bool{false, true} {
			page, _, code := f.publicReady(t, "inactive", false, visibility, limit, "", grouped)
			if code != "" || len(page.Items) != 0 || page.Count != 0 || len(page.Groups) != 0 || page.NextCursor != "" {
				t.Fatalf("inactive scope visibility=%s grouped=%t: %+v, code=%q", visibility, grouped, page, code)
			}
		}
	}
}

func TestIndexedScopedReadyFencesAuthorityDuringSelection(t *testing.T) {
	t.Run("mutable facts", func(t *testing.T) {
		f := openFixture(t, "sqlite", 8, false)
		ns, projectRef := f.public.Namespace, ref("ready-fence-project")
		facts := authzfixed.Facts{
			Namespace: ns,
			Projects:  []authzfixed.Project{{Ref: projectRef, Name: project, InstallationID: ns.InstallationID, Active: true}},
			Grants: []authz.Grant{{
				Subject: authz.SubjectRef{Kind: actor.Kind, ID: actor.ID},
				Scope:   authz.Scope{Kind: authz.ProjectScope, Ref: projectRef}, Role: "involved",
			}},
		}
		mutable, err := authzrpc.NewMutableFacts(facts)
		if err != nil {
			t.Fatal(err)
		}
		f.public, err = authzrpc.New(t.Context(), authzrpc.Config{
			Store: f.store, Lease: f.lease, Namespace: ns, Facts: mutable,
			Provider: f.credentials, Workflow: f.stockWorkflow(t),
			Ontology: service.NewOntology(f.snap.Effective), HistoricalOntology: service.StaticOntologySource(f.source.Ref),
		})
		if err != nil {
			t.Fatal(err)
		}
		checkIndexedReadyRefusal(t, f, true, func() {
			facts.Grants = nil
			if err := mutable.Replace(facts); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("off-ledger policy generation", func(t *testing.T) {
		f := openFixture(t, "sqlite", 8, false)
		ns := f.public.Namespace
		var generation uint64
		var err error
		f.public, err = authzrpc.New(t.Context(), authzrpc.Config{
			Store: f.store, Lease: f.lease, Namespace: ns,
			Facts:    authzrpc.StaticFacts{Facts: authzfixed.Facts{Namespace: ns}},
			Provider: f.credentials, Workflow: f.stockWorkflow(t),
			Ontology: service.NewOntology(f.snap.Effective), HistoricalOntology: service.StaticOntologySource(f.source.Ref),
			ReadPolicyGeneration: func(context.Context) (uint64, error) { return generation, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		checkIndexedReadyRefusal(t, f, true, func() { generation++ })
	})
	t.Run("checkpoint generation", func(t *testing.T) {
		f := openFixture(t, "sqlite", 8, false)
		checkpoints, err := driver.RequireWorkflowCheckpointStore(f.store, f.lease)
		if err != nil {
			t.Fatal(err)
		}
		const key = driver.SourcePlaneWorkflowNamespaceV1
		before, err := checkpoints.LoadCheckpoint(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		meta := storeMeta(t, f.store)
		head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
		checkIndexedReadyRefusal(t, f, false, func() {
			payload := before.Payload
			if before.Generation == 0 {
				payload = []byte(`{"values":{}}`)
			}
			after, err := checkpoints.SaveCheckpointAtHead(t.Context(), f.lease, key, before.Generation, payload, head)
			if err != nil || after.Generation != before.Generation+1 {
				t.Fatalf("checkpoint publication: generation=%d, err=%v", after.Generation, err)
			}
		})
		if err := head.Check(storeMeta(t, f.store)); err != nil {
			t.Fatalf("checkpoint publication changed graph head: %v", err)
		}
	})
}

func checkIndexedReadyRefusal(t *testing.T, f *fixture, grouped bool, replace func()) {
	t.Helper()
	page, _, code := f.publicReady(t, "one", false, "dense", 3, "", grouped)
	if code != "" || grouped && page.Count == 0 || !grouped && len(page.Items) == 0 {
		t.Fatalf("baseline Ready: %+v, code=%q", page, code)
	}
	calls := 0
	f.observePlan = func(driver.ScopeReadyPlan) {
		calls++
		replace()
	}
	page, _, code = f.publicReady(t, "one", false, "dense", 3, "", grouped)
	if calls != 1 || code != "authz_unavailable" || len(page.Items) != 0 || page.Count != 0 || len(page.Groups) != 0 || page.NextCursor != "" {
		t.Fatalf("Ready after authority change: %+v, code=%q, SQL plans=%d", page, code, calls)
	}
}

type readyFenceStore struct {
	driver.Store
	driver.CheckpointGenerationObserver
	closeAt    int
	reads      int
	afterClose func() error
	floor      model.Revision
}

func (s *readyFenceStore) CurrentCheckpointGenerations(ctx context.Context) (driver.Meta, map[string]uint64, error) {
	meta, inventory, err := s.CheckpointGenerationObserver.CurrentCheckpointGenerations(ctx)
	if s.floor != "" {
		meta.HistoryFloor = s.floor
	}
	return meta, inventory, err
}

func (s *readyFenceStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	r, err := s.Store.Read(ctx, view)
	if err != nil || s.afterClose == nil {
		return r, err
	}
	s.reads++
	if s.reads != s.closeAt {
		return r, nil
	}
	hook := s.afterClose
	s.afterClose = nil
	return &readyFenceReader{
		Reader: r, EdgePropertyIndexReader: r.(driver.EdgePropertyIndexReader),
		EdgePropertyDefinitionReader: r.(driver.EdgePropertyDefinitionReader),
		ScopeReadyReader:             r.(driver.ScopeReadyReader), afterClose: hook,
	}, nil
}

type readyFenceReader struct {
	driver.Reader
	driver.EdgePropertyIndexReader
	driver.EdgePropertyDefinitionReader
	driver.ScopeReadyReader
	afterClose func() error
}

func (r *readyFenceReader) Close() error {
	if err := r.Reader.Close(); err != nil {
		return err
	}
	if hook := r.afterClose; hook != nil {
		r.afterClose = nil
		return hook()
	}
	return nil
}

type readyFenceLease struct {
	driver.ActiveLease
	lost chan struct{}
}

func (l readyFenceLease) Lost() <-chan struct{} { return l.lost }

func newIndexedReadyGuard(t *testing.T, f *fixture, store driver.Store, lease driver.ActiveLease, checkerGeneration, domainGeneration coreevents.ReadPolicyGeneration) *authzrpc.GuardedService {
	t.Helper()
	ctx := t.Context()
	runtime := service.NewOntology(f.snap.Effective)
	ns := f.public.Namespace
	checker, err := authzrpc.NewChecker(ctx, store, lease, runtime, authzrpc.AuthorityConfig{
		Facts:     authzrpc.StaticFacts{Facts: authzfixed.Facts{Namespace: ns}},
		Namespace: ns, ReadPolicyGeneration: checkerGeneration,
	})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := service.BindNodeIdentity(ctx, store, ns.Incarnation)
	if err != nil {
		t.Fatal(err)
	}
	_, bind := identity.Options(nil)
	domain := service.New(store, lease, pipeline.New(store, lease), bind, service.WithOntology(runtime),
		service.WithHistoricalOntology(service.StaticOntologySource(f.source.Ref)), service.WithReadPolicyGeneration(domainGeneration))
	return checker.GuardService(domain)
}

func TestIndexedReadyClosesContentBeforeReturning(t *testing.T) {
	f := openFixture(t, "sqlite", 8, false)
	store := &readyFenceStore{Store: f.store, CheckpointGenerationObserver: f.store.(driver.CheckpointGenerationObserver)}
	guarded := newIndexedReadyGuard(t, f, store, f.lease, nil, nil)
	req := service.ReadyRequest{Project: "one-leaf", Scope: &service.ScopeSelector{Type: "collection", ID: "one-leaf"}}
	closeFailure := errors.New("content reader close failed")
	for _, mode := range []string{"page", "grouped", "denied"} {
		t.Run(mode, func(t *testing.T) {
			store.reads, store.closeAt = 0, 1
			store.afterClose = func() error { return closeFailure }
			var err error
			if mode == "grouped" {
				count, readErr := guarded.ReadyCount(t.Context(), actor, req)
				err = readErr
				if count.Count != 0 || !count.AsOf.Revision.IsZero() {
					t.Fatalf("close failure disclosed count: %+v", count)
				}
			} else {
				by := actor
				if mode == "denied" {
					by.Caveats = map[string]any{"refs": []model.Ref{}}
				}
				page, readErr := guarded.Ready(t.Context(), by, req)
				err = readErr
				if len(page.Items) != 0 || !page.AsOf.Revision.IsZero() {
					t.Fatalf("close failure disclosed page: %+v", page)
				}
			}
			if !errors.Is(err, closeFailure) || store.reads != 1 || store.afterClose != nil {
				t.Fatalf("close result = %v, reads before hook = %d", err, store.reads)
			}
		})
	}
}

func TestIndexedReadyFencesAuthorityAfterReaderClose(t *testing.T) {
	f := openFixture(t, "sqlite", 8, false)
	req := service.ReadyRequest{Project: "one-leaf", Scope: &service.ScopeSelector{Type: "collection", ID: "one-leaf"}, GroupByType: true}
	for _, mode := range []string{"checker generation", "domain generation", "history floor", "lease lost", "lease lost during generation", "checkpoint"} {
		t.Run(mode, func(t *testing.T) {
			store := &readyFenceStore{Store: f.store, CheckpointGenerationObserver: f.store.(driver.CheckpointGenerationObserver)}
			lease := readyFenceLease{ActiveLease: f.lease, lost: make(chan struct{})}
			var generation uint64
			var generationCalls int
			var loseLeaseDuringGeneration bool
			var checkerSource, domainSource coreevents.ReadPolicyGeneration
			source := func(context.Context) (uint64, error) {
				generationCalls++
				if loseLeaseDuringGeneration && generationCalls == 2 {
					close(lease.lost)
				}
				return generation, nil
			}
			if mode == "checker generation" || mode == "lease lost during generation" {
				checkerSource = source
			}
			if mode == "domain generation" {
				domainSource = source
			}
			guarded := newIndexedReadyGuard(t, f, store, lease, checkerSource, domainSource)
			if count, err := guarded.ReadyCount(t.Context(), actor, req); err != nil || count.Count == 0 {
				t.Fatalf("baseline count: %+v, %v", count, err)
			}
			want := model.ErrorCode("authz_unavailable")
			if mode == "lease lost" || mode == "lease lost during generation" {
				want = "busy"
			}
			generationCalls = 0
			loseLeaseDuringGeneration = mode == "lease lost during generation"
			store.reads, store.closeAt = 0, 2
			store.afterClose = func() error {
				switch mode {
				case "checker generation", "domain generation":
					generation++
				case "history floor":
					store.floor = f.snap.MigrationRevision()
				case "lease lost":
					close(lease.lost)
				case "checkpoint":
					cp, err := driver.RequireWorkflowCheckpointStore(f.store, f.lease)
					if err != nil {
						return err
					}
					const key = driver.SourcePlaneWorkflowNamespaceV1
					before, err := cp.LoadCheckpoint(t.Context(), key)
					if err != nil {
						return err
					}
					if before.Generation == 0 {
						before.Payload = []byte(`{"values":{}}`)
					}
					meta := storeMeta(t, f.store)
					head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
					after, err := cp.SaveCheckpointAtHead(t.Context(), f.lease, key, before.Generation, before.Payload, head)
					if err != nil || after.Generation != before.Generation+1 || head.Check(storeMeta(t, f.store)) != nil {
						t.Errorf("checkpoint-only write: generation=%d err=%v", after.Generation, err)
						return errors.New("expected a checkpoint-only publication")
					}
				}
				return nil
			}
			count, err := guarded.ReadyCount(t.Context(), actor, req)
			if loseLeaseDuringGeneration && generationCalls != 2 {
				t.Fatalf("expected final generation callback, got %d calls", generationCalls)
			}
			var typed *model.Error
			if store.reads != 2 || store.afterClose != nil || count.Count != 0 || !count.AsOf.Revision.IsZero() ||
				!errors.As(err, &typed) || typed.Data.Code != want {
				t.Fatalf("post-close %s: count=%+v err=%v reads=%d", mode, count, err, store.reads)
			}
		})
	}
}

func TestSparseReadyContinuationRefusesArchivedScope(t *testing.T) {
	const size = 4
	f := openScopeStoreWithOptions(t, "sqlite", size, false, true, scopeFixtureOptions{allAgree: true, afterSeed: func(f *fixture) {
		f.grantIDs["sparse"] = f.grantIDs["dense"]
	}})
	page, _, code := f.publicReady(t, "one", false, "sparse", 1, "", false)
	if code != "" || len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("issue sparse cursor: %+v code=%q", page, code)
	}
	changes := []conformance.FixtureChange{editReadyScope(t, f, "one-leaf", "todo", true)}
	for i := range size {
		changes = append(changes, conformance.FixtureChange{Ref: edgeRef(idFor("one", i), "one-leaf"), Kind: "edge", Op: model.OpDelete})
	}
	commitReadyScopeEdits(t, f, changes)
	f.publish(t, nil, lockedCheck{})
	next, _, code := f.publicReady(t, "one", false, "sparse", 1, page.NextCursor, false)
	if code != "cursor_invalid" || len(next.Items) != 0 {
		t.Fatalf("retired sparse continuation: %+v code=%q", next, code)
	}
	for _, scope := range []string{"one", "missing"} {
		for _, grouped := range []bool{false, true} {
			page, _, code := f.publicReady(t, scope, false, "sparse", 1, "", grouped)
			if code != "" || len(page.Items) != 0 || page.Count != 0 || page.NextCursor != "" {
				t.Fatalf("fresh %s scope grouped=%t: %+v code=%q", scope, grouped, page, code)
			}
		}
	}
}

func TestIndexedReadyDeepScopeTargetBudget(t *testing.T) {
	const size = 128
	f := openScopeStoreWithOptions(t, "sqlite", size, true, true, scopeFixtureOptions{allAgree: true, equivalentOverlay: true, afterSeed: func(f *fixture) {
		f.grantIDs["sparse"] = f.grantIDs["dense"]
		head, err := storeMeta(t, f.store).Head.Uint64()
		if err != nil {
			t.Fatal(err)
		}
		rev, now := model.Natural64(head+1), time.Now().UTC()
		child := "one-root"
		var changes []conformance.FixtureChange
		for i := 1; i <= 4; i++ {
			parent := fmt.Sprintf("ancestor-%d", i)
			doc := recordimage.Document{ID: parent, Name: parent, Type: "collection", Revision: rev,
				CreatedAt: &now, UpdatedAt: &now, CreatedBy: &actor, Fields: map[string]any{"status": "todo", "priority": 0, "template": false}}
			body, err := doc.Body()
			if err != nil {
				t.Fatal(err)
			}
			edge := recordimage.Edge{Kind: kind, Relation: relation, Source: recordimage.NodeRef{ID: child, Type: "collection"},
				Target: recordimage.NodeRef{ID: parent, Type: "collection"}, Revision: head + 1, Properties: model.LinkProperties{"enrolled": []byte("true")}}
			changes = append(changes, conformance.FixtureChange{Ref: ref(parent), Kind: "bead", Op: model.OpCreate, Body: body},
				conformance.FixtureChange{Ref: edgeRef(child, parent), Kind: "edge", Op: model.OpCreate, Body: asJSON(t, edge)})
			child = parent
		}
		if _, err := f.seedMigratedBatch(t, changes, rev); err != nil {
			t.Fatal(err)
		}
	}})
	if f.snap.EffectiveOverlay("ops") != "ops" {
		t.Fatal("expected configured ops overlay")
	}
	for _, visibility := range []string{"dense", "sparse"} {
		page, payloads, code := f.publicReady(t, "one", true, visibility, 50, "", false)
		if code != "" || len(page.Items) != 50 || page.NextCursor == "" || payloads > 60 {
			t.Fatalf("deep %s page count=%d code=%q payloads=%d", visibility, len(page.Items), code, payloads)
		}
		next, payloads, code := f.publicReady(t, "one", true, visibility, 50, page.NextCursor, false)
		want := size - (size+10)/11
		if code != "" || len(next.Items) != 50 || next.NextCursor == "" || payloads > 60 {
			t.Fatalf("deep %s continuation count=%d code=%q payloads=%d", visibility, len(next.Items), code, payloads)
		}
		count, payloads, code := f.publicReady(t, "one", true, visibility, 50, "", true)
		if code != "" || count.Count != want || payloads > 10 {
			t.Fatalf("deep %s grouped count=%d code=%q payloads=%d", visibility, count.Count, code, payloads)
		}
	}
	// A normal commit that changes ancestor activity must stop extending the
	// existing coverage interval, even though the selected node is untouched.
	change := editReadyScope(t, f, "ancestor-4", "done", false)
	commitReadyScopeEdits(t, f, []conformance.FixtureChange{change})
	r, err := f.store.Read(t.Context(), driver.View{Incarnation: storeMeta(t, f.store).Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.(driver.EdgePropertyIndexReader).EdgePropertyCoverage(t.Context(), f.snap.Digest())
	if closeErr := r.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("stale relation coverage accepted: %v", err)
	}
}

func editReadyScope(t *testing.T, f *fixture, id, status string, archived bool) conformance.FixtureChange {
	t.Helper()
	row := f.current(t, ref(id))
	var doc recordimage.Document
	if err := json.Unmarshal(row.Body, &doc); err != nil {
		t.Fatal(err)
	}
	if err := doc.ReadNodeCore(row.Body); err != nil {
		t.Fatal(err)
	}
	head, err := storeMeta(t, f.store).Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	doc.Revision, doc.Archived, doc.Fields["status"] = model.Natural64(head+1), archived, status
	body, err := doc.Body()
	if err != nil {
		t.Fatal(err)
	}
	return conformance.FixtureChange{Ref: row.Ref, Kind: "bead", Op: model.OpPatch, Body: body, Graph: &conformance.FixtureGraphSource{}}
}

func commitReadyScopeEdits(t *testing.T, f *fixture, changes []conformance.FixtureChange) {
	t.Helper()
	ctx := t.Context()
	sentinels := []driver.Sentinel{driver.SentinelGraphBlocking}
	keys := map[string]driver.LockKey{}
	add := func(key driver.LockKey) {
		id, err := driver.EncodeLockKey(key)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = key
	}
	for _, c := range changes {
		ref := c.Ref
		add(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
		if c.Kind == "bead" {
			bead, err := driver.NewBeadSentinel(c.Ref.ID)
			if err != nil {
				t.Fatal(err)
			}
			sentinels = append(sentinels, bead)
		}
	}
	for _, s := range sentinels {
		add(driver.LockKey{Kind: driver.LockSentinel, Sentinel: s})
	}
	header := driver.ChangesetHeader{Kind: model.ChangesetWrite, Incarnation: storeMeta(t, f.store).Incarnation, Time: time.Now().UTC(), Principal: actor}
	var locks driver.LockSet
	for _, id := range slices.Sorted(maps.Keys(keys)) {
		locks = append(locks, driver.LockRequest{Key: keys[id], Mode: driver.LockUpdate})
		header.LockKeys = append(header.LockKeys, keys[id])
	}
	tx, err := f.store.Write(ctx, f.lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	states, err := tx.Lock(ctx, locks)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	from := map[string]model.Revision{}
	for _, state := range states {
		if state.Key.Kind == driver.LockRecord && state.Key.Ref != nil {
			from[state.Key.Ref.ID] = state.Revision
		}
	}
	for _, c := range changes {
		switch c.Op {
		case model.OpDelete:
			if err := tx.Delete(ctx, c.Ref); err != nil {
				t.Fatal(err)
			}
		default:
			if err := pipeline.PutSourceRecord(ctx, tx, driver.Record{Ref: c.Ref, Kind: c.Kind, Body: c.Body}); err != nil {
				t.Fatal(err)
			}
		}
		header.Changes = append(header.Changes, model.ChangeRecord{Ref: c.Ref, Op: c.Op, FromRevision: from[c.Ref.ID], ChangedPaths: []string{"*"}})
	}
	if err := tx.BumpSentinels(ctx, sentinels); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx, header); err != nil {
		t.Fatal(err)
	}
}

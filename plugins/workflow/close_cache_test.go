package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/pluginapi"
)

type closeCacheState struct {
	value      persisted
	raw        []byte
	generation uint64
	reads      int
	head       driver.CoreSnapshotExpectation
	namespace  string
}

func (s *closeCacheState) Persistent() bool { return true }

func (s *closeCacheState) physicalExpectation() driver.CheckpointExpectation {
	key := s.namespace
	if key == "" {
		key = driver.SourcePlaneWorkflowNamespaceV1
	}
	return driver.CheckpointExpectation{StoreID: s.head.StoreID, Incarnation: s.head.Incarnation, Key: key, Expected: s.generation}
}

func (s *closeCacheState) ReadWorkflowRuntimeCheckpoint(ctx context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error) {
	s.reads++
	if err := ctx.Err(); err != nil {
		return nil, "", driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, err
	}
	payload, err := json.Marshal(s.value)
	if s.raw != nil {
		payload = append([]byte(nil), s.raw...)
	}
	return payload, pluginapi.Natural64(s.generation), s.head, s.physicalExpectation(), err
}

func (s *closeCacheState) ReadWorkflowRuntimeCheckpointMetadata(context.Context) (driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error) {
	return s.head, s.physicalExpectation(), nil
}

func (s *closeCacheState) Read(context.Context, string, any) (bool, pluginapi.Revision, error) {
	return false, pluginapi.Natural64(s.generation), nil
}
func (s *closeCacheState) Get(context.Context, string, any) (bool, error) { return false, nil }
func (s *closeCacheState) Put(context.Context, string, any, pluginapi.Revision) (pluginapi.Revision, error) {
	return pluginapi.Natural64(s.generation + 1), nil
}
func (s *closeCacheState) Delete(context.Context, string, pluginapi.Revision) error { return nil }
func (s *closeCacheState) Revision(context.Context, string) (pluginapi.Revision, error) {
	return pluginapi.Natural64(s.generation), nil
}
func (s *closeCacheState) List(context.Context, string, int) ([]pluginapi.DurableEntry, error) {
	return nil, nil
}

func TestOrdinaryCloseSnapshotWarmHitReadsMetadataOnly(t *testing.T) {
	ctx := context.Background()
	parent := model.RefByID("ordinary-parent", model.Natural64(0))
	state := &closeCacheState{
		value: persisted{Items: map[string]itemState{
			"workflow:item/child": {ID: "workflow:item/child", Project: "test", Status: "open", Parent: &parent},
		}},
		generation: 7,
		head:       driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(4)},
	}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	meta := model.WriteMeta{Project: "test"}
	head := state.head
	_, children, expectation, err := provider.OrdinaryCloseSnapshotAt(ctx, model.PrincipalRef{}, []string{parent.ID}, meta, head)
	if err != nil || !children[parent.ID] || expectation.Expected != state.generation || expectation.Key != driver.SourcePlaneWorkflowNamespaceV1 {
		t.Fatalf("cold close snapshot children=%v expectation=%+v error=%v", children, expectation, err)
	}
	if state.reads != 1 {
		t.Fatalf("cold snapshot reads=%d, want one payload decode", state.reads)
	}
	_, children, _, err = provider.OrdinaryCloseSnapshotAt(ctx, model.PrincipalRef{}, []string{parent.ID}, meta, head)
	if err != nil || !children[parent.ID] {
		t.Fatalf("warm close snapshot children=%v error=%v", children, err)
	}
	if state.reads != 1 {
		t.Fatalf("warm snapshot performed %d payload reads", state.reads)
	}

	state.generation++
	state.value.Items["workflow:item/child"] = itemState{ID: "workflow:item/child", Project: "test", Status: "closed", Parent: &parent}
	_, children, _, err = provider.OrdinaryCloseSnapshotAt(ctx, model.PrincipalRef{}, []string{parent.ID}, meta, head)
	if err != nil || children[parent.ID] {
		t.Fatalf("generation change reused stale projection children=%v error=%v", children, err)
	}
	if state.reads != 2 {
		t.Fatalf("generation change reads=%d, want a refreshed payload", state.reads)
	}
}

func TestOrdinaryCloseSnapshotCacheClearsOnRebind(t *testing.T) {
	state := &closeCacheState{generation: 1, head: driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)}, value: persisted{Items: map[string]itemState{}}}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil {
		t.Fatal(err)
	}
	provider.WithIdentity(Alias, "default", "rebound")
	state.head.Incarnation = "restored-incarnation"
	if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil {
		t.Fatal(err)
	}
	if state.reads != 2 {
		t.Fatalf("rebind retained close projection, payload reads=%d", state.reads)
	}
}

func TestOrdinaryCloseSnapshotMalformedMissRefusesAndDoesNotCache(t *testing.T) {
	state := &closeCacheState{
		raw:        []byte(`{"runs":{},"items":{},"items":{},"receipts":{}}`),
		generation: 1,
		head:       driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
	}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err == nil {
			t.Fatal("malformed authoritative checkpoint was accepted")
		}
	}
	if state.reads != 2 {
		t.Fatalf("malformed image was cached after refusal, reads=%d", state.reads)
	}
}

func TestOrdinaryCloseSnapshotBoundedProjectionFallsBack(t *testing.T) {
	items := make(map[string]itemState, closeCacheItems+1)
	for i := 0; i <= closeCacheItems; i++ {
		id := fmt.Sprintf("workflow:item/%d", i)
		items[id] = itemState{ID: id, Project: "test", Status: "open"}
	}
	state := &closeCacheState{value: persisted{Items: items}, generation: 1, head: driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)}}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil {
			t.Fatal(err)
		}
	}
	if state.reads != 2 {
		t.Fatalf("oversized projection was cached, reads=%d", state.reads)
	}
}

func TestOrdinaryCloseSnapshotGenerationFenceRefusesBeforeDecode(t *testing.T) {
	state := &closeCacheState{generation: 1, head: driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)}, value: persisted{Items: map[string]itemState{}}}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	wrong := state.head
	wrong.Head = model.Natural64(2)
	if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, wrong); err == nil {
		t.Fatal("stale core head was accepted")
	}
	if state.reads != 0 {
		t.Fatalf("head conflict decoded payload, reads=%d", state.reads)
	}
}

func TestOrdinaryCloseSnapshotRefusesLogicalKeyAsNamespace(t *testing.T) {
	state := &closeCacheState{namespace: stateKey, generation: 1, head: driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)}}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = provider.OrdinaryCloseSnapshotAt(t.Context(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head)
	if !errors.Is(err, driver.ErrCheckpointConflict) || state.reads != 0 {
		t.Fatalf("logical key admitted as physical checkpoint: reads=%d err=%v", state.reads, err)
	}
}

func TestOrdinaryCloseSnapshotEvictsOldestInsertedGeneration(t *testing.T) {
	state := &closeCacheState{generation: 1, head: driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)}, value: persisted{Items: map[string]itemState{}}}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	for generation := uint64(1); generation <= closeCacheEntries+1; generation++ {
		state.generation = generation
		if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil {
			t.Fatal(err)
		}
	}
	state.generation = 2
	if _, _, _, err := provider.OrdinaryCloseSnapshotAt(t.Context(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil || state.reads != closeCacheEntries+1 {
		t.Fatalf("second generation was not retained: reads=%d err=%v", state.reads, err)
	}
	state.generation = 1
	if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil {
		t.Fatal(err)
	}
	if state.reads != closeCacheEntries+2 {
		t.Fatalf("evicted generation reused cached projection, reads=%d", state.reads)
	}
}

func TestOrdinaryCloseSnapshotShutdownClearsProjection(t *testing.T) {
	state := &closeCacheState{generation: 1, head: driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)}, value: persisted{Items: map[string]itemState{}}}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil {
		t.Fatal(err)
	}
	provider.Shutdown()
	if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil {
		t.Fatal(err)
	}
	if state.reads != 2 {
		t.Fatalf("shutdown retained close projection, reads=%d", state.reads)
	}
}

type pinnedSourceCacheState struct {
	closeCacheState
	beforeMetadata func(context.Context) error
}

func (s *pinnedSourceCacheState) ReadSourceRuntimeCheckpoint(ctx context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error) {
	return s.ReadWorkflowRuntimeCheckpoint(ctx)
}

func (s *pinnedSourceCacheState) ReadSourceRuntimeCheckpointMetadata(ctx context.Context) (driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error) {
	if s.beforeMetadata != nil {
		if err := s.beforeMetadata(ctx); err != nil {
			return driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, err
		}
	}
	return s.ReadWorkflowRuntimeCheckpointMetadata(ctx)
}

func (s *pinnedSourceCacheState) PrepareCheckpoint(_ context.Context, key string, image any, expect pluginapi.Revision) (driver.CheckpointMutation, error) {
	if key != stateKey || expect != pluginapi.Natural64(s.generation) {
		return driver.CheckpointMutation{}, driver.ErrCheckpointConflict
	}
	raw, err := json.Marshal(image)
	return driver.CheckpointMutation{StoreID: s.head.StoreID, Incarnation: s.head.Incarnation, Key: s.physicalExpectation().Key, Expected: s.generation, Payload: raw}, err
}

func (s *pinnedSourceCacheState) StageCheckpoint(_ context.Context, key string, expect uint64, payload []byte) error {
	if key != s.physicalExpectation().Key || expect != s.generation {
		return driver.ErrCheckpointConflict
	}
	value, err := decodePinnedWorkflowState(payload)
	if err == nil {
		s.value = value
		s.generation++
	}
	return err
}

func sourceCacheFixture(t *testing.T) (*Provider, *pinnedSourceCacheState, model.PrincipalRef, model.Ref) {
	t.Helper()
	by := model.PrincipalRef{Kind: "user", ID: "actor"}
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		t.Fatal(err)
	}
	owner := ownerState{Project: "test", Principal: principal}
	ref := model.RefByID("workflow:item/cache-test", model.Natural64(0))
	run := "workflow:run/cache-test"
	host := &pinnedSourceCacheState{closeCacheState: closeCacheState{
		value: persisted{
			Items:    map[string]itemState{ref.ID: {ID: ref.ID, RunID: run, Owner: owner, Project: owner.Project, Status: "open"}},
			Runs:     map[string]runState{run: {ID: run, Owner: owner, Project: owner.Project, State: "active", ItemIDs: []string{ref.ID}}},
			Receipts: map[string]receiptState{"fixture": {RunID: run, ItemID: ref.ID}},
			Source: &sourceState{Schema: SourceStateSchema, Entities: []driver.SourcePlaneEntityV1{{
				Source: driver.SourceEntityKey{Project: owner.Project, ID: "legacy"},
				Route:  driver.SourcePlaneRouteV1{DurableTargetID: "ordinary-target"},
			}}},
		},
		generation: 1,
		head:       driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(4)},
	}}
	provider, err := New(host)
	if err != nil {
		t.Fatal(err)
	}
	provider.WithIdentity(Alias, "default", host.head.Incarnation)
	provider.source = &driver.SourcePlaneProviderCommitV1{Provider: driver.SourcePlaneProviderV1{Namespace: driver.SourcePlaneWorkflowNamespaceV1}}
	return provider, host, by, ref
}

func TestPinnedReadCacheSharesValidatedGeneration(t *testing.T) {
	ctx := t.Context()
	provider, host, by, ref := sourceCacheFixture(t)
	meta := model.WriteMeta{Project: "test"}
	for i := 0; i < 3; i++ {
		host.head.Head = model.Natural64(uint64(i + 4))
		pinned, err := provider.PinScopeReady(ctx)
		if err != nil || pinned.Head != host.head || pinned.Namespace.Expected != 1 {
			t.Fatalf("pin %d: %v, %v", i, pinned, err)
		}
		lookup, err := provider.ReadActiveItemLookupAt(ctx, host.head)
		if err != nil {
			t.Fatal(err)
		}
		if err := lookup(ctx, by, ref, meta); err != nil {
			t.Fatal(err)
		}
		prepared, err := provider.PrepareSourceOperations(ctx, func(staged *Provider) error {
			_, namespace, err := staged.OrdinaryBlockerSnapshot(ctx, by, nil, meta)
			if err != nil || namespace != host.physicalExpectation() {
				t.Fatalf("staged fence: %+v, %v", namespace, err)
			}
			if image := staged.state.(*stagedState).observed; image == nil || image.Source != nil {
				t.Fatal("staged projection retained source provenance")
			}
			return nil
		})
		head, present := prepared.CoreSnapshot()
		if err != nil || !prepared.Empty() || !present || head != host.head {
			t.Fatalf("ordinary preparation: head=%+v, present=%v, err=%v", head, present, err)
		}
	}
	if host.reads != 1 {
		t.Fatalf("unchanged generation payload reads=%d, want 1", host.reads)
	}
	host.generation++
	host.value.Items = map[string]itemState{}
	host.value.Runs = map[string]runState{}
	host.value.Receipts = map[string]receiptState{}
	pinned, err := provider.PinScopeReady(ctx)
	if err != nil || len(pinned.state.Items)+len(pinned.state.Runs)+len(pinned.state.Receipts) != 0 || host.reads != 2 {
		t.Fatalf("generation change kept stale runtime state: reads=%d err=%v", host.reads, err)
	}
	provider.Shutdown()
	if _, err := provider.PinScopeReady(ctx); err != nil || host.reads != 3 {
		t.Fatalf("shutdown did not release projection: reads=%d err=%v", host.reads, err)
	}
}

func TestPinnedSourcePreparationLoadsFullImageOnlyWhenNeeded(t *testing.T) {
	ctx := t.Context()
	provider, host, by, ref := sourceCacheFixture(t)
	if _, err := provider.PinScopeReady(ctx); err != nil {
		t.Fatal(err)
	}
	meta := model.WriteMeta{Project: "test"}
	if _, err := provider.PrepareSourceOperations(ctx, func(staged *Provider) error {
		resolved, found, err := staged.ResolveSourceRef(ctx, by, meta.Project, "legacy", meta)
		if err != nil || !found || resolved.ID != "ordinary-target" {
			t.Fatalf("lazy source route: %+v %v %v", resolved, found, err)
		}
		return nil
	}); err != nil || host.reads != 2 {
		t.Fatalf("legacy route full reads=%d err=%v", host.reads, err)
	}
	mutate := func(staged *Provider) error {
		value, revision, err := staged.readState(ctx)
		if err != nil {
			return err
		}
		item := value.Items[ref.ID]
		item.Status = "claimed"
		value.Items[ref.ID] = item
		return staged.save(ctx, value, revision)
	}
	_, err := provider.PrepareSourceOperations(ctx, func(staged *Provider) error {
		host.generation++
		return mutate(staged)
	})
	if !errors.Is(err, driver.ErrCheckpointConflict) || host.reads != 3 || host.value.Items[ref.ID].Status != "open" {
		t.Fatalf("lazy read failed to fence generation drift: reads=%d err=%v", host.reads, err)
	}
	if _, err := provider.PinScopeReady(ctx); err != nil {
		t.Fatal(err)
	}
	prepared, err := provider.PrepareSourceOperations(ctx, mutate)
	if err != nil || host.reads != 5 {
		t.Fatalf("stable generation mutation: reads=%d err=%v", host.reads, err)
	}
	mutation, err := prepared.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := mutation.Stage(ctx, host); err != nil {
		t.Fatal(err)
	}
	pinned, err := provider.PinScopeReady(ctx)
	if err != nil || pinned.state.Items[ref.ID].Status != "claimed" || host.value.Source == nil || host.reads != 6 {
		t.Fatalf("published mutation lost runtime data or source: reads=%d err=%v", host.reads, err)
	}
}

func TestPinnedMetadataReadsCanOverlap(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	provider, host, _, _ := sourceCacheFixture(t)
	if _, err := provider.PinScopeReady(ctx); err != nil {
		t.Fatal(err)
	}
	const readers = 30
	entered := make(chan struct{}, readers)
	release := make(chan struct{})
	host.beforeMetadata = func(ctx context.Context) error {
		entered <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	results := make(chan error, readers)
	for i := range readers {
		go func() {
			var err error
			if i%2 == 0 {
				_, err = provider.PinScopeReady(ctx)
			} else {
				_, err = provider.ReadActiveItemLookupAt(ctx, host.head)
			}
			results <- err
		}()
	}
	for range readers {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("provider serialized metadata reads")
		}
	}
	close(release)
	for range readers {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if host.reads != 1 {
		t.Fatalf("concurrent hits read %d full checkpoints, want 1", host.reads)
	}
}

func TestProviderReadMethodsReusePinnedImage(t *testing.T) {
	ctx := t.Context()
	provider, host, by, ref := sourceCacheFixture(t)
	ordinary := model.RefByID("ordinary-dependent", model.Natural64(0))
	ids := []string{ordinary.ID}
	item := host.value.Items[ref.ID]
	item.Inbound = []relationState{{From: ordinary.ID, To: ref, Kind: "blocks"}}
	item.Comments = []commentState{{
		Body: "detached principal",
		Principal: model.PrincipalRef{
			Kind: "agent", ID: "commenter",
			Sponsor: &model.PrincipalRef{Kind: "user", ID: "sponsor", Caveats: map[string]any{"scope": "original"}},
		},
	}}
	host.value.Items[ref.ID] = item
	meta := model.WriteMeta{Project: "test", Method: "bead.claimNext", IdempotencyKey: "read-probe"}
	if _, err := provider.storeReceipt(host.value, by, meta, claimNextRequest(meta.Project, nil, nil, meta), ClaimNextReceipt{}, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.PinScopeReady(ctx); err != nil {
		t.Fatal(err)
	}
	probes := []struct {
		name string
		read func(context.Context) (bool, error)
	}{
		{"Relations", func(ctx context.Context) (bool, error) {
			got, err := provider.Relations(ctx, by, ordinary, meta)
			return len(got) == 1 && got[0].To.ID == ref.ID, err
		}},
		{"OrdinaryBlocked", func(ctx context.Context) (bool, error) {
			got, err := provider.OrdinaryBlocked(ctx, by, ids, meta)
			return got[ordinary.ID], err
		}},
		{"Get", func(ctx context.Context) (bool, error) {
			got, err := provider.Get(ctx, by, ref, meta)
			return got.ID == ref.ID, err
		}},
		{"GetWithResolver", func(ctx context.Context) (bool, error) {
			got, err := provider.GetWithResolver(ctx, by, ref, meta, nil)
			return got.ID == ref.ID, err
		}},
		{"ActiveIDs", func(ctx context.Context) (bool, error) {
			got, err := provider.ActiveIDs(ctx)
			_, found := got[ref.ID]
			return found, err
		}},
		{"ActiveIDsFor", func(ctx context.Context) (bool, error) {
			got, err := provider.ActiveIDsFor(ctx, by, meta)
			_, found := got[ref.ID]
			return found, err
		}},
		{"ReadySnapshot", func(ctx context.Context) (bool, error) {
			got, err := provider.ReadySnapshot(ctx, by, meta.Project, nil, meta)
			return len(got.Items) == 1 && got.Items[0].ID == ref.ID, err
		}},
		{"ReadySnapshotWithResolverAndCore", func(ctx context.Context) (bool, error) {
			got, err := provider.ReadySnapshotWithResolverAndCore(ctx, by, meta.Project, nil, meta, true, ids, nil)
			return got.BlockedOrdinary[ordinary.ID], err
		}},
		{"OrdinaryParentSnapshot", func(ctx context.Context) (bool, error) {
			got, expectation, err := provider.OrdinaryParentSnapshot(ctx, by, ids, meta, nil)
			return got[ordinary.ID].Blocked && expectation == host.physicalExpectation(), err
		}},
		{"ReplayClaimNextReceipt", func(ctx context.Context) (bool, error) {
			_, found, err := provider.ReplayClaimNextReceipt(ctx, by, meta.Project, nil, meta)
			return found, err
		}},
	}
	// Gate metadata calls so a serialized reader cannot pass this check.
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	entered := make(chan struct{}, len(probes))
	release := make(chan struct{})
	host.beforeMetadata = func(ctx context.Context) error {
		entered <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	results := make(chan error, len(probes))
	for _, probe := range probes {
		go func() {
			match, err := probe.read(readCtx)
			if err != nil || !match {
				results <- fmt.Errorf("%s: matched=%v err=%v", probe.name, match, err)
				return
			}
			results <- nil
		}()
	}
	for range probes {
		select {
		case <-entered:
		case <-readCtx.Done():
			t.Fatal("provider read methods serialized their metadata reads")
		}
	}
	close(release)
	for range probes {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	host.beforeMetadata = nil
	if host.reads != 1 {
		t.Fatalf("warm methods performed %d full reads, want 1 total", host.reads)
	}

	first, err := provider.Get(ctx, by, ref, meta)
	if err != nil || len(first.Comments) != 1 || first.Comments[0].Principal.Sponsor == nil {
		t.Fatalf("missing workflow comment principal: %+v err=%v", first, err)
	}
	first.Comments[0].Principal.Sponsor.Caveats["scope"] = "changed"
	second, err := provider.Get(ctx, by, ref, meta)
	if err != nil || len(second.Comments) != 1 || second.Comments[0].Principal.Sponsor == nil ||
		second.Comments[0].Principal.Sponsor.Caveats["scope"] != "original" || host.reads != 1 {
		t.Fatalf("workflow comment view aliased cached principal: %+v reads=%d err=%v", second, host.reads, err)
	}

	host.generation++
	delete(host.value.Items, ref.ID)
	clear(host.value.Receipts)
	facts, expectation, err := provider.OrdinaryParentSnapshot(ctx, by, ids, meta, nil)
	if err != nil || facts[ordinary.ID].Blocked || expectation.Expected != host.generation || host.reads != 2 {
		t.Fatalf("generation change kept old projection: facts=%v expected=%+v reads=%d err=%v", facts, expectation, host.reads, err)
	}
	if _, found, err := provider.ReplayClaimNextReceipt(ctx, by, meta.Project, nil, meta); err != nil || found || host.reads != 2 {
		t.Fatalf("generation change kept old receipt: found=%v reads=%d err=%v", found, host.reads, err)
	}
	provider.Shutdown()
	if active, err := provider.ActiveIDs(ctx); err != nil || len(active) != 0 || host.reads != 3 {
		t.Fatalf("shutdown did not force refill: active=%v reads=%d err=%v", active, host.reads, err)
	}
}

type receiptCleanupState struct {
	*pinnedSourceCacheState
	writes int
}

func (s *receiptCleanupState) Read(ctx context.Context, _ string, dst any) (bool, pluginapi.Revision, error) {
	raw, rev, _, _, err := s.ReadSourceRuntimeCheckpoint(ctx)
	if err != nil {
		return false, "", err
	}
	err = json.Unmarshal(raw, dst)
	return err == nil, rev, err
}

func (s *receiptCleanupState) Put(ctx context.Context, key string, value any, expect pluginapi.Revision) (pluginapi.Revision, error) {
	if key != stateKey || expect != pluginapi.Natural64(s.generation) {
		return "", driver.ErrCheckpointConflict
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if err := s.StageCheckpoint(ctx, s.physicalExpectation().Key, s.generation, raw); err != nil {
		return "", err
	}
	s.writes++
	return pluginapi.Natural64(s.generation), nil
}

func TestMetadataBackedReadyCollectsExpiredReceipts(t *testing.T) {
	ctx := t.Context()
	provider, host, by, ref := sourceCacheFixture(t)
	host.value.Receipts["terminal"] = receiptState{Terminal: true, RunID: "workflow:run/retired", ExpiresAt: time.Unix(1, 0)}
	state := &receiptCleanupState{pinnedSourceCacheState: host}
	provider.state = state
	provider.WithClock(func() time.Time { return time.Unix(1, 0) })

	if _, err := provider.PinScopeReady(ctx); err != nil {
		t.Fatal(err)
	}
	meta := model.WriteMeta{Project: "test"}
	if _, _, err := provider.OrdinaryParentSnapshot(ctx, by, nil, meta, nil); err != nil {
		t.Fatal(err)
	}
	if ready, err := provider.ReadySnapshot(WithoutReceiptCleanup(ctx), by, meta.Project, nil, meta); err != nil || ready.Revision != "1" {
		t.Fatalf("read without receipt maintenance: revision=%s err=%v", ready.Revision, err)
	}
	if state.writes != 0 || host.reads != 1 || len(host.value.Receipts) != 2 {
		t.Fatalf("read-only probes collected receipts: writes=%d reads=%d receipts=%d", state.writes, host.reads, len(host.value.Receipts))
	}

	ready, err := provider.ReadySnapshot(ctx, by, meta.Project, nil, meta)
	if err != nil || ready.Revision != "2" || len(ready.Items) != 1 || ready.Items[0].ID != ref.ID || state.writes != 1 || host.reads != 2 {
		t.Fatalf("ready did not publish cleanup: revision=%s items=%v writes=%d reads=%d err=%v", ready.Revision, ready.Items, state.writes, host.reads, err)
	}
	if _, retained := host.value.Receipts["fixture"]; !retained || len(host.value.Receipts) != 1 ||
		len(host.value.Audit) != 1 || host.value.Audit[0].Event != "workflow.receipt.gc" {
		t.Fatalf("cleanup did not preserve the unfinished receipt: receipts=%v audit=%v", host.value.Receipts, host.value.Audit)
	}
	for range 2 {
		if _, err := provider.ReadySnapshot(ctx, by, meta.Project, nil, meta); err != nil {
			t.Fatal(err)
		}
	}
	if state.writes != 1 || host.reads != 3 {
		t.Fatalf("reads after cleanup did not reuse the new generation: writes=%d reads=%d", state.writes, host.reads)
	}
}

func TestMetadataBackedRuntimeReadsAcceptNullMapsWithoutRelaxingScopeReads(t *testing.T) {
	ctx := t.Context()
	state := &closeCacheState{
		raw:        []byte(`{"runs":null,"items":{},"receipts":{}}`),
		generation: 1,
		head:       driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(4)},
	}
	provider, err := New(state)
	if err != nil {
		t.Fatal(err)
	}
	by := model.PrincipalRef{Kind: "user", ID: "actor"}
	meta := model.WriteMeta{Project: "test"}
	item := model.RefByID("workflow:item/legacy", model.Natural64(0))
	ordinary := model.RefByID("ordinary-legacy", model.Natural64(0))
	var notFound *model.Error
	if _, err := provider.Get(ctx, by, item, meta); !errors.As(err, &notFound) || notFound.Data.Code != "not_found" {
		t.Fatalf("Get must treat the legacy empty image as empty: %v", err)
	}
	if ids, err := provider.ActiveIDs(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("ActiveIDs: %v %v", ids, err)
	}
	if ready, err := provider.ReadySnapshot(ctx, by, meta.Project, nil, meta); err != nil || len(ready.Items) != 0 || ready.Revision != "1" {
		t.Fatalf("ReadySnapshot: %+v %v", ready, err)
	}
	if relations, err := provider.Relations(ctx, by, ordinary, meta); err != nil || len(relations) != 0 {
		t.Fatalf("Relations: %v %v", relations, err)
	}
	if blocked, err := provider.OrdinaryBlocked(ctx, by, []string{ordinary.ID}, meta); err != nil || len(blocked) != 0 {
		t.Fatalf("OrdinaryBlocked: %v %v", blocked, err)
	}
	if state.reads != 1 {
		t.Fatalf("compatible runtime reads loaded %d payloads, want 1", state.reads)
	}
	var strictError *model.Error
	if _, err := provider.PinScopeReady(ctx); !errors.As(err, &strictError) || strictError.Data.Hint != "workflow image is incomplete" {
		t.Fatalf("strict scope read did not reject the incomplete image: %v", err)
	}
	if ids, err := provider.ActiveIDs(ctx); err != nil || len(ids) != 0 || state.reads != 2 {
		t.Fatalf("strict refusal evicted the compatible projection: ids=%v reads=%d err=%v", ids, state.reads, err)
	}
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		t.Fatal(err)
	}
	items := map[string]itemState{
		item.ID: {ID: item.ID, Project: meta.Project, Owner: ownerState{Principal: principal, Project: meta.Project}},
	}
	state.raw, err = json.Marshal(map[string]any{"runs": nil, "items": items, "receipts": map[string]receiptState{}})
	if err != nil {
		t.Fatal(err)
	}
	state.generation++
	for range 2 {
		if view, err := provider.Get(ctx, by, item, meta); err != nil || view.ID != item.ID {
			t.Fatalf("Get could not read an item with null runs: %+v %v", view, err)
		}
	}
	if state.reads != 3 {
		t.Fatalf("Get did not reuse its compatible projection: reads=%d", state.reads)
	}
}

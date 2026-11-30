package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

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

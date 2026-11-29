package workflow

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/pluginapi"
)

type closeCacheState struct {
	value      persisted
	generation uint64
	reads      int
	head       driver.CoreSnapshotExpectation
}

func (s *closeCacheState) Persistent() bool { return true }

func (s *closeCacheState) ReadWorkflowRuntimeCheckpoint(ctx context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error) {
	s.reads++
	if err := ctx.Err(); err != nil {
		return nil, "", driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, err
	}
	payload, err := json.Marshal(s.value)
	return payload, pluginapi.Natural64(s.generation), s.head, driver.CheckpointExpectation{StoreID: s.head.StoreID, Incarnation: s.head.Incarnation, Key: stateKey, Expected: s.generation}, err
}

func (s *closeCacheState) ReadWorkflowRuntimeCheckpointMetadata(context.Context) (driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error) {
	return s.head, driver.CheckpointExpectation{StoreID: s.head.StoreID, Incarnation: s.head.Incarnation, Key: stateKey, Expected: s.generation}, nil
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
	if err != nil || !children[parent.ID] || expectation.Expected != state.generation {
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
	if _, _, _, err := provider.OrdinaryCloseSnapshotAt(context.Background(), model.PrincipalRef{}, nil, model.WriteMeta{}, state.head); err != nil {
		t.Fatal(err)
	}
	if state.reads != 2 {
		t.Fatalf("rebind retained close projection, payload reads=%d", state.reads)
	}
}

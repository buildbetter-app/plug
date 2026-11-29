package pluginhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/pluginapi"
)

// NewWorkflowRuntimeState uses the selected driver's actual checkpoint lifetime.
// Process checkpoints support ordinary memory workflows without advertising
// persistence across a process restart. Legacy durable-only clients still refuse.
func NewWorkflowRuntimeState(store driver.WorkflowCheckpointStore, lease driver.ActiveLease) (pluginapi.DurableState, error) {
	if store == nil || lease == nil || store.WorkflowCheckpointLifetime().Validate() != nil {
		return nil, driver.ErrUnsupported
	}
	d := newDurableAccess(store, lease, "workflow", "default")
	d.workflow = store
	return d, nil
}

func (d *durableAccess) WorkflowCheckpointLifetime() driver.CheckpointLifetime {
	if d == nil || d.workflow == nil {
		return ""
	}
	return d.workflow.WorkflowCheckpointLifetime()
}

// ReadWorkflowRuntimeCheckpoint detaches active state and both publication
// expectations from one real graph/namespace snapshot. Source origin validation
// remains owned by the admitted-source adapter.
func (d *durableAccess) ReadWorkflowRuntimeCheckpoint(ctx context.Context) (logical json.RawMessage, revision pluginapi.Revision, head driver.CoreSnapshotExpectation, expectation driver.CheckpointExpectation, err error) {
	defer func() {
		if err != nil {
			logical, revision = nil, ""
			head, expectation = driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}
		}
	}()
	if d.source != nil {
		return d.ReadSourceRuntimeCheckpoint(ctx)
	}
	if err := d.available(ctx); err != nil {
		return nil, "", head, expectation, err
	}
	store := d.workflow
	if store == nil {
		return nil, "", head, expectation, driver.ErrUnsupported
	}
	metadata, ok := d.store.(interface {
		Meta(context.Context) (driver.Meta, error)
	})
	if !ok {
		return nil, "", head, expectation, driver.ErrUnsupported
	}
	meta, err := metadata.Meta(ctx)
	if err != nil {
		return nil, "", head, expectation, err
	}
	r, err := store.ReadSourcePlaneSnapshot(ctx, driver.View{Branch: model.Natural64(0), Incarnation: meta.Incarnation}, []string{d.key})
	if err != nil {
		return nil, "", head, expectation, err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	view := r.Snapshot()
	if view.At == nil || view.Incarnation != meta.Incarnation || !view.Branch.IsZero() {
		return nil, "", head, expectation, driver.ErrCheckpointConflict
	}
	head = driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: view.Incarnation, Head: *view.At}
	cp, err := r.SourcePlaneCheckpoint(d.key)
	if err != nil {
		return nil, "", head, expectation, err
	}
	if cp.Generation == 0 && len(cp.Payload) != 0 {
		return nil, "", head, expectation, fmt.Errorf("invalid workflow checkpoint payload at generation zero")
	}
	namespace := durableNamespace{Values: map[string]durableValue{}}
	if cp.Generation != 0 {
		decoder := json.NewDecoder(bytes.NewReader(cp.Payload))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&namespace); err != nil {
			return nil, "", head, expectation, err
		}
		if decoder.Decode(new(any)) != io.EOF || namespace.Origin != nil {
			return nil, "", head, expectation, driver.ErrUnsupported
		}
		for key, value := range namespace.Values {
			if driver.ValidateCheckpointKey(key) != nil || value.Revision == 0 && len(value.Value) != 0 {
				return nil, "", head, expectation, fmt.Errorf("invalid workflow namespace value")
			}
		}
	}
	value := namespace.Values[sourceStateKey]
	expectation = driver.CheckpointExpectation{StoreID: head.StoreID, Incarnation: head.Incarnation, Key: d.key, Expected: cp.Generation}
	return append(json.RawMessage(nil), value.Value...), pluginapi.Natural64(value.Revision), head, expectation, nil
}

// PrepareWorkflowItems binds the verified migration epoch (including absence)
// to the namespace CAS. The joined graph writer locks and checks this marker
// through publication.
func (d *durableAccess) PrepareWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string) (driver.CheckpointMutation, error) {
	m, _, err := d.prepareWorkflowItems(ctx, key, value, expect, ids)
	return m, err
}

// A standalone legacy save compares both the namespace generation and the
// observed graph head. Joined graph writes guard just the marker record.
func (d *durableAccess) prepareWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string) (driver.CheckpointMutation, driver.CoreSnapshotExpectation, error) {
	var head driver.CoreSnapshotExpectation
	var zero driver.CheckpointMutation
	if !strings.HasPrefix(d.key, "plugin/workflow/") || key != sourceStateKey {
		return zero, head, driver.ErrUnsupported
	}
	graph, ok := d.store.(driver.Store)
	if !ok || d.identities == nil {
		return d.prepareLegacyWorkflow(ctx, key, value, expect)
	}
	m, err := d.PrepareCheckpoint(ctx, key, value, expect)
	if err != nil {
		return zero, head, err
	}
	r, err := graph.Read(ctx, driver.View{Incarnation: m.Incarnation})
	if err != nil {
		return zero, head, err
	}
	defer r.Close()
	seal, err := d.identities.Epoch(ctx, r)
	if err != nil {
		return zero, head, err
	}
	v := r.Snapshot()
	if v.At == nil || v.Incarnation != m.Incarnation || !v.Branch.IsZero() {
		return zero, head, driver.ErrCheckpointConflict
	}
	m.AllocationMarker = &driver.RecordRevisionExpectation{ID: scopemigration.MarkerID, Revision: model.Natural64(0)}
	head = driver.CoreSnapshotExpectation{StoreID: m.StoreID, Incarnation: m.Incarnation, Head: *v.At}
	if seal != nil {
		if _, err := model.ProviderIDsDigest(ids); err != nil {
			return zero, head, fmt.Errorf("%w: %v", driver.ErrConflict, err)
		}
		m.AllocationMarker.Revision = model.Natural64(seal.Revision)
		m.ProviderIDs = append([]string(nil), ids...)
	}
	return m, head, nil
}
func (d *durableStateAccess) PrepareWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string) (driver.CheckpointMutation, error) {
	ctx, cancel, err := d.context(ctx, true)
	if err != nil {
		return driver.CheckpointMutation{}, err
	}
	defer cancel()
	return d.instance.durable.PrepareWorkflowItems(ctx, key, value, expect, ids)
}
func (d *durableStateAccess) PutWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string) (pluginapi.Revision, error) {
	ctx, cancel, err := d.context(ctx, true)
	if err != nil {
		return "", err
	}
	defer cancel()
	return d.instance.durable.PutWorkflowItems(ctx, key, value, expect, ids)
}

func (d *durableAccess) PutWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string) (pluginapi.Revision, error) {
	m, head, err := d.prepareWorkflowItems(ctx, key, value, expect, ids)
	if err != nil {
		return "", err
	}
	if len(m.ProviderIDs) == 0 {
		err = d.publishLegacyWorkflow(ctx, m, head)
	} else {
		err = d.publishWorkflowItems(ctx, m)
	}
	if err != nil {
		return "", err
	}
	n, _ := expect.Uint64()
	return pluginapi.Natural64(n + 1), nil
}

func (d *durableAccess) publishWorkflowItems(ctx context.Context, m driver.CheckpointMutation) error {
	graph := d.store.(driver.Store)
	tx, err := graph.Write(ctx, d.lease)
	if err != nil {
		return err
	}
	defer tx.Close()
	defer tx.Rollback(context.WithoutCancel(ctx))
	marker := m.AllocationMarker.LockKey()
	keys := driver.ProviderIdentityLocks(m.ProviderIDs, marker)
	locks := make(driver.LockSet, len(keys))
	markerIndex := -1
	for i, key := range keys {
		mode := driver.LockUpdate
		if key == marker {
			markerIndex = i
			mode = driver.LockShare
		}
		locks[i] = driver.LockRequest{Key: key, Mode: mode}
	}
	states, err := tx.Lock(ctx, locks)
	if err != nil {
		return err
	}
	if len(states) != len(locks) || markerIndex < 0 {
		return driver.ErrCheckpointConflict
	}
	if err := m.AllocationMarker.Check(states[markerIndex]); err != nil {
		return err
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return err
	}
	if tx.Snapshot().Incarnation != m.Incarnation {
		return driver.ErrCheckpointConflict
	}
	stage, ok := tx.(driver.CheckpointWriteTx)
	if !ok {
		return driver.ErrUnsupported
	}
	if err := stage.StageCheckpoint(ctx, m.Key, m.Expected, m.Payload); err != nil {
		return err
	}
	header := driver.ChangesetHeader{Incarnation: m.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "plugin", ID: "workflow"}, LockKeys: keys}
	a, err := driver.StageProviderIdentities(ctx, tx, m, head)
	if err != nil {
		return err
	}
	// The user-scoped receipt lives in the checkpoint. Retain only the issuing
	// provider in graph history, including when its private receipt expires.
	header.ProviderAllocation = a
	_, err = tx.Commit(ctx, header)
	return err
}

// A checkpoint-only adapter can establish absence at a joint namespace and
// graph snapshot. It cannot publish or authenticate marked graph allocations.
func (d *durableAccess) prepareLegacyWorkflow(ctx context.Context, key string, value any, expect pluginapi.Revision) (driver.CheckpointMutation, driver.CoreSnapshotExpectation, error) {
	var m driver.CheckpointMutation
	var head driver.CoreSnapshotExpectation
	if key != sourceStateKey || !strings.HasPrefix(d.key, "plugin/workflow/") {
		return m, head, driver.ErrUnsupported
	}
	if err := d.available(ctx); err != nil {
		return m, head, err
	}
	expected, err := expect.Uint64()
	if err != nil {
		return m, head, err
	}
	m.Key = d.key
	m.AllocationMarker = &driver.RecordRevisionExpectation{ID: scopemigration.MarkerID, Revision: model.Natural64(0)}
	head, cp, err := d.observeLegacyWorkflow(ctx, m)
	if err != nil {
		return m, head, err
	}
	namespace, err := decodeDurableNamespace(cp)
	if err != nil {
		return m, head, err
	}
	m.StoreID, m.Incarnation, m.Expected = head.StoreID, head.Incarnation, cp.Generation
	m.Payload, err = d.encodeCheckpointValue(key, value, expected, namespace)
	return m, head, err
}
func (d *durableAccess) observeLegacyWorkflow(ctx context.Context, m driver.CheckpointMutation) (driver.CoreSnapshotExpectation, driver.Checkpoint, error) {
	var zero driver.CoreSnapshotExpectation
	r, err := d.currentWorkflowSnapshot(ctx, m.Key)
	if err != nil {
		return zero, driver.Checkpoint{}, err
	}
	defer r.Close()
	v := r.Snapshot()
	if v.At == nil || v.Incarnation == "" || v.StoreID == "" || !v.Branch.IsZero() {
		return zero, driver.Checkpoint{}, driver.ErrUnsupported
	}
	if m.Incarnation != "" && (m.Incarnation != v.Incarnation || m.StoreID != v.StoreID) {
		return zero, driver.Checkpoint{}, driver.ErrCheckpointConflict
	}
	cp, err := r.SourcePlaneCheckpoint(m.Key)
	if err != nil {
		return zero, driver.Checkpoint{}, err
	}
	if m.Incarnation != "" && cp.Generation != m.Expected {
		return zero, driver.Checkpoint{}, driver.ErrCheckpointConflict
	}
	marker, err := r.Observe(ctx, []driver.LockKey{m.AllocationMarker.LockKey()})
	if err != nil {
		return zero, driver.Checkpoint{}, err
	}
	if len(marker) != 1 {
		return zero, driver.Checkpoint{}, driver.ErrUnsupported
	}
	if err := m.AllocationMarker.Check(marker[0]); err != nil {
		if m.Incarnation != "" {
			return zero, driver.Checkpoint{}, err
		}
		return zero, driver.Checkpoint{}, &model.Error{Data: model.ErrorData{Code: model.CodeUnsupported, Hint: "workflow identities require graph publication after migration"}}
	}
	return driver.CoreSnapshotExpectation{StoreID: v.StoreID, Incarnation: v.Incarnation, Head: *v.At}, cp, nil
}

// Some checkpoint-only adapters establish a snapshot with a guarded no-op.
// A concurrent commit can invalidate the observation before it is returned.
func (d *durableAccess) currentWorkflowSnapshot(ctx context.Context, key string) (driver.SourcePlaneSnapshot, error) {
	// Native instances obtain their durable facade directly from the host.
	// Its backing checkpoint store carries the same snapshot capability.
	store, ok := d.store.(driver.SourcePlaneSnapshotStore)
	if !ok {
		return nil, &model.Error{Data: model.ErrorData{Code: model.CodeUnsupported, Hint: "workflow identity issuance requires a graph or joint checkpoint observation"}}
	}
	for range 8 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := store.ReadSourcePlaneSnapshot(ctx, driver.View{}, []string{key})
		if _, uncertain := driver.Indeterminate(err); uncertain || !errors.Is(err, driver.ErrCheckpointConflict) {
			return r, err
		}
	}
	return nil, driver.ErrCheckpointConflict
}

// A graph-capable store can check the marker in a pinned reader even if its
// ordinary WriteTx provides no checkpoint staging or no-op commit methods.
// SaveCheckpointAtHead verifies this head and the original CAS together.
func (d *durableAccess) refreshLegacyWorkflowHead(ctx context.Context, m driver.CheckpointMutation) (driver.CoreSnapshotExpectation, error) {
	graph, ok := d.store.(driver.Store)
	if !ok {
		head, _, err := d.observeLegacyWorkflow(ctx, m)
		return head, err
	}
	var head driver.CoreSnapshotExpectation
	r, err := graph.Read(ctx, driver.View{Incarnation: m.Incarnation})
	if err != nil {
		return head, err
	}
	defer r.Close()
	v := r.Snapshot()
	if v.At == nil || !v.Branch.IsZero() || v.Incarnation != m.Incarnation {
		return head, driver.ErrCheckpointConflict
	}
	states, err := r.Observe(ctx, []driver.LockKey{m.AllocationMarker.LockKey()})
	if err != nil {
		return head, err
	}
	if len(states) != 1 {
		return head, driver.ErrCheckpointConflict
	}
	if err := m.AllocationMarker.Check(states[0]); err != nil {
		return head, err
	}
	cp, err := d.store.LoadCheckpoint(ctx, m.Key)
	if err != nil {
		return head, err
	}
	if cp.Generation != m.Expected {
		return head, driver.ErrCheckpointConflict
	}
	return driver.CoreSnapshotExpectation{StoreID: m.StoreID, Incarnation: m.Incarnation, Head: *v.At}, nil
}

func (d *durableAccess) publishLegacyWorkflow(ctx context.Context, m driver.CheckpointMutation, head driver.CoreSnapshotExpectation) error {
	guarded, ok := d.store.(driver.HeadGuardedCheckpointStore)
	if !ok {
		return driver.ErrUnsupported
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := guarded.SaveCheckpointAtHead(ctx, d.lease, m.Key, m.Expected, m.Payload, head)
		if _, uncertain := driver.Indeterminate(err); uncertain || !errors.Is(err, driver.ErrCheckpointConflict) {
			return err
		}
		next, err := d.refreshLegacyWorkflowHead(ctx, m)
		if err != nil {
			return err
		}
		if order, err := next.Head.Compare(head.Head); err != nil || order <= 0 {
			return driver.ErrCheckpointConflict
		}
		head = next
	}
}

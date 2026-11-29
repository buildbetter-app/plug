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
// to the actual namespace CAS. The coordinated writer checks this head before
// publishing a demotion; standalone invocation uses the same decision below.
func (d *durableAccess) PrepareWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string) (driver.CheckpointMutation, error) {
	var zero driver.CheckpointMutation
	if !strings.HasPrefix(d.key, "plugin/workflow/") || key != sourceStateKey {
		return zero, driver.ErrUnsupported
	}
	graph, ok := d.store.(driver.Store)
	if !ok || d.identities == nil {
		return zero, driver.ErrUnsupported
	}
	m, err := d.PrepareCheckpoint(ctx, key, value, expect)
	if err != nil {
		return zero, err
	}
	r, err := graph.Read(ctx, driver.View{Incarnation: m.Incarnation})
	if err != nil {
		return zero, err
	}
	defer r.Close()
	seal, err := d.identities.Epoch(ctx, r)
	if err != nil {
		return zero, err
	}
	m.AllocationHead = &driver.CoreSnapshotExpectation{StoreID: m.StoreID, Incarnation: m.Incarnation, Head: *r.Snapshot().At}
	if seal != nil {
		if _, err := model.ProviderIDsDigest(ids); err != nil {
			return zero, fmt.Errorf("%w: %v", driver.ErrConflict, err)
		}
		m.ProviderIDs = append([]string(nil), ids...)
	}
	return m, nil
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
	m, err := d.PrepareWorkflowItems(ctx, key, value, expect, ids)
	if err != nil {
		return "", err
	}
	if len(m.ProviderIDs) == 0 {
		guarded, ok := d.store.(driver.HeadGuardedCheckpointStore)
		if !ok {
			return "", driver.ErrUnsupported
		}
		_, err = guarded.SaveCheckpointAtHead(ctx, d.lease, m.Key, m.Expected, m.Payload, *m.AllocationHead)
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
	keys := driver.ProviderIdentityLocks(m.ProviderIDs)
	locks := make(driver.LockSet, len(keys))
	for i, key := range keys {
		locks[i] = driver.LockRequest{Key: key, Mode: driver.LockUpdate}
	}
	if _, err := tx.Lock(ctx, locks); err != nil {
		return err
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return err
	}
	if head != m.AllocationHead.Head || tx.Snapshot().Incarnation != m.Incarnation {
		return driver.ErrCheckpointConflict
	}
	stage, ok := tx.(driver.CheckpointWriteTx)
	if !ok {
		return driver.ErrUnsupported
	}
	if err := stage.StageCheckpoint(ctx, m.Key, m.Expected, m.Payload); err != nil {
		return err
	}
	a, err := driver.StageProviderIdentities(ctx, tx, m, head)
	if err != nil {
		return err
	}
	// The user-scoped receipt lives in the checkpoint. Retain only the issuing
	// provider in graph history, including when its private receipt expires.
	_, err = tx.Commit(ctx, driver.ChangesetHeader{Incarnation: m.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "plugin", ID: "workflow"}, ProviderAllocation: a, LockKeys: keys})
	return err
}

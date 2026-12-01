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
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/pluginapi"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// NewStockWorkflow binds the default provider to the selected store and
// lease. Stores without workflow checkpoints have no stock provider.
func NewStockWorkflow(store driver.Store, lease driver.ActiveLease, incarnation string) (*workflow.Provider, error) {
	checkpoints, err := driver.RequireWorkflowCheckpointStore(store, lease)
	if errors.Is(err, driver.ErrUnsupported) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state, err := NewWorkflowRuntimeState(checkpoints, lease)
	if err != nil {
		return nil, fmt.Errorf("initialize workflow checkpoint state: %w", err)
	}
	provider, err := workflow.New(state)
	if err != nil {
		return nil, fmt.Errorf("initialize workflow plugin: %w", err)
	}
	return provider.WithIdentity(workflow.Alias, "default", incarnation), nil
}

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

// CheckWorkflowNamespace authenticates the routing of the installed plugin.
// Scope readers already observe the namespace generation on their pinned
// graph transaction, so this check needs only the lease and store identity.
func (d *durableAccess) CheckWorkflowNamespace(ctx context.Context, leaseLost <-chan struct{}, storeID driver.StoreID, incarnation, namespace string) error {
	if d == nil || (d.workflow == nil && d.source == nil) || leaseLost == nil ||
		d.lease == nil || d.lease.Lost() != leaseLost || namespace != d.key {
		return driver.ErrUnsupported
	}
	if err := d.available(ctx); err != nil {
		return err
	}
	metadata, ok := d.store.(interface {
		Meta(context.Context) (driver.Meta, error)
	})
	if !ok {
		return driver.ErrUnsupported
	}
	meta, err := metadata.Meta(ctx)
	if err != nil {
		return err
	}
	if meta.StoreID != storeID || meta.Incarnation != incarnation {
		return driver.ErrUnsupported
	}
	return nil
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

func (d *durableAccess) WorkflowFieldPublication() bool      { return true }
func (d *durableStateAccess) WorkflowFieldPublication() bool { return true }

// ReadWorkflowRuntimeCheckpointMetadata pins the current core head and
// workflow namespace generation without reading the namespace payload. It is
// the read side of the ordinary-close warm path.
func (d *durableAccess) ReadWorkflowRuntimeCheckpointMetadata(ctx context.Context) (head driver.CoreSnapshotExpectation, expectation driver.CheckpointExpectation, err error) {
	if d.source != nil {
		return d.ReadSourceRuntimeCheckpointMetadata(ctx)
	}
	if err = d.available(ctx); err != nil {
		return head, expectation, err
	}
	store, ok := d.workflow.(driver.SourcePlaneMetadataSnapshotStore)
	metadata, metaOK := d.store.(interface {
		Meta(context.Context) (driver.Meta, error)
	})
	if !ok || !metaOK {
		return head, expectation, driver.ErrUnsupported
	}
	meta, err := metadata.Meta(ctx)
	if err != nil {
		return head, expectation, err
	}
	snapshot, err := store.ReadSourcePlaneSnapshotMetadata(ctx, driver.View{Branch: model.Natural64(0), Incarnation: meta.Incarnation}, []string{d.key})
	if err != nil {
		return head, expectation, err
	}
	defer func() { err = errors.Join(err, snapshot.Close()) }()
	view := snapshot.Snapshot()
	if view.At == nil || view.Incarnation != meta.Incarnation || !view.Branch.IsZero() {
		return head, expectation, driver.ErrCheckpointConflict
	}
	generationReader, ok := snapshot.(driver.SourcePlaneCheckpointGeneration)
	if !ok {
		return head, expectation, driver.ErrUnsupported
	}
	generation, err := generationReader.SourcePlaneCheckpointGeneration(d.key)
	if err != nil {
		return head, expectation, err
	}
	head = driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: view.Incarnation, Head: *view.At}
	expectation = driver.CheckpointExpectation{StoreID: head.StoreID, Incarnation: head.Incarnation, Key: d.key, Expected: generation}
	return head, expectation, nil
}

// PrepareWorkflowItems binds the verified migration epoch (including absence)
// to the namespace CAS. The joined graph writer locks and checks this marker
// through publication.
func (d *durableAccess) PrepareWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string, admission driver.WorkflowItemAdmission) (driver.CheckpointMutation, error) {
	m, _, err := d.prepareWorkflowItems(ctx, key, value, expect, ids, admission)
	return m, err
}

// Both membership admission and field ownership consume these authenticated
// definitions. The checkpoint is the physical namespace used for the final CAS.
type workflowPolicyObservation struct {
	checkpoint driver.Checkpoint
	head       driver.CoreSnapshotExpectation
	marker     driver.RecordRevisionExpectation
	source     driver.RecordRevisionExpectation
	effective  ontology.Effective
	fields     ontology.UnversionedFieldPolicy
}

type workflowItemAdmission struct {
	*workflowPolicyObservation
	host  *durableAccess
	count int
}

func (a *workflowPolicyObservation) Migrated() bool { return !a.marker.Revision.IsZero() }

// AdmitWorkflowItems checks the empty membership set of every new item before
// the first mint. The same observation validates its fields at publication.
func (d *durableAccess) AdmitWorkflowItems(ctx context.Context, types []string) (driver.WorkflowItemAdmission, error) {
	if len(types) == 0 {
		return nil, driver.ErrUnsupported
	}
	return d.workflowItemAdmission(ctx, types)
}

// An empty type list is reserved for pre-migration receipt cleanup. It
// observes the boundary without deciding whether a particular type can issue.
func (d *durableAccess) workflowItemAdmission(ctx context.Context, types []string) (*workflowItemAdmission, error) {
	if !strings.HasPrefix(d.key, "plugin/workflow/") {
		return nil, driver.ErrUnsupported
	}
	a, err := d.observeWorkflowPolicy(ctx, nil, len(types) != 0)
	if err != nil {
		return nil, err
	}
	if a.Migrated() {
		for _, typ := range types {
			if _, ok := a.effective.InitialStatus(typ); !ok {
				return nil, &model.Error{Data: model.ErrorData{Code: model.CodeUnsupported, Hint: "workflow item type requires an active ontology declaration"}}
			}
			if err := a.effective.CheckUnscopedCreation(typ); err != nil {
				return nil, err
			}
		}
	}
	return &workflowItemAdmission{workflowPolicyObservation: a, host: d, count: len(types)}, nil
}

// Edits have already read their physical checkpoint. Issuance captures it here
// before minting. In both cases a concurrent physical change fails the final CAS.
func (d *durableAccess) observeWorkflowPolicy(ctx context.Context, checkpoint *driver.Checkpoint, withDefinitions bool) (*workflowPolicyObservation, error) {
	if err := d.available(ctx); err != nil {
		return nil, err
	}
	a := &workflowPolicyObservation{marker: driver.RecordRevisionExpectation{ID: scopemigration.MarkerID, Revision: model.Natural64(0)}}
	graph, ok := d.store.(driver.Store)
	if !ok || d.identities == nil {
		head, cp, err := d.observeLegacyWorkflow(ctx, driver.CheckpointMutation{Key: d.key, AllocationMarker: &a.marker})
		if err != nil {
			return nil, err
		}
		if checkpoint != nil && checkpoint.Generation != cp.Generation {
			return nil, driver.ErrCheckpointConflict
		}
		a.head, a.checkpoint = head, cp
		return a, nil
	}
	meta, err := graph.Meta(ctx)
	if err != nil {
		return nil, err
	}
	// The per-key revision can stay unchanged across an outer checkpoint
	// publication. Preserve the physical generation and its exact namespace
	// while checking the graph, then use this same image for the final CAS.
	if checkpoint == nil {
		a.checkpoint, err = d.store.LoadCheckpoint(ctx, d.key)
		if err != nil {
			return nil, err
		}
	} else {
		a.checkpoint = *checkpoint
	}
	r, err := graph.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return nil, err
	}
	defer r.Close()
	v := r.Snapshot()
	if v.At == nil || !v.Branch.IsZero() || v.Incarnation != meta.Incarnation {
		return nil, driver.ErrCheckpointConflict
	}
	a.head = driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: *v.At}
	epoch, err := d.identities.Epoch(ctx, r)
	if err != nil {
		return nil, err
	}
	if epoch == nil {
		return a, nil
	}
	a.marker.Revision = model.Natural64(epoch.Revision)
	if !withDefinitions {
		return a, nil
	}
	ref := model.RefByID(epoch.Pins.SourceOntologyID, model.Natural64(0))
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil {
		return nil, err
	}
	unsupported := &model.Error{Data: model.ErrorData{Code: model.CodeUnsupported, Hint: "workflow policy requires the installed ontology"}}
	if len(rows) != 1 || rows[0].Kind != "ontology" || !rows[0].Ref.IsID() || rows[0].Ref.ID != ref.ID || !rows[0].Ref.Branch.IsZero() {
		return nil, unsupported
	}
	row := rows[0]
	source, err := ontology.DecodeSource(row.Body)
	if err != nil || source.CoverageRevision == nil || *source.CoverageRevision != row.Revision {
		return nil, unsupported
	}
	catalog, issues := source.Candidate(row.Revision)
	if len(issues) != 0 || catalog.MigrationRevision() != a.marker.Revision {
		return nil, unsupported
	}
	// No membership or mutable provider data is inferred. Authenticate the
	// installed definitions even after an unrelated checkpoint write.
	if err := scopecoverage.VerifyFieldDefinitions(ctx, r, meta.StoreID, row, catalog); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, unsupported
	}
	a.effective = catalog.Effective("")
	a.fields = catalog.UnversionedFieldPolicy()
	a.source = driver.RecordRevisionExpectation{ID: ref.ID, Revision: row.Revision}
	return a, nil
}

// A receipt-only cleanup can return the same key revision after cutover.
func (d *durableAccess) putLegacyReceiptCleanup(ctx context.Context, key string, value any, expect pluginapi.Revision) (pluginapi.Revision, error) {
	a, err := d.workflowItemAdmission(ctx, nil)
	if errors.Is(err, errWorkflowMarkerPresent) {
		return expect, nil
	}
	if err != nil {
		return "", err
	}
	if a.Migrated() {
		return expect, nil
	}
	return d.PutWorkflowItems(ctx, key, value, expect, nil, a)
}

// Field changes are detached process data supplied by the trusted provider,
// including in a staged write. Receipts, comments and status-only writes can
// publish without loading the policy when they carry no field changes.
func workflowFieldChanges(value any) []ontology.UnversionedFieldChange {
	image, ok := value.(interface {
		WorkflowFieldChanges() []ontology.UnversionedFieldChange
	})
	if !ok {
		return nil
	}
	return image.WorkflowFieldChanges()
}

func (a *workflowPolicyObservation) bind(m *driver.CheckpointMutation, changes []ontology.UnversionedFieldChange) error {
	if m.Expected != a.checkpoint.Generation || m.Key == "" || (m.Incarnation != "" && (m.StoreID != a.head.StoreID || m.Incarnation != a.head.Incarnation)) {
		return driver.ErrCheckpointConflict
	}
	m.StoreID, m.Incarnation = a.head.StoreID, a.head.Incarnation
	marker := a.marker
	m.AllocationMarker = &marker
	if a.Migrated() {
		for _, change := range changes {
			if err := a.fields.CheckChange(change); err != nil {
				return &model.Error{Data: model.ErrorData{Code: model.CodeUnsupported, Hint: err.Error()}}
			}
		}
		source := a.source
		m.AllocationOntology = &source
	}
	return nil
}

func (d *durableAccess) bindWorkflowFields(ctx context.Context, value any, checkpoint driver.Checkpoint, m *driver.CheckpointMutation) (*driver.CoreSnapshotExpectation, error) {
	changes := workflowFieldChanges(value)
	if len(changes) == 0 {
		return nil, nil
	}
	a, err := d.observeWorkflowPolicy(ctx, &checkpoint, true)
	if err != nil {
		return nil, err
	}
	if err := a.bind(m, changes); err != nil {
		return nil, err
	}
	return &a.head, nil
}

func (d *durableAccess) prepareWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string, admission driver.WorkflowItemAdmission) (driver.CheckpointMutation, driver.CoreSnapshotExpectation, error) {
	var zero driver.CheckpointMutation
	var head driver.CoreSnapshotExpectation
	a, ok := admission.(*workflowItemAdmission)
	if !ok || a == nil || a.host != d || a.count != len(ids) || key != sourceStateKey {
		return zero, head, driver.ErrUnsupported
	}
	head = a.head
	if err := d.available(ctx); err != nil {
		return zero, head, err
	}
	expected, err := expect.Uint64()
	if err != nil {
		return zero, head, err
	}
	namespace, err := decodeDurableNamespace(a.checkpoint)
	if err != nil {
		return zero, head, err
	}
	payload, err := d.encodeCheckpointValue(key, value, expected, namespace)
	if err != nil {
		return zero, head, err
	}
	m := driver.CheckpointMutation{Key: d.key, Expected: a.checkpoint.Generation, Payload: payload}
	if err := a.bind(&m, workflowFieldChanges(value)); err != nil {
		return zero, head, err
	}
	if a.Migrated() {
		if _, err := model.ProviderIDsDigest(ids); err != nil {
			return zero, head, fmt.Errorf("%w: %v", driver.ErrConflict, err)
		}
		m.ProviderIDs = append([]string(nil), ids...)
	}
	return m, head, nil
}
func (d *durableStateAccess) PrepareWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string, admission driver.WorkflowItemAdmission) (driver.CheckpointMutation, error) {
	ctx, cancel, err := d.context(ctx, true)
	if err != nil {
		return driver.CheckpointMutation{}, err
	}
	defer cancel()
	return d.instance.durable.PrepareWorkflowItems(ctx, key, value, expect, ids, admission)
}
func (d *durableStateAccess) PutWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string, admission driver.WorkflowItemAdmission) (pluginapi.Revision, error) {
	ctx, cancel, err := d.context(ctx, true)
	if err != nil {
		return "", err
	}
	defer cancel()
	return d.instance.durable.PutWorkflowItems(ctx, key, value, expect, ids, admission)
}

func (d *durableAccess) PutWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string, admission driver.WorkflowItemAdmission) (pluginapi.Revision, error) {
	m, head, err := d.prepareWorkflowItems(ctx, key, value, expect, ids, admission)
	if err != nil {
		return "", err
	}
	if len(m.ProviderIDs) == 0 {
		err = d.publishLegacyWorkflow(ctx, m, head)
	} else {
		err = scopemigration.PublishWorkflowCheckpoint(ctx, d.store.(driver.Store), d.lease, head, m, d.scopeAdmission, &head)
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
	if m.AllocationMarker == nil || m.AllocationOntology == nil {
		return driver.ErrCheckpointConflict
	}
	marker, source := m.AllocationMarker, m.AllocationOntology
	keys := driver.ProviderIdentityLocks(m.ProviderIDs, marker.LockKey(), source.LockKey())
	locks := make(driver.LockSet, len(keys))
	expected := map[string]*driver.RecordRevisionExpectation{marker.ID: marker, source.ID: source}
	for i, key := range keys {
		mode := driver.LockUpdate
		if key.Kind == driver.LockRecord && key.Ref != nil && expected[key.Ref.ID] != nil {
			mode = driver.LockShare
		}
		locks[i] = driver.LockRequest{Key: key, Mode: mode}
	}
	states, err := tx.Lock(ctx, locks)
	if err != nil {
		return err
	}
	if len(states) != len(locks) {
		return driver.ErrCheckpointConflict
	}
	for i, lock := range locks {
		if lock.Mode == driver.LockShare {
			if err := expected[lock.Key.Ref.ID].Check(states[i]); err != nil {
				return err
			}
		}
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return err
	}
	if tx.Snapshot().Incarnation != m.Incarnation {
		return driver.ErrCheckpointConflict
	}
	if err := driver.CheckWorkflowScopeFence(ctx, tx, head); err != nil {
		return err
	}
	stage, ok := tx.(driver.CheckpointWriteTx)
	if !ok {
		return driver.ErrUnsupported
	}
	if err := m.Stage(ctx, stage); err != nil {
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
	if err := driver.ValidateWorkflowScopeAuthority(ctx); err != nil {
		return err
	}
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

var errWorkflowMarkerPresent = &model.Error{Data: model.ErrorData{Code: model.CodeUnsupported, Hint: "workflow identities require graph publication after migration"}}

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
		return zero, driver.Checkpoint{}, errWorkflowMarkerPresent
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

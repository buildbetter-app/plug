package scopemigration

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// PublishWorkflowCheckpoint joins the provider CAS and its complete derived
// refresh under base. When no refresh applies, fallbackHead preserves an
// explicit caller fence on the checkpoint CAS.
func PublishWorkflowCheckpoint(ctx context.Context, store driver.Store, lease driver.ActiveLease, base driver.CoreSnapshotExpectation, mutation driver.CheckpointMutation, admission func(context.Context) (*workflow.ScopeSourceAdmission, error), fallbackHead *driver.CoreSnapshotExpectation) error {
	refresh, err := PrepareCoverageRefresh(ctx, store, base, nil, &mutation, admission)
	if err != nil {
		return err
	}
	if refresh == nil {
		if len(mutation.ProviderIDs) != 0 {
			return driver.ErrUnsupported
		}
		if mutation.CheckWorkflowReceipts {
			ctx = driver.WithWorkflowReceiptCheck(ctx)
		}
		if fallbackHead == nil {
			checkpoints, ok := store.(driver.CheckpointStore)
			if !ok {
				return driver.ErrUnsupported
			}
			_, err := checkpoints.SaveCheckpoint(ctx, lease, mutation.Key, mutation.Expected, mutation.Payload)
			return err
		}
		guarded, ok := store.(driver.HeadGuardedCheckpointStore)
		if !ok {
			return driver.ErrUnsupported
		}
		_, err := guarded.SaveCheckpointAtHead(ctx, lease, mutation.Key, mutation.Expected, mutation.Payload, *fallbackHead)
		return err
	}
	keys := refresh.Locks()
	expects := map[string]*driver.RecordRevisionExpectation{}
	for _, expect := range []*driver.RecordRevisionExpectation{mutation.AllocationMarker, mutation.AllocationOntology} {
		if expect != nil {
			expects[expect.ID] = expect
			keys = append(keys, expect.LockKey())
		}
	}
	keys = driver.ProviderIdentityLocks(mutation.ProviderIDs, keys...)
	locks := make(driver.LockSet, len(keys))
	for i, key := range keys {
		mode := driver.LockUpdate
		if key.Kind == driver.LockRecord && key.Ref != nil && expects[key.Ref.ID] != nil {
			mode = driver.LockShare
		}
		locks[i] = driver.LockRequest{Key: key, Mode: mode}
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		return err
	}
	defer tx.Close()
	defer tx.Rollback(context.WithoutCancel(ctx))
	states, err := tx.Lock(ctx, locks)
	if err != nil {
		return err
	}
	if len(states) != len(locks) {
		return driver.ErrCheckpointConflict
	}
	for i, lock := range locks {
		if lock.Mode == driver.LockShare {
			if err := expects[lock.Key.Ref.ID].Check(states[i]); err != nil {
				return err
			}
		}
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return err
	}
	if head != base.Head || tx.Snapshot().Incarnation != base.Incarnation {
		return driver.ErrCheckpointConflict
	}
	stage, ok := tx.(driver.CheckpointWriteTx)
	if !ok {
		return driver.ErrUnsupported
	}
	if err := mutation.Stage(ctx, stage); err != nil {
		return err
	}
	allocation, err := driver.StageProviderIdentities(ctx, tx, mutation, head)
	if err != nil {
		return err
	}
	if err := refresh.Stage(ctx, tx); err != nil {
		return err
	}
	if err := tx.BumpSentinels(ctx, []driver.Sentinel{driver.SentinelOntology, driver.SentinelGraphBlocking}); err != nil {
		return err
	}
	_, err = tx.Commit(ctx, driver.ChangesetHeader{
		Incarnation: base.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "plugin", ID: "workflow"},
		LockKeys: keys, ProviderAllocation: allocation,
	})
	return err
}

// PrepareCoverageRefresh builds a publication against the exact final images
// of a marked write. The caller stages those images, the returned rows and
// their property index together under the base Head and inventory fences.
// A change with a nil Body deletes the record.
func PrepareCoverageRefresh(ctx context.Context, store driver.Store, base driver.CoreSnapshotExpectation, changes []driver.Record, mutation *driver.CheckpointMutation, admission func(context.Context) (*workflow.ScopeSourceAdmission, error)) (*scopecoverage.Publication, error) {
	pinned := driver.View{Incarnation: base.Incarnation, At: &base.Head}
	r, err := store.Read(ctx, pinned)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	keys := []driver.LockKey{{Kind: driver.LockRecord, Ref: &model.Ref{ID: MarkerID}}}
	states, err := r.Observe(ctx, keys)
	if err != nil {
		return nil, err
	}
	if len(states) != 1 {
		return nil, driver.ErrUnsupported
	}
	if !states[0].Present && states[0].Revision.IsZero() {
		return nil, nil
	}
	marker, err := getRecord(ctx, r, MarkerID, "migration")
	if err != nil {
		return nil, err
	}
	seal, err := verifyEpoch(ctx, store, r.Snapshot(), marker)
	if err != nil {
		return nil, err
	}
	source, err := getRecord(ctx, r, seal.Pins.SourceOntologyID, "ontology")
	if err != nil {
		return nil, err
	}
	authored, err := ontology.DecodeSource(source.Body)
	if err != nil {
		return nil, err
	}
	snapshot, problems := authored.Candidate(source.Revision)
	if len(problems) != 0 || snapshot.MigrationRevision() != model.Natural64(seal.Revision) {
		return nil, driver.ErrUnsupported
	}
	if err := scopecoverage.VerifyFieldDefinitions(ctx, r, base.StoreID, source, snapshot); err != nil {
		return nil, err
	}
	if mutation == nil && preservesEndpointAdmission(ctx, r, source, snapshot, changes) {
		return nil, nil
	}
	replay, err := openReplay(ctx, store, r, seal, marker.Body)
	if err != nil {
		return nil, err
	}
	if err := r.Close(); err != nil {
		return nil, err
	}
	capability, ok := store.(driver.CheckpointInventoryStore)
	if !ok {
		return nil, driver.ErrUnsupported
	}
	// These bytes and the ordinary records below must come from one view;
	// storage rechecks the inventory at graph commit, including absent keys.
	inventory, err := capability.ReadCheckpointInventory(driver.WithRetainedSourceRead(ctx), pinned)
	if err != nil {
		return nil, err
	}
	defer inventory.Close()
	const namespace = driver.SourcePlaneWorkflowNamespaceV1
	physical, err := inventory.CheckpointKeys()
	if err != nil {
		return nil, err
	}
	var before driver.Checkpoint
	if slices.Contains(physical, namespace) {
		before, err = inventory.SourcePlaneCheckpoint(namespace)
		if err != nil {
			return nil, err
		}
	}
	sources, err := scopecoverage.CheckpointSources(ctx, inventory, driver.CheckpointExpectation{StoreID: base.StoreID, Incarnation: base.Incarnation, Key: namespace, Expected: before.Generation})
	if err != nil {
		return nil, err
	}
	expected := sources.Complete()
	after := before
	if mutation != nil {
		if mutation.StoreID != base.StoreID || mutation.Incarnation != base.Incarnation || mutation.Key != namespace || mutation.Expected != before.Generation || before.Generation == ^uint64(0) {
			return nil, driver.ErrCheckpointConflict
		}
		after = driver.Checkpoint{Generation: before.Generation + 1, Payload: mutation.Payload}
		if len(changes) == 0 && mutation.CheckWorkflowReceipts && driver.WorkflowReceiptOnly(before, after) {
			return nil, nil
		}
		sources.Contributors[namespace] = after.Generation
	}
	var bound *workflow.ScopeSourceAdmission
	if admission != nil {
		bound, err = admission(ctx)
		if err != nil {
			return nil, err
		}
	}
	view, records, err := newCoverageView(ctx, inventory, base, changes, after, physical)
	if err != nil {
		return nil, err
	}
	provider, err := workflow.ScanScopeCheckpoint(ctx, view, view.head, bound)
	if err != nil {
		return nil, err
	}
	// Check the provider's retained lineage and compute overlays from the
	// same final records used by both index builders.
	bindings, err := readPinnedOverlayCatalog(ctx, view, snapshot, provider, replay)
	if err != nil {
		return nil, err
	}
	graph, err := scopeprojection.CollectWithBindings(snapshot, records, provider, bindings.Members, bindings.Targets)
	if err != nil {
		return nil, err
	}
	return scopecoverage.BuildRefresh(ctx, scopecoverage.Input{
		Base: base, Source: source, Snapshot: snapshot, Nodes: graph.Nodes, Edges: graph.Edges, Sources: graph.Sources,
		ProviderGenerations: sources.Contributors, Metadata: sources.Metadata, WorkflowNamespace: namespace, ProviderDigest: provider.InventorySHA256,
	}, expected)
}

// Compare against the authenticated live epoch before opening a checkpoint
// inventory. Storage repeats the comparison while advancing the interval.
func preservesEndpointAdmission(ctx context.Context, r driver.Reader, source driver.Record, snapshot ontology.Snapshot, changes []driver.Record) bool {
	if len(changes) == 0 {
		return false
	}
	for _, change := range changes {
		if change.Kind != "bead" || len(change.Body) == 0 {
			return false
		}
	}
	cert, err := scopecoverage.Read(ctx, r, source, snapshot)
	if err != nil || cert.ClosureThrough != *r.Snapshot().At || cert.EndpointStatus == nil {
		return false
	}
	for _, change := range changes {
		before, err := getRecord(ctx, r, change.Ref.ID, "bead")
		if err != nil {
			return false
		}
		old, err := pipeline.DecodeDocument(before.Body)
		if err != nil {
			return false
		}
		next, err := pipeline.DecodeDocument(change.Body)
		if err != nil || old.Type != next.Type || old.Project != next.Project || old.Archived != next.Archived {
			return false
		}
		oldStatus, _ := old.Fields["status"].(string)
		nextStatus, _ := next.Fields["status"].(string)
		if !cert.EndpointStatus.Equivalent(old.Type, oldStatus, nextStatus) {
			return false
		}
	}
	return true
}

// coverageView substitutes the final record and workflow images for projection
// only. The underlying reader still owns the store snapshot and its lifetime.
type coverageView struct {
	driver.CheckpointInventory
	head       driver.CoreSnapshotExpectation
	checkpoint driver.Checkpoint
	keys       []string
	changes    map[string]driver.Record
	rows       map[string][]driver.Record
}

func newCoverageView(ctx context.Context, inventory driver.CheckpointInventory, base driver.CoreSnapshotExpectation, changes []driver.Record, checkpoint driver.Checkpoint, keys []string) (*coverageView, []driver.Record, error) {
	n, err := base.Head.Uint64()
	if err != nil || n == ^uint64(0) {
		return nil, nil, driver.ErrUnsupported
	}
	if checkpoint.Generation != 0 && !slices.Contains(keys, driver.SourcePlaneWorkflowNamespaceV1) {
		keys = append(slices.Clone(keys), driver.SourcePlaneWorkflowNamespaceV1)
		slices.Sort(keys)
	}
	v := &coverageView{CheckpointInventory: inventory, head: base, checkpoint: checkpoint, keys: keys, changes: map[string]driver.Record{}, rows: map[string][]driver.Record{}}
	v.head.Head = model.Natural64(n + 1)
	for _, row := range changes {
		if !row.Ref.IsID() || !row.Ref.Branch.IsZero() || (row.Kind != "bead" && row.Kind != "edge") {
			return nil, nil, driver.ErrUnsupported
		}
		if _, exists := v.changes[row.Ref.ID]; exists {
			return nil, nil, driver.ErrConflict
		}
		row.Revision = v.head.Head
		v.changes[row.Ref.ID] = row
	}
	var records []driver.Record
	for _, kind := range []string{"bead", "edge"} {
		err := eachRecord(ctx, inventory, kind, func(row driver.Record) error {
			if _, replaced := v.changes[row.Ref.ID]; !replaced {
				v.rows[kind] = append(v.rows[kind], row)
			}
			if len(v.rows[kind]) > scopeclosure.DefaultLimits().MaxWork {
				return scopeclosure.ErrBudget
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
		for _, row := range v.changes {
			if row.Kind == kind && row.Body != nil {
				v.rows[kind] = append(v.rows[kind], row)
			}
		}
		slices.SortFunc(v.rows[kind], func(a, b driver.Record) int { return cmp.Compare(a.Ref.ID, b.Ref.ID) })
		records = append(records, v.rows[kind]...)
	}
	return v, records, nil
}

func (v *coverageView) Snapshot() driver.View {
	view := v.CheckpointInventory.Snapshot()
	at := v.head.Head
	view.At = &at
	return view
}

func (v *coverageView) SourcePlaneCheckpoint(key string) (driver.Checkpoint, error) {
	if key == driver.SourcePlaneWorkflowNamespaceV1 {
		return v.checkpoint, nil
	}
	return v.CheckpointInventory.SourcePlaneCheckpoint(key)
}

func (v *coverageView) CheckpointKeys() ([]string, error) { return slices.Clone(v.keys), nil }

func (v *coverageView) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	if len(v.changes) == 0 {
		return v.CheckpointInventory.Get(ctx, refs)
	}
	var rows []driver.Record
	for _, ref := range refs {
		if row, pending := v.changes[ref.ID]; pending && ref.IsID() && ref.Branch.IsZero() {
			if row.Body != nil {
				rows = append(rows, row)
			}
			continue
		}
		got, err := v.CheckpointInventory.Get(ctx, []model.Ref{ref})
		if err != nil {
			return nil, err
		}
		rows = append(rows, got...)
	}
	return rows, nil
}

func (v *coverageView) Query(ctx context.Context, query driver.Query) (driver.Page[driver.Record], error) {
	page := driver.Page[driver.Record]{AsOf: v.head.Head}
	if err := ctx.Err(); err != nil {
		return page, err
	}
	kind, _ := query.Filter["kind"].(string)
	if len(query.Filter) != 1 || kind != "bead" && kind != "edge" || query.AsOf != nil || query.Limit <= 0 {
		return page, fmt.Errorf("%w: unexpected scope projection query", driver.ErrUnsupported)
	}
	rows := v.rows[kind]
	var start uint64
	if query.Cursor != nil {
		var err error
		start, err = query.Cursor.Index.Uint64()
		if err != nil || start > uint64(len(rows)) {
			return page, driver.ErrUnsupported
		}
	}
	end := min(start+uint64(query.Limit), uint64(len(rows)))
	page.Items = rows[start:end]
	if end < uint64(len(rows)) {
		page.NextCursor = &driver.Cursor{Index: model.Natural64(end)}
	}
	return page, nil
}

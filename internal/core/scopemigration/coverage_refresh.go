package scopemigration

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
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
	expected := driver.CheckpointExpectation{StoreID: mutation.StoreID, Incarnation: mutation.Incarnation, Key: mutation.Key, Expected: mutation.Expected}
	var retirement *workflowRetirement
	if ids := workflow.AuthorizedCloseRetirements(ctx, base, expected); len(ids) != 0 {
		retirement = &workflowRetirement{ids: ids}
	}
	refresh, err := prepareCoverageRefresh(ctx, store, base, nil, &mutation, admission, retirement, nil)
	if err != nil {
		return err
	}
	if refresh == nil {
		if len(mutation.ProviderIDs) != 0 || retirement != nil {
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
	var changes []model.ChangeRecord
	if retirement != nil {
		for i := range retirement.edges {
			edge := &retirement.edges[i]
			keys = append(keys, driver.LockKey{Kind: driver.LockRecord, Ref: &edge.row.Ref})
			changes = append(changes, edge.change)
		}
	}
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
	if err := driver.CheckWorkflowScopeFence(ctx, tx, head); err != nil {
		return err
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
	if retirement != nil {
		for _, edge := range retirement.edges {
			if err := tx.Put(ctx, edge.row); err != nil {
				return err
			}
		}
	}
	if err := refresh.Stage(ctx, tx); err != nil {
		return err
	}
	if err := tx.BumpSentinels(ctx, []driver.Sentinel{driver.SentinelOntology, driver.SentinelGraphBlocking}); err != nil {
		return err
	}
	var chain []string
	if len(changes) != 0 {
		archives := make([]string, len(retirement.edges))
		for i, edge := range retirement.edges {
			archives[i] = model.CanonicalDigest(edge.row.Body)
		}
		seal, err := model.WorkflowMembershipRetirementSeal(changes, archives)
		if err != nil {
			return err
		}
		chain = []string{seal}
		ctx = driver.WithWorkflowRetirementPublication(ctx, seal, mutation)
	}
	_, err = tx.Commit(ctx, driver.ChangesetHeader{
		Incarnation: base.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "plugin", ID: "workflow"},
		LockKeys: keys, ProviderAllocation: allocation, Changes: changes, Chain: chain,
	})
	return err
}

// PrepareCoverageRefresh builds a publication against the exact final images
// of a marked write. The caller stages those images, the returned rows and
// their property index together under the base Head and inventory fences.
// A change with a nil Body deletes the record.
func PrepareCoverageRefresh(ctx context.Context, store driver.Store, base driver.CoreSnapshotExpectation, changes []driver.Record, mutation *driver.CheckpointMutation, admission func(context.Context) (*workflow.ScopeSourceAdmission, error)) (*scopecoverage.Publication, error) {
	return PrepareCoverageRefreshWithCache(ctx, store, base, changes, mutation, admission, nil)
}

// PrepareCoverageRefreshWithCache reuses validated checkpoints for ordinary
// graph writes and keeps the same complete inventory fence at commit.
func PrepareCoverageRefreshWithCache(ctx context.Context, store driver.Store, base driver.CoreSnapshotExpectation, changes []driver.Record, mutation *driver.CheckpointMutation, admission func(context.Context) (*workflow.ScopeSourceAdmission, error), cache *CoverageRefreshCache) (*scopecoverage.Publication, error) {
	return prepareCoverageRefresh(ctx, store, base, changes, mutation, admission, nil, cache)
}

const coverageRefreshCacheEntries = 8

// CoverageRefreshCache retains detached verified provider and metadata
// inventory for one runtime. Each use reopens the pinned storage view.
type CoverageRefreshCache struct {
	mu          sync.Mutex
	entries     []coverageRefreshEntry
	epoch       uint64
	store       driver.Store
	storeID     driver.StoreID
	incarnation string
	identity    *IdentityVerifier
	publication *PublicationVerifier
}

type coverageRefreshKey struct {
	namespace      driver.CheckpointExpectation
	commitRevision model.Revision
	commitDigest   [sha256.Size]byte
	binding        driver.SourcePlaneProviderCommitV1
	originDigest   string
	planVersion    string
	planDigest     string
	planBytes      [sha256.Size]byte
}

type coverageRefreshEntry struct {
	key      coverageRefreshKey
	provider workflow.ScopeCheckpointInventory
	metadata map[string]uint64
}

func NewCoverageRefreshCache() *CoverageRefreshCache {
	return &CoverageRefreshCache{}
}

func (c *CoverageRefreshCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = nil
	c.store, c.storeID, c.incarnation = nil, "", ""
	c.identity, c.publication = nil, nil
	c.epoch++
}

func (c *CoverageRefreshCache) verifiers(store driver.Store, base driver.CoreSnapshotExpectation) (*IdentityVerifier, *PublicationVerifier, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Drivers normally supply a stable pointer. A non-comparable facade
	// cannot reuse a proof associated with a previous store handle.
	if !reflect.ValueOf(store).Comparable() || store != c.store || c.storeID != base.StoreID || c.incarnation != base.Incarnation {
		c.store, c.storeID, c.incarnation = store, base.StoreID, base.Incarnation
		c.identity, c.publication = NewIdentityVerifier(store), NewPublicationVerifier(store)
		c.entries = nil
		c.epoch++
	}
	return c.identity, c.publication, c.epoch
}

func (c *CoverageRefreshCache) lookup(epoch uint64, key coverageRefreshKey, sources driver.CheckpointSources) (workflow.ScopeCheckpointInventory, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epoch != epoch {
		return workflow.ScopeCheckpointInventory{}, false
	}
	for _, entry := range c.entries {
		// The physical listing is exhaustive. Every metadata key must
		// have passed its owner's codec at this generation.
		if entry.key == key && maps.Equal(entry.metadata, sources.Metadata.Observed) {
			return entry.provider, true
		}
	}
	return workflow.ScopeCheckpointInventory{}, false
}

func (c *CoverageRefreshCache) remember(ctx context.Context, epoch uint64, key coverageRefreshKey, inv workflow.ScopeCheckpointInventory, sources driver.CheckpointSources) {
	provider, ok := workflow.CacheScopeCheckpointInventory(inv)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil || c.epoch != epoch {
		return
	}
	for _, entry := range c.entries {
		if entry.key == key && maps.Equal(entry.metadata, sources.Metadata.Observed) {
			return
		}
	}
	if len(c.entries) == coverageRefreshCacheEntries {
		copy(c.entries, c.entries[1:])
		c.entries = c.entries[:coverageRefreshCacheEntries-1]
	}
	c.entries = append(c.entries, coverageRefreshEntry{key: key, provider: provider, metadata: maps.Clone(sources.Metadata.Observed)})
}

func coverageCacheKey(ctx context.Context, inventory driver.CheckpointInventory, namespace driver.CheckpointExpectation, admission *workflow.ScopeSourceAdmission) (coverageRefreshKey, error) {
	key := coverageRefreshKey{namespace: namespace}
	ref := model.RefByID(driver.SourcePlaneCommitRecordID, model.Natural64(0))
	rows, err := driver.GetNativeHeadRecords(ctx, inventory, []model.Ref{ref})
	if err != nil {
		return key, err
	}
	if admission == nil && len(rows) == 0 {
		return key, nil
	}
	if admission == nil || len(rows) != 1 || rows[0].Ref.ID != ref.ID || !rows[0].Ref.Branch.IsZero() || rows[0].Kind != "instance_config" {
		return key, driver.ErrUnsupported
	}
	key.commitRevision, key.commitDigest = rows[0].Revision, sha256.Sum256(rows[0].Body)
	key.binding, key.originDigest = admission.Binding, admission.OriginSHA256
	key.planVersion, key.planDigest = admission.Plan.Version, admission.Plan.JointPlanDigest
	key.planBytes = sha256.Sum256(admission.Plan.CanonicalPlan)
	return key, nil
}

func metadataCheckpointSources(inventory driver.CheckpointInventory, base driver.CoreSnapshotExpectation, physical []string) (driver.CheckpointSources, bool, error) {
	var empty driver.CheckpointSources
	reader, ok := inventory.(driver.SourcePlaneCheckpointGeneration)
	view := inventory.Snapshot()
	if !ok || view.At == nil || *view.At != base.Head || !view.Branch.IsZero() || view.Incarnation != base.Incarnation {
		return empty, false, nil
	}
	const namespace = driver.SourcePlaneWorkflowNamespaceV1
	metadata := checkpointmeta.CoreOwners()
	sources := driver.CheckpointSources{Contributors: map[string]uint64{namespace: 0}, Metadata: &metadata}
	for _, key := range physical {
		generation, err := reader.SourcePlaneCheckpointGeneration(key)
		if err != nil {
			return empty, false, err
		}
		if generation == 0 {
			return empty, false, driver.ErrCheckpointConflict
		}
		if key == namespace {
			sources.Contributors[key] = generation
		} else if _, ok := metadata.Owner(key); ok {
			metadata.Observed[key] = generation
		} else {
			return empty, false, nil
		}
	}
	return sources, true, nil
}

// cachedCoverageInventory owns the metadata reader only when it returns a hit.
func cachedCoverageInventory(ctx context.Context, store driver.Store, pinned driver.View, base driver.CoreSnapshotExpectation, bound *workflow.ScopeSourceAdmission, cache *CoverageRefreshCache, epoch uint64) (_ driver.CheckpointInventory, _ []string, _ driver.CheckpointSources, _ workflow.ScopeCheckpointInventory, err error) {
	var sources driver.CheckpointSources
	var provider workflow.ScopeCheckpointInventory
	capability, ok := store.(driver.CheckpointInventoryMetadataStore)
	if !ok {
		return nil, nil, sources, provider, nil
	}
	inventory, err := capability.ReadCheckpointInventoryMetadata(ctx, pinned)
	if errors.Is(err, driver.ErrUnsupported) {
		return nil, nil, sources, provider, nil
	}
	if err != nil {
		return nil, nil, sources, provider, err
	}
	keep := false
	defer func() {
		if !keep {
			err = errors.Join(err, inventory.Close())
		}
	}()
	physical, err := inventory.CheckpointKeys()
	if err != nil {
		return nil, nil, sources, provider, err
	}
	sources, ok, err = metadataCheckpointSources(inventory, base, physical)
	if err != nil || !ok {
		return nil, nil, sources, provider, err
	}
	const namespace = driver.SourcePlaneWorkflowNamespaceV1
	checkpoint := driver.CheckpointExpectation{StoreID: base.StoreID, Incarnation: base.Incarnation, Key: namespace, Expected: sources.Contributors[namespace]}
	key, err := coverageCacheKey(ctx, inventory, checkpoint, bound)
	if errors.Is(err, driver.ErrUnsupported) {
		return nil, nil, sources, provider, nil
	}
	if err != nil {
		return nil, nil, sources, provider, err
	}
	provider, keep = cache.lookup(epoch, key, sources)
	if !keep {
		return nil, nil, sources, provider, nil
	}
	return inventory, physical, sources, provider, nil
}

func prepareCoverageRefresh(ctx context.Context, store driver.Store, base driver.CoreSnapshotExpectation, changes []driver.Record, mutation *driver.CheckpointMutation, admission func(context.Context) (*workflow.ScopeSourceAdmission, error), retirement *workflowRetirement, cache *CoverageRefreshCache) (*scopecoverage.Publication, error) {
	pinned := driver.View{Incarnation: base.Incarnation, At: &base.Head}
	r, err := store.Read(ctx, pinned)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var identity *IdentityVerifier
	var archive *PublicationVerifier
	var cacheEpoch uint64
	var seal *Commitment
	var marker *driver.Record
	if cache != nil {
		identity, archive, cacheEpoch = cache.verifiers(store, base)
		seal, err = identity.epoch(ctx, r, true)
	} else {
		marker, err = observePublicationMarker(ctx, r)
		if err == nil && marker != nil {
			var verified Commitment
			verified, err = verifyEpoch(ctx, store, r.Snapshot(), *marker)
			seal = &verified
		}
	}
	if err != nil || seal == nil {
		return nil, err
	}
	if seal.Pins.StoreID != string(base.StoreID) || seal.Pins.Incarnation != base.Incarnation {
		return nil, driver.ErrCheckpointConflict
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
		if archive != nil {
			// This shortcut bypasses PublicationVerifier.Open. Authenticate
			// the live mapping against the same seal before accepting it.
			if err := verifySealedMapping(ctx, r, *seal); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	var replay *Replay
	if archive != nil {
		replay, err = archive.Open(ctx, r)
	} else {
		replay, err = openVerifiedPublication(ctx, store, r, *marker, *seal)
	}
	if err != nil {
		return nil, err
	}
	if replay == nil {
		return nil, driver.ErrCheckpointConflict
	}
	if err := r.Close(); err != nil {
		return nil, err
	}
	capability, ok := store.(driver.CheckpointInventoryStore)
	if !ok {
		return nil, driver.ErrUnsupported
	}
	ctx = driver.WithRetainedSourceRead(ctx)
	const namespace = driver.SourcePlaneWorkflowNamespaceV1
	var bound *workflow.ScopeSourceAdmission
	var inventory driver.CheckpointInventory
	var physical []string
	var sources driver.CheckpointSources
	var provider workflow.ScopeCheckpointInventory
	if cache != nil && mutation == nil && retirement == nil {
		if admission != nil {
			bound, err = admission(ctx)
			if err != nil {
				return nil, err
			}
		}
		inventory, physical, sources, provider, err = cachedCoverageInventory(ctx, store, pinned, base, bound, cache, cacheEpoch)
		if err != nil {
			return nil, err
		}
	} else {
		cache = nil
	}
	cacheHit := inventory != nil
	var before driver.Checkpoint
	if cacheHit {
		before.Generation = sources.Contributors[namespace]
		defer inventory.Close()
	} else {
		// Payloads and ordinary records must come from one view. Storage
		// rechecks the entire physical inventory at graph commit.
		inventory, err = capability.ReadCheckpointInventory(ctx, pinned)
		if err != nil {
			return nil, err
		}
		defer inventory.Close()
		physical, err = inventory.CheckpointKeys()
		if err != nil {
			return nil, err
		}
		if slices.Contains(physical, namespace) {
			before, err = inventory.SourcePlaneCheckpoint(namespace)
			if err != nil {
				return nil, err
			}
		}
		sources, err = scopecoverage.CheckpointSources(ctx, inventory, driver.CheckpointExpectation{StoreID: base.StoreID, Incarnation: base.Incarnation, Key: namespace, Expected: before.Generation})
		if err != nil {
			return nil, err
		}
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
	if cache == nil && admission != nil {
		bound, err = admission(ctx)
		if err != nil {
			return nil, err
		}
	}
	cutover := model.Natural64(replay.seal.Revision)
	if retirement != nil {
		if err := retirement.prepare(ctx, inventory, base, cutover, bound); err != nil {
			return nil, err
		}
		for _, edge := range retirement.edges {
			changes = append(changes, edge.row)
		}
	}
	view, records, err := newCoverageView(ctx, inventory, base, cutover, changes, after, physical)
	if err != nil {
		return nil, err
	}
	if cacheHit {
		view.metadataOnly = true
		checkpoint := driver.CheckpointExpectation{StoreID: base.StoreID, Incarnation: base.Incarnation, Key: namespace, Expected: before.Generation}
		provider, err = workflow.RebindCachedScopeInventory(ctx, provider, view, view.head, checkpoint)
	} else {
		provider, err = workflow.ScanScopeCheckpoint(ctx, view, view.head, bound)
	}
	if err != nil {
		return nil, err
	}
	if retirement != nil {
		if err := retirement.verify(provider.Items); err != nil {
			return nil, err
		}
	}
	// Check the provider's retained lineage and compute overlays from the
	// same final records used by both index builders.
	var bindings OverlayCatalog
	if cacheHit {
		bindings, err = readVerifiedOverlayCatalog(ctx, view, snapshot, provider, replay, nil)
	} else {
		bindings, err = readPinnedOverlayCatalog(ctx, view, snapshot, provider, replay, nil)
	}
	if err != nil {
		return nil, err
	}
	graph, err := scopeprojection.CollectWithBindings(snapshot, records, provider, bindings.Members, bindings.Targets)
	if err != nil {
		return nil, err
	}
	publication, err := scopecoverage.BuildRefresh(ctx, scopecoverage.Input{
		Base: base, Source: source, Snapshot: snapshot, Nodes: graph.Nodes, ReadyNodes: graph.ReadyNodes, Edges: graph.Edges, Sources: graph.Sources,
		ProviderGenerations: sources.Contributors, Metadata: sources.Metadata, WorkflowNamespace: namespace, ProviderDigest: provider.InventorySHA256,
	}, expected)
	if err != nil {
		return nil, err
	}
	if cache != nil && !cacheHit {
		if key, err := coverageCacheKey(ctx, inventory, provider.Namespace, bound); err == nil {
			cache.remember(ctx, cacheEpoch, key, provider, sources)
		}
	}
	return publication, nil
}

type workflowRetirement struct {
	ids    []string
	types  map[string]string
	before []workflow.ScopeProviderItem
	edges  []workflowRetiredEdge
}

type workflowRetiredEdge struct {
	row    driver.Record
	change model.ChangeRecord
}

func (r *workflowRetirement) prepare(ctx context.Context, inv driver.CheckpointInventory, base driver.CoreSnapshotExpectation, cutover model.Revision, admission *workflow.ScopeSourceAdmission) error {
	before, err := workflow.ScanScopeCheckpoint(ctx, inv, base, admission)
	if err != nil {
		return err
	}
	r.before = before.Items
	r.types = make(map[string]string, len(r.ids))
	for _, id := range r.ids {
		r.types[id] = ""
	}
	found := 0
	for _, item := range before.Items {
		if _, retired := r.types[item.ID]; retired {
			r.types[item.ID] = item.Type
			found++
		}
	}
	if found != len(r.ids) {
		return driver.ErrCheckpointConflict
	}
	head, err := base.Head.Uint64()
	if err != nil || head == ^uint64(0) {
		return driver.ErrUnsupported
	}
	scanned, maxWork := 0, scopeclosure.DefaultLimits().MaxWork
	err = eachRecord(ctx, inv, "edge", func(row driver.Record) error {
		scanned++
		if scanned > maxWork {
			return scopeclosure.ErrBudget
		}
		if imported, err := isPreCutoverImportedSourceEdge(row, cutover); err != nil || imported {
			return err
		}
		edge, err := DecodeStoredEdge(row)
		if err != nil || edge.Archived {
			return err
		}
		src, dst := r.types[edge.Source.ID], r.types[edge.Target.ID]
		if src == "" && dst == "" {
			return nil
		}
		if (src != "" && src != edge.Source.Type) || (dst != "" && dst != edge.Target.Type) {
			return driver.ErrCheckpointConflict
		}
		change := model.ChangeRecord{Ref: row.Ref, Op: model.OpUnlink, FromRevision: row.Revision, ChangedPaths: edge.ChangedPaths()}
		edge.Archived, edge.Revision = true, head+1
		row.Revision = model.Natural64(head + 1)
		row.Body, err = json.Marshal(edge)
		if err == nil {
			r.edges = append(r.edges, workflowRetiredEdge{row: row, change: change})
		}
		return err
	})
	slices.SortFunc(r.edges, func(a, b workflowRetiredEdge) int { return cmp.Compare(a.row.Ref.ID, b.row.Ref.ID) })
	return err
}

func (r *workflowRetirement) verify(after []workflow.ScopeProviderItem) error {
	if len(after) != len(r.before)-len(r.types) {
		return driver.ErrCheckpointConflict
	}
	present := make(map[string]string, len(after))
	for _, item := range after {
		present[item.ID] = item.Type
	}
	for _, item := range r.before {
		if r.types[item.ID] != "" {
			if present[item.ID] != "" {
				return driver.ErrCheckpointConflict
			}
		} else if present[item.ID] != item.Type {
			return driver.ErrCheckpointConflict
		}
	}
	return nil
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
	head         driver.CoreSnapshotExpectation
	checkpoint   driver.Checkpoint
	metadataOnly bool
	keys         []string
	changes      map[string]driver.Record
	rows         map[string][]driver.Record
	beads        map[string]driver.Record
}

func newCoverageView(ctx context.Context, inventory driver.CheckpointInventory, base driver.CoreSnapshotExpectation, cutover model.Revision, changes []driver.Record, checkpoint driver.Checkpoint, keys []string) (*coverageView, []driver.Record, error) {
	n, err := base.Head.Uint64()
	if err != nil || n == ^uint64(0) {
		return nil, nil, driver.ErrUnsupported
	}
	if checkpoint.Generation != 0 && !slices.Contains(keys, driver.SourcePlaneWorkflowNamespaceV1) {
		keys = append(slices.Clone(keys), driver.SourcePlaneWorkflowNamespaceV1)
		slices.Sort(keys)
	}
	v := &coverageView{CheckpointInventory: inventory, head: base, checkpoint: checkpoint, keys: keys, changes: map[string]driver.Record{}, rows: map[string][]driver.Record{}, beads: map[string]driver.Record{}}
	v.head.Head = model.Natural64(n + 1)
	for _, row := range changes {
		if !row.Ref.IsID() || !row.Ref.Branch.IsZero() || (row.Kind != "bead" && row.Kind != "edge") {
			return nil, nil, driver.ErrUnsupported
		}
		if row.Kind == "edge" && recordimage.IsImportedSourceEdgeID(row.Ref.ID) {
			return nil, nil, driver.ErrUnsupported
		}
		if _, exists := v.changes[row.Ref.ID]; exists {
			return nil, nil, driver.ErrConflict
		}
		row.Revision = v.head.Head
		v.changes[row.Ref.ID] = row
	}
	var records []driver.Record
	scanned, maxWork := 0, scopeclosure.DefaultLimits().MaxWork
	for _, kind := range []string{"bead", "edge"} {
		err := eachRecord(ctx, inventory, kind, func(row driver.Record) error {
			scanned++
			if scanned > maxWork {
				return scopeclosure.ErrBudget
			}
			if kind == "edge" {
				if imported, err := isPreCutoverImportedSourceEdge(row, cutover); err != nil || imported {
					return err
				}
			}
			if _, replaced := v.changes[row.Ref.ID]; !replaced {
				v.rows[kind] = append(v.rows[kind], row)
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
		if kind == "bead" {
			for _, row := range v.rows[kind] {
				v.beads[row.Ref.ID] = row
			}
		}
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
	if !v.metadataOnly && key == driver.SourcePlaneWorkflowNamespaceV1 {
		return v.checkpoint, nil
	}
	return v.CheckpointInventory.SourcePlaneCheckpoint(key)
}

func (v *coverageView) CheckpointKeys() ([]string, error) { return slices.Clone(v.keys), nil }

func (v *coverageView) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rows []driver.Record
	for _, ref := range refs {
		if ref.IsID() && ref.Branch.IsZero() {
			if row, ok := v.beads[ref.ID]; ok {
				rows = append(rows, row)
				continue
			}
			if row, pending := v.changes[ref.ID]; pending {
				if row.Body != nil {
					rows = append(rows, row)
				}
				continue
			}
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

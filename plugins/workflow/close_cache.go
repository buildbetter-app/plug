package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/pluginapi"
)

const (
	closeCacheEntries = 8
	closeCacheItems   = 100000
	closeCacheBytes   = 64 << 20
)

type closeCacheKey struct {
	storeID     driver.StoreID
	incarnation string
	namespace   string
	generation  uint64
}

// closeProjection retains only topology and guard facts needed by ordinary
// close. Owners, receipts, comments, fields and source bodies stay out of the
// cache. The maps and slices are detached before publication and never mutate.
type closeProjection struct {
	items map[string]itemState
	bytes uint64
}

type closeCache struct {
	mu      sync.Mutex
	entries map[closeCacheKey]closeProjection
	order   []closeCacheKey // insertion order, oldest first
}

// pinnedReadProjection shares only provider-owned decoded runtime facts.
// The full source and original JSON bytes stay in the cold or lazy read.
type pinnedReadProjection struct {
	state        persisted
	revision     pluginapi.Revision
	strict       bool
	hasSource    bool
	sourceSchema string
}

type pinnedReadCache struct {
	loadMu  sync.Mutex // coalesce concurrent cold reads of a large payload
	mu      sync.RWMutex
	entries map[closeCacheKey]pinnedReadProjection
	order   []closeCacheKey
}

func (c *pinnedReadCache) lookup(key closeCacheKey) (pinnedReadProjection, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.entries[key]
	return entry, ok
}

func (c *pinnedReadCache) remember(key closeCacheKey, image pinnedWorkflowImage) {
	value := image.state
	if len(value.Items)+len(value.Runs)+len(value.Receipts)+len(value.Audit) > closeCacheItems {
		return
	}
	entry := pinnedReadProjection{revision: image.revision, strict: image.strict, hasSource: value.Source != nil}
	if entry.hasSource {
		entry.sourceSchema = value.Source.Schema
	}
	// The decoder owns these maps and nested values. Only read-only callers
	// can share them; staged mutations decode their own full image.
	value.Source = nil
	entry.state = value
	data, err := json.Marshal(value)
	if err != nil || len(data) > closeCacheBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[closeCacheKey]pinnedReadProjection)
	}
	if _, exists := c.entries[key]; !exists {
		if len(c.order) == closeCacheEntries {
			delete(c.entries, c.order[0])
			c.order = c.order[1:]
		}
		c.order = append(c.order, key)
	}
	c.entries[key] = entry
}

type workflowCheckpointMetadata interface {
	ReadWorkflowRuntimeCheckpointMetadata(context.Context) (driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error)
}

type sourceCheckpointMetadata interface {
	ReadSourceRuntimeCheckpointMetadata(context.Context) (driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error)
}

func (p *Provider) clearCloseCache() {
	if p == nil {
		return
	}
	p.closeCache.mu.Lock()
	p.closeCache.entries = nil
	p.closeCache.order = nil
	p.closeCache.mu.Unlock()
	p.pinnedReadCache.mu.Lock()
	p.pinnedReadCache.entries = nil
	p.pinnedReadCache.order = nil
	p.pinnedReadCache.mu.Unlock()
}

// Shutdown discards retained projections before a runtime is released.
func (p *Provider) Shutdown() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.clearCloseCache()
	p.mu.Unlock()
}

func (p *Provider) closeMetadata(ctx context.Context) (driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error) {
	if p.source != nil {
		reader, ok := p.state.(sourceCheckpointMetadata)
		if !ok {
			return driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, driver.ErrUnsupported
		}
		return reader.ReadSourceRuntimeCheckpointMetadata(ctx)
	}
	reader, ok := p.state.(workflowCheckpointMetadata)
	if !ok {
		return driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, driver.ErrUnsupported
	}
	return reader.ReadWorkflowRuntimeCheckpointMetadata(ctx)
}

func (p *Provider) closeFull(ctx context.Context) (persisted, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error) {
	if p.source != nil {
		reader, ok := p.state.(interface {
			ReadSourceRuntimeCheckpoint(context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error)
		})
		if !ok {
			return persisted{}, "", driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, driver.ErrUnsupported
		}
		logical, revision, head, expectation, err := reader.ReadSourceRuntimeCheckpoint(ctx)
		if err != nil {
			return persisted{}, "", driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, err
		}
		value, err := p.decodeValidatedCheckpoint(ctx, logical)
		return value, revision, head, expectation, err
	}
	reader, ok := p.state.(interface {
		ReadWorkflowRuntimeCheckpoint(context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error)
	})
	if !ok {
		return persisted{}, "", driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, driver.ErrUnsupported
	}
	logical, revision, head, expectation, err := reader.ReadWorkflowRuntimeCheckpoint(ctx)
	if err != nil {
		return persisted{}, "", driver.CoreSnapshotExpectation{}, driver.CheckpointExpectation{}, err
	}
	value, err := p.decodeValidatedCheckpoint(ctx, logical)
	return value, revision, head, expectation, err
}

func (p *Provider) decodeValidatedCheckpoint(ctx context.Context, logical []byte) (persisted, error) {
	// Keep cache admission on the same decoder and edge validator as ordinary
	// provider reads. A projection must never become an alternate trust path.
	var value persisted
	if len(logical) == 0 {
		return persisted{Items: map[string]itemState{}}, nil
	}
	if err := json.Unmarshal(logical, value.decodeTarget()); err != nil {
		return persisted{}, err
	}
	if value.Runs == nil {
		value.Runs = map[string]runState{}
	}
	if value.Items == nil {
		value.Items = map[string]itemState{}
	}
	if value.Receipts == nil {
		value.Receipts = map[string]receiptState{}
	}
	if p.source != nil && (value.Source == nil || value.Source.Schema != SourceStateSchema) {
		return persisted{}, sourceRefusal("missing source-restored image")
	}
	if err := validateCheckpointEdges(ctx, value.Items, p.edgeValidator()); err != nil {
		return persisted{}, err
	}
	return value, nil
}

func cloneCloseItem(item itemState) itemState {
	copy := itemState{ID: item.ID, RunID: item.RunID, Project: item.Project, Owner: item.Owner, Status: item.Status, Blocked: item.Blocked}
	copy.Parent = cloneRef(item.Parent)
	copy.Links = cloneCloseRelations(item.Links)
	copy.Inbound = cloneCloseRelations(item.Inbound)
	return copy
}

func cloneCloseRelations(values []relationState) []relationState {
	if len(values) == 0 {
		return nil
	}
	copy := make([]relationState, len(values))
	for i, value := range values {
		copy[i] = value
		copy[i].Properties = value.Properties.Clone()
		if value.Metadata != nil {
			metadata := value.Metadata.Clone()
			copy[i].Metadata = &metadata
		}
	}
	return copy
}

func buildCloseProjection(value persisted) (closeProjection, bool) {
	if len(value.Items) > closeCacheItems {
		return closeProjection{}, false
	}
	projection := closeProjection{items: make(map[string]itemState, len(value.Items))}
	for id, item := range value.Items {
		projected := cloneCloseItem(item)
		data, err := json.Marshal(projected)
		if err != nil {
			return closeProjection{}, false
		}
		projection.bytes += uint64(len(id) + len(data))
		if projection.bytes > closeCacheBytes {
			return closeProjection{}, false
		}
		projection.items[id] = projected
	}
	return projection, true
}

func projectionValue(projection closeProjection) persisted {
	return persisted{Items: projection.items}
}

func (p *Provider) lookupCloseProjection(key closeCacheKey) (closeProjection, bool) {
	p.closeCache.mu.Lock()
	defer p.closeCache.mu.Unlock()
	projection, ok := p.closeCache.entries[key]
	return projection, ok
}

func (p *Provider) rememberCloseProjection(key closeCacheKey, projection closeProjection) {
	p.closeCache.mu.Lock()
	defer p.closeCache.mu.Unlock()
	if p.closeCache.entries == nil {
		p.closeCache.entries = make(map[closeCacheKey]closeProjection)
	}
	if _, exists := p.closeCache.entries[key]; !exists {
		if len(p.closeCache.order) == closeCacheEntries {
			delete(p.closeCache.entries, p.closeCache.order[0])
			copy(p.closeCache.order, p.closeCache.order[1:])
			p.closeCache.order = p.closeCache.order[:closeCacheEntries-1]
		}
		p.closeCache.order = append(p.closeCache.order, key)
	}
	p.closeCache.entries[key] = projection
}

func (p *Provider) closeObservation(ctx context.Context, expectedHead *driver.CoreSnapshotExpectation) (persisted, driver.CheckpointExpectation, error) {
	if p.source != nil {
		if _, staged := p.state.(*stagedState); !staged {
			image, err := p.readCachedPinnedImage(ctx, expectedHead)
			if !errors.Is(err, driver.ErrUnsupported) {
				return image.state, image.namespace, err
			}
		}
	}
	head, namespace, err := p.closeMetadata(ctx)
	if err == nil {
		// State reads address workflow/state inside the checkpoint. The cache
		// and publication fence are both bound to the host's physical namespace.
		if !p.validPinnedIdentity(head, namespace) {
			return persisted{}, driver.CheckpointExpectation{}, driver.ErrCheckpointConflict
		}
		if expectedHead != nil && head != *expectedHead {
			return persisted{}, driver.CheckpointExpectation{}, driver.ErrCheckpointConflict
		}
		key := closeCacheKey{storeID: namespace.StoreID, incarnation: namespace.Incarnation, namespace: namespace.Key, generation: namespace.Expected}
		if projection, ok := p.lookupCloseProjection(key); ok {
			return projectionValue(projection), namespace, nil
		}
		value, _, fullHead, fullNamespace, fullErr := p.closeFull(ctx)
		if fullErr != nil {
			return persisted{}, driver.CheckpointExpectation{}, fullErr
		}
		if fullHead != head || fullNamespace != namespace {
			return persisted{}, driver.CheckpointExpectation{}, driver.ErrCheckpointConflict
		}
		if projection, ok := buildCloseProjection(value); ok {
			p.rememberCloseProjection(key, projection)
			return projectionValue(projection), namespace, nil
		}
		return value, namespace, nil
	}
	if !errors.Is(err, driver.ErrUnsupported) {
		return persisted{}, driver.CheckpointExpectation{}, err
	}
	value, _, err := p.observeCheckpoint(ctx)
	return value, driver.CheckpointExpectation{}, err
}

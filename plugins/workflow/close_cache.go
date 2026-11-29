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
	p.closeCache.mu.Unlock()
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
		value, err := decodePersisted(logical)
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
	value, err := decodePersisted(logical)
	return value, revision, head, expectation, err
}

func decodePersisted(logical []byte) (persisted, error) {
	var value persisted
	if len(logical) == 0 {
		return persisted{Items: map[string]itemState{}}, nil
	}
	if err := json.Unmarshal(logical, &value); err != nil {
		return persisted{}, err
	}
	if value.Items == nil {
		value.Items = map[string]itemState{}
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
	if len(p.closeCache.entries) >= closeCacheEntries {
		for old := range p.closeCache.entries {
			delete(p.closeCache.entries, old)
			break
		}
	}
	p.closeCache.entries[key] = projection
}

func (p *Provider) closeObservation(ctx context.Context, expectedHead *driver.CoreSnapshotExpectation) (persisted, driver.CheckpointExpectation, error) {
	head, namespace, err := p.closeMetadata(ctx)
	if err == nil {
		if namespace.StoreID == "" || namespace.Incarnation == "" || namespace.Key != stateKey || driver.ValidateCheckpointKey(namespace.Key) != nil || head.StoreID != namespace.StoreID || head.Incarnation != namespace.Incarnation {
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
	value, _, err := p.observeState(ctx)
	return value, driver.CheckpointExpectation{}, err
}

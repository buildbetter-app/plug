package pipeline

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"sort"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type readSet struct {
	checkpointInventory map[string]uint64
	mu                  sync.Mutex
	states              map[string]driver.LockState
}

type snapshotReader struct {
	creationRevision func() (model.Revision, error)
	reader           driver.Reader
	reads            *readSet
	mu               sync.Mutex
	points, queries  int
	bounded          bool
}

var _ port.SnapshotReader = (*snapshotReader)(nil)

// TrackedCreationRevision exposes the authenticated format boundary of an
// ordinary Writer attempt to its ontology guards, without giving a callback
// the underlying store. Detached snapshots have no such proof.
func TrackedCreationRevision(reader port.SnapshotReader) (model.Revision, bool, error) {
	r, ok := reader.(*snapshotReader)
	if !ok || r.creationRevision == nil {
		return "", false, nil
	}
	rev, err := r.creationRevision()
	return rev, true, err
}

func (r *snapshotReader) Snapshot() driver.View { return r.reader.Snapshot() }

func (r *snapshotReader) child() *snapshotReader {
	return &snapshotReader{reader: r.reader, reads: r.reads, bounded: true}
}

func (r *snapshotReader) budget(points, queries int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.points += points
	r.queries += queries
	if r.bounded && (r.points > 32 || r.queries > 4) {
		return fmt.Errorf("subscriber snapshot read budget exceeded")
	}
	return nil
}

func (r *snapshotReader) observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	states, err := r.reader.Observe(ctx, keys)
	if err != nil {
		return nil, err
	}
	if len(states) != len(keys) {
		return nil, fmt.Errorf("driver omitted snapshot observations")
	}
	r.reads.mu.Lock()
	defer r.reads.mu.Unlock()
	for i, state := range states {
		key, err := driver.EncodeLockKey(keys[i])
		if err != nil {
			return nil, err
		}
		actual, err := driver.EncodeLockKey(state.Key)
		if err != nil || key != actual {
			return nil, fmt.Errorf("driver returned the wrong observation key")
		}
		r.reads.states[key] = state
	}
	return states, nil
}

func (r *snapshotReader) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	if err := r.budget(len(keys), 0); err != nil {
		return nil, err
	}
	return r.observe(ctx, keys)
}

func (r *snapshotReader) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	if err := r.budget(len(refs), 0); err != nil {
		return nil, err
	}
	keys := map[string]driver.LockKey{}
	for _, ref := range refs {
		key := driver.LockKey{Kind: driver.LockRecord, Ref: &ref}
		encoded, err := driver.EncodeLockKey(key)
		if err != nil {
			return nil, err
		}
		keys[encoded] = key
	}
	ordered := sortedKeys(keys)
	states, err := r.observe(ctx, ordered)
	if err != nil {
		return nil, err
	}
	// Use only this call's fresh observation, never a retained read-set value:
	// transaction readers may have a newer locked/staged view on a later call.
	// Presence (including a tombstone's nonzero revision) is authoritative;
	// drivers which omit a complete live Record still use their normal Get.
	values := make(map[string]driver.Record, len(states))
	fallback := make([]model.Ref, 0)
	for i, state := range states {
		if !state.Present {
			continue
		}
		encoded, _ := driver.EncodeLockKey(ordered[i])
		if state.Record != nil && state.Record.Kind != "" && len(state.Record.Body) != 0 {
			recordKey, encodeErr := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &state.Record.Ref})
			if encodeErr == nil && recordKey == encoded && state.Record.Revision.String() == state.Revision.String() {
				values[encoded] = *state.Record
				continue
			}
		}
		fallback = append(fallback, *ordered[i].Ref)
	}
	if len(fallback) != 0 {
		rows, err := r.reader.Get(ctx, fallback)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			encoded, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &row.Ref})
			if err != nil {
				return nil, err
			}
			values[encoded] = row
		}
	}
	result := make([]driver.Record, 0, len(refs))
	for _, ref := range refs {
		encoded, _ := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
		if row, exists := values[encoded]; exists {
			row.Body = bytes.Clone(row.Body)
			result = append(result, row)
		}
	}
	return result, nil
}

// A general query conservatively depends on the whole graph predicate.
// Every supported pipeline write bumps graph/blocking. This catches inserts,
// deletes, filter changes and misses without an unbounded point-read budget.
func (r *snapshotReader) Query(ctx context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	if err := r.budget(0, 1); err != nil {
		return driver.Page[driver.Record]{}, err
	}
	if q.AsOf != nil && q.AsOf.String() != r.Snapshot().At.String() {
		return driver.Page[driver.Record]{}, fmt.Errorf("snapshot query cannot change revision")
	}
	if _, err := r.observe(ctx, []driver.LockKey{driver.GraphBlockingSentinelLock}); err != nil {
		return driver.Page[driver.Record]{}, err
	}
	return r.reader.Query(ctx, q)
}

func sortedKeys(keys map[string]driver.LockKey) []driver.LockKey {
	names := make([]string, 0, len(keys))
	for name := range keys {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]driver.LockKey, 0, len(keys))
	for _, name := range names {
		result = append(result, keys[name])
	}
	return result
}

func (r *snapshotReader) locks(writes map[string]*pending, sentinels []driver.Sentinel, guards, updates []driver.LockKey) (driver.LockSet, error) {
	r.reads.mu.Lock()
	defer r.reads.mu.Unlock()
	byKey := map[string]driver.LockRequest{}
	add := func(key driver.LockKey, mode driver.LockMode) error {
		encoded, err := driver.EncodeLockKey(key)
		if err != nil {
			return err
		}
		if prior, ok := byKey[encoded]; ok && prior.Mode == driver.LockUpdate {
			return nil
		}
		byKey[encoded] = driver.LockRequest{Key: key, Mode: mode}
		return nil
	}
	// readSet.observe has already validated each state key and stored the exact
	// encoded identity. Reuse that identity here instead of re-encoding every
	// read during a large write's lock-plan construction. Update requests below
	// still replace a share entry through the same add() path.
	for encoded, state := range r.reads.states {
		if prior, ok := byKey[encoded]; ok && prior.Mode == driver.LockUpdate {
			continue
		}
		byKey[encoded] = driver.LockRequest{Key: state.Key, Mode: driver.LockShare}
	}
	// Membership proofs only read these keys. A real mutation below
	// promotes a shared guard to an update lock on the same key.
	for _, key := range guards {
		if err := add(key, driver.LockShare); err != nil {
			return nil, err
		}
	}
	for _, p := range writes {
		ref := p.ref
		if err := add(driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, driver.LockUpdate); err != nil {
			return nil, err
		}
	}
	for _, s := range sentinels {
		if err := add(driver.LockKey{Kind: driver.LockSentinel, Sentinel: s}, driver.LockUpdate); err != nil {
			return nil, err
		}
	}
	for _, key := range updates {
		if err := add(key, driver.LockUpdate); err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(byKey))
	for name := range byKey {
		names = append(names, name)
	}
	sort.Strings(names)
	locks := make(driver.LockSet, 0, len(names))
	for _, name := range names {
		locks = append(locks, byKey[name])
	}
	return locks, driver.ValidateLockSet(locks)
}

func (r *snapshotReader) check(states []driver.LockState) error {
	r.reads.mu.Lock()
	defer r.reads.mu.Unlock()
	seen := map[string]bool{}
	for _, state := range states {
		key, err := driver.EncodeLockKey(state.Key)
		if err != nil {
			return err
		}
		seen[key] = true
		if old, ok := r.reads.states[key]; ok && (old.Revision.String() != state.Revision.String() || old.Present != state.Present) {
			return errStale
		}
	}
	for key := range r.reads.states {
		if !seen[key] {
			return fmt.Errorf("driver omitted a required lock")
		}
	}
	return nil
}

// EdgePropertyCoverage records the full provider inventory for the same final
// transaction guard as tracked graph reads. A new checkpoint namespace counts
// as a change even when the protected row and the graph Head are unchanged.
func (r *snapshotReader) EdgePropertyCoverage(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	index, ok := r.reader.(driver.EdgePropertyIndexReader)
	if !ok {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	cert, err := index.EdgePropertyCoverage(ctx, digest)
	return r.trackPropertyInventory(cert, err)
}

// Static creation policy reads fence the same provider inventory as graph reads.
func (r *snapshotReader) EdgePropertyDefinitions(ctx context.Context, digest string) (driver.EdgePropertyCertificate, error) {
	index, ok := r.reader.(driver.EdgePropertyDefinitionReader)
	if !ok {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	return r.trackPropertyInventory(index.EdgePropertyDefinitions(ctx, digest))
}

func (r *snapshotReader) trackPropertyInventory(cert driver.EdgePropertyCertificate, err error) (driver.EdgePropertyCertificate, error) {
	if err != nil {
		return cert, err
	}
	r.reads.mu.Lock()
	defer r.reads.mu.Unlock()
	if r.reads.checkpointInventory != nil && !maps.Equal(r.reads.checkpointInventory, cert.ObservedInventory) {
		return driver.EdgePropertyCertificate{}, driver.ErrCheckpointConflict
	}
	if cert.ObservedInventory == nil {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	r.reads.checkpointInventory = maps.Clone(cert.ObservedInventory)
	return cert, nil
}
func (r *readSet) inventory() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.checkpointInventory)
}

// Membership insertions (including an empty group becoming nonempty) join the
// same graph fence as a tracked Query. Exact rows returned are read with Get.
func (r *snapshotReader) LookupEdgeProperty(ctx context.Context, q driver.EdgePropertyQuery) ([]driver.EdgePropertyMatch, bool, error) {
	index, ok := r.reader.(driver.EdgePropertyIndexReader)
	if !ok || q.ScopePoint == "" {
		return nil, false, driver.ErrUnsupported
	}
	// A certified provider endpoint is a unique-key lookup, and the caller
	// asks for at most one row. Edge groups retain the callback query charge.
	points, queries := 0, 1
	if q.ScopePoint == driver.ScopeProviderEndpoint && q.Source != nil && q.Limit == 1 {
		points, queries = 1, 0
	}
	if err := r.budget(points, queries); err != nil {
		return nil, false, err
	}
	if _, err := r.observe(ctx, []driver.LockKey{driver.GraphBlockingSentinelLock}); err != nil {
		return nil, false, err
	}
	return index.LookupEdgeProperty(ctx, q)
}

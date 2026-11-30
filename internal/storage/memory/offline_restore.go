package memory

import (
	"context"
	"fmt"
	"io"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func (s *Store) restoreEmpty() error {
	v := s.state
	if !v.meta.Head.IsZero() || !v.meta.HistoryFloor.IsZero() || len(v.records)+len(v.kinds)+len(v.versions)+len(v.keys)+len(v.keyHistory)+len(v.blobs)+len(v.log)+len(v.replays)+len(v.allocators)+len(v.parentCounters)+len(s.checkpoints) != 0 || v.allocatorHistory != nil {
		return driver.ErrRestoreTargetNotEmpty
	}
	return nil
}

func (t *transaction) PrepareOfflineRestore(ctx context.Context, source driver.StoreID) (driver.Meta, error) {
	s := t.store
	s.mu.Lock()
	defer s.mu.Unlock()
	return t.prepareRestore(ctx, source)
}

func (t *transaction) prepareRestore(ctx context.Context, source driver.StoreID) (driver.Meta, error) {
	s := t.store
	if err := t.check(ctx); err != nil {
		return driver.Meta{}, err
	}
	if !t.hasHead || s.head != t || t.restore != nil || len(t.records)+len(t.derived)+len(t.bumps)+len(t.blobs)+len(t.allocators)+len(t.parentCounters)+len(t.checkpointWrites)+len(t.checkpointGuards) != 0 {
		return driver.Meta{}, fmt.Errorf("offline restore requires Head before staging")
	}
	if err := s.restoreEmpty(); err != nil {
		return driver.Meta{}, err
	}
	m, err := driver.NewOfflineRestoreMeta(s.state.meta, source)
	if err != nil {
		return driver.Meta{}, err
	}
	t.restore = &m
	return m, nil
}

func (t *transaction) PrepareNativeRestore(ctx context.Context, profile driver.NativeRestoreProfile) (driver.Meta, error) {
	bound, err := profile.Detached()
	if err != nil {
		return driver.Meta{}, err
	}
	s := t.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := t.nativeAllocatorLocks(bound.AllocatorBinding); err != nil {
		return driver.Meta{}, err
	}
	meta, err := t.prepareRestore(ctx, bound.StoreID)
	if err == nil {
		t.nativeRestore = &bound
	}
	return meta, err
}

var _ driver.OfflineRestoreTx = (*transaction)(nil)
var _ driver.NativeRestoreTx = (*transaction)(nil)

func (t *transaction) StageNativeRestoreBlobs(ctx context.Context, source driver.NativeRestoreBlobSource) error {
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if t.nativeRestore == nil || t.nativeRestoreBlobs != nil || source == nil {
		return fmt.Errorf("memory: native restore blob source is not admissible")
	}
	t.nativeRestoreBlobs = source
	return nil
}

func (t *transaction) publishNativeRestoreBlobs(ctx context.Context, next *state, revision uint64) error {
	if t.nativeRestoreBlobs == nil {
		return nil
	}
	// The next state is the memory driver's final backing store. Budget the
	// record and blob material together and fill each final slice in place.
	remaining := int64(driver.NativeRestorePayloadBytes)
	for _, record := range next.records {
		remaining -= int64(len(record.Body))
	}
	for _, value := range next.blobs {
		remaining -= int64(len(value.bytes))
	}
	if remaining < 0 {
		return fmt.Errorf("memory: native restore payload exceeds its bound")
	}
	buffer := make([]byte, 1<<20)
	return t.nativeRestoreBlobs(func(hash driver.Hash, size int64, input io.Reader) error {
		if size < 0 || size > remaining || size > int64(^uint(0)>>1) {
			return fmt.Errorf("memory: native restore payload exceeds its bound")
		}
		if _, exists := next.blobs[hash]; exists {
			return fmt.Errorf("memory: duplicate native restore blob")
		}
		data := make([]byte, size)
		if err := driver.CopyNativeRestoreBlob(ctx, hash, size, input, buffer, func(offset int64, part []byte) error {
			copy(data[offset:], part)
			return nil
		}); err != nil {
			return err
		}
		remaining -= size
		next.blobs[hash] = blob{bytes: data, revision: revision}
		return nil
	})
}

var _ driver.NativeRestoreBlobTx = (*transaction)(nil)

func (t *transaction) PrepareRestoreImport(ctx context.Context, profile driver.RestoreImportProfile) (driver.Meta, error) {
	bound, err := profile.DetachedCoreOnly()
	if err != nil {
		return driver.Meta{}, err
	}
	s := t.store
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, err := t.prepareRestore(ctx, bound.SourceStoreID)
	if err == nil {
		t.importRestore = &bound
	}
	return meta, err
}

var _ driver.RestoreImportTx = (*transaction)(nil)

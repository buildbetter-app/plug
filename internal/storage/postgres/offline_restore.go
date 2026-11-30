package postgres

import (
	"context"
	"fmt"
	"io"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Head serializes preparation and publication against all other writers. Lock
// placeholders and the active lease are not user data; receipts/checkpoints are.
func (t *transaction) restoreEmpty(ctx context.Context) error {
	m, err := readMeta(ctx, t.sql, "")
	if err != nil {
		return err
	}
	if !m.Head.IsZero() || !m.HistoryFloor.IsZero() {
		return driver.ErrRestoreTargetNotEmpty
	}
	var occupied bool
	err = t.sql.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM plug_postgres.records) OR EXISTS(SELECT 1 FROM plug_postgres.versions) OR EXISTS(SELECT 1 FROM plug_postgres.states) OR EXISTS(SELECT 1 FROM plug_postgres.blobs) OR EXISTS(SELECT 1 FROM plug_postgres.stream_blobs) OR EXISTS(SELECT 1 FROM plug_postgres.changesets) OR EXISTS(SELECT 1 FROM plug_postgres.receipts) OR EXISTS(SELECT 1 FROM plug_postgres.checkpoints) OR EXISTS(SELECT 1 FROM plug_postgres.allocator_states) OR EXISTS(SELECT 1 FROM plug_postgres.edge_property_epochs) OR EXISTS(SELECT 1 FROM plug_postgres.edge_property_facts) OR EXISTS(SELECT 1 FROM plug_postgres.edge_property_endpoints)`).Scan(&occupied)
	if err == nil && occupied {
		return driver.ErrRestoreTargetNotEmpty
	}
	return err
}
func (t *transaction) prepareRestore(ctx context.Context, source driver.StoreID) (driver.Meta, error) {
	if err := t.check(ctx); err != nil {
		return driver.Meta{}, err
	}
	if !t.hasHead || t.restore != nil || len(t.records)+len(t.derived)+len(t.bumps)+len(t.blobs)+len(t.allocators)+len(t.parentCounters) != 0 {
		return driver.Meta{}, fmt.Errorf("offline restore requires Head before staging")
	}
	if err := t.restoreEmpty(ctx); err != nil {
		return driver.Meta{}, err
	}
	m, err := driver.NewOfflineRestoreMeta(t.meta, source)
	if err == nil {
		t.restore = &m
	}
	return m, err
}
func (t *transaction) PrepareOfflineRestore(ctx context.Context, source driver.StoreID) (driver.Meta, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.prepareRestore(ctx, source)
}
func (t *transaction) PrepareRestoreImport(ctx context.Context, p driver.RestoreImportProfile) (driver.Meta, error) {
	bound, err := p.DetachedCoreOnly()
	if err != nil {
		return driver.Meta{}, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	m, err := t.prepareRestore(ctx, bound.SourceStoreID)
	if err == nil {
		t.importRestore = &bound
	}
	return m, err
}
func (t *transaction) PrepareNativeRestore(ctx context.Context, p driver.NativeRestoreProfile) (driver.Meta, error) {
	bound, err := p.Detached()
	if err != nil {
		return driver.Meta{}, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.nativeAllocatorLocks(bound.AllocatorBinding); err != nil {
		return driver.Meta{}, err
	}
	m, err := t.prepareRestore(ctx, bound.StoreID)
	if err == nil {
		t.nativeRestore = &bound
	}
	return m, err
}

const blobChunkBytes = 1 << 20

func (t *transaction) StageNativeRestoreBlobs(ctx context.Context, source driver.NativeRestoreBlobSource) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if t.nativeRestore == nil || t.nativeRestoreBlobs != nil || source == nil {
		return fmt.Errorf("postgres: native restore blob source is not admissible")
	}
	t.nativeRestoreBlobs = source
	return nil
}

func (t *transaction) publishNativeRestoreBlobs(ctx context.Context, revision string) error {
	if t.nativeRestoreBlobs == nil {
		return nil
	}
	buffer := make([]byte, blobChunkBytes)
	var total int64
	return t.nativeRestoreBlobs(func(hash driver.Hash, size int64, input io.Reader) error {
		if size < 0 || size > driver.NativeRestorePayloadBytes-total {
			return fmt.Errorf("postgres: native restore blobs exceed the payload bound")
		}
		total += size
		if _, err := t.sql.ExecContext(ctx, `INSERT INTO plug_postgres.stream_blobs(hash,revision,size) VALUES($1,$2,$3)`, string(hash), revision, size); err != nil {
			return err
		}
		return driver.CopyNativeRestoreBlob(ctx, hash, size, input, buffer, func(offset int64, part []byte) error {
			_, err := t.sql.ExecContext(ctx, `INSERT INTO plug_postgres.blob_chunks(hash,ordinal,value) VALUES($1,$2::integer,$3)`, string(hash), offset/blobChunkBytes, part)
			return err
		})
	})
}

var _ driver.NativeRestoreBlobTx = (*transaction)(nil)
var _ driver.OfflineRestoreTx = (*transaction)(nil)
var _ driver.RestoreImportTx = (*transaction)(nil)
var _ driver.NativeRestoreTx = (*transaction)(nil)

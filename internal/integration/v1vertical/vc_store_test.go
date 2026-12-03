package v1vertical_test

import (
	"context"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// Store-side trace kinds of vcCountingStore (the v1fence instrument,
// internal/integration/v1fence/store_test.go). Every store-level entry point
// that can open a write transaction or publish directly is a write; Read and
// LoadCheckpoint are reads.
const (
	vcStoreWriteOpen  = "write_open"
	vcStoreCheckpoint = "checkpoint_save"
	vcStoreFinalize   = "finalize_response"
	vcStoreSession    = "session_write"
	vcStoreMigrate    = "migrate"
	vcStoreIndex      = "index_build"
	vcStoreRead       = "read_open"
	vcStoreLoad       = "checkpoint_load"
)

// vcWriteKinds are the store-side kinds that open a write transaction or
// publish directly.
var vcWriteKinds = map[string]bool{vcStoreWriteOpen: true, vcStoreCheckpoint: true, vcStoreFinalize: true, vcStoreSession: true, vcStoreMigrate: true, vcStoreIndex: true}

// vcFullStore is the exported store surface shared by the SQLite and
// PostgreSQL drivers, so the counting wrapper satisfies exactly the optional
// interfaces the real store does and changes no behavior.
type vcFullStore interface {
	driver.Store
	BuildGraphSourceIndexes(context.Context, driver.ActiveLease, driver.GraphSourceDecoder) error
	CurrentCheckpointGenerations(context.Context) (driver.Meta, map[string]uint64, error)
	FinalizeResponse(context.Context, driver.ActiveLease, string, string, string, string, model.Revision, []model.Warning) error
	LoadCheckpoint(context.Context, string) (driver.Checkpoint, error)
	LookupCoreSession(context.Context, string) (driver.CoreSessionRecord, error)
	PutCoreSession(context.Context, driver.CoreSessionRecord, time.Time, int) error
	ReadCheckpointInventory(context.Context, driver.View) (driver.CheckpointInventory, error)
	ReadCheckpointInventoryMetadata(context.Context, driver.View) (driver.CheckpointInventory, error)
	ReadSourcePlaneSnapshot(context.Context, driver.View, []string) (driver.SourcePlaneSnapshot, error)
	ReadSourcePlaneSnapshotMetadata(context.Context, driver.View, []string) (driver.SourcePlaneSnapshot, error)
	RevokeCoreSession(context.Context, string) (bool, error)
	SaveCheckpoint(context.Context, driver.ActiveLease, string, uint64, []byte) (driver.Checkpoint, error)
	SaveCheckpointAtHead(context.Context, driver.ActiveLease, string, uint64, []byte, driver.CoreSnapshotExpectation) (driver.Checkpoint, error)
	SaveCheckpointIfRecord(context.Context, driver.ActiveLease, string, uint64, []byte, driver.Ref, model.Revision, string) (driver.Checkpoint, error)
	Persistent() bool
	SupportsRestore(driver.RestoreMode) bool
	WorkflowCheckpointLifetime() driver.CheckpointLifetime
}

var (
	_ vcFullStore = (*sqlite.Store)(nil)
	_ vcFullStore = (*postgres.Store)(nil)
)

// vcCountingStore reports every store-level call to the fixture trace with
// the request identity the owner bound (publication.WithRequest), so a
// release window can show that no store write happened while a frame was
// released. It never wraps a transaction, so no optional transaction
// capability is hidden. The host's own seeding, lease renewal and readback
// digests use the raw store and are not traced.
type vcCountingStore struct {
	vcFullStore
	tracer publication.Tracer
}

func newVCCountingStore(t testing.TB, inner driver.Store, tracer publication.Tracer) *vcCountingStore {
	t.Helper()
	full, ok := inner.(vcFullStore)
	if !ok {
		t.Fatalf("store %T lacks the shared driver surface", inner)
	}
	return &vcCountingStore{vcFullStore: full, tracer: tracer}
}

func (s *vcCountingStore) note(ctx context.Context, kind string, err error) {
	event := publication.Event{Source: publication.SourceStore, Kind: kind, Stream: publication.RequestFrom(ctx), Connection: publication.ConnectionFrom(ctx)}
	if err != nil {
		event.Error = err.Error()
	}
	s.tracer.Trace(event)
}

func (s *vcCountingStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	tx, err := s.vcFullStore.Write(ctx, lease)
	s.note(ctx, vcStoreWriteOpen, err)
	return tx, err
}

func (s *vcCountingStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	r, err := s.vcFullStore.Read(ctx, view)
	s.note(ctx, vcStoreRead, err)
	return r, err
}

func (s *vcCountingStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	cp, err := s.vcFullStore.LoadCheckpoint(ctx, key)
	s.note(ctx, vcStoreLoad, err)
	return cp, err
}

func (s *vcCountingStore) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte) (driver.Checkpoint, error) {
	cp, err := s.vcFullStore.SaveCheckpoint(ctx, lease, key, expected, payload)
	s.note(ctx, vcStoreCheckpoint, err)
	return cp, err
}

func (s *vcCountingStore) SaveCheckpointAtHead(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte, head driver.CoreSnapshotExpectation) (driver.Checkpoint, error) {
	cp, err := s.vcFullStore.SaveCheckpointAtHead(ctx, lease, key, expected, payload, head)
	s.note(ctx, vcStoreCheckpoint, err)
	return cp, err
}

func (s *vcCountingStore) SaveCheckpointIfRecord(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte, ref driver.Ref, revision model.Revision, incarnation string) (driver.Checkpoint, error) {
	cp, err := s.vcFullStore.SaveCheckpointIfRecord(ctx, lease, key, expected, payload, ref, revision, incarnation)
	s.note(ctx, vcStoreCheckpoint, err)
	return cp, err
}

func (s *vcCountingStore) FinalizeResponse(ctx context.Context, lease driver.ActiveLease, principal, agent, method, key string, revision model.Revision, warnings []model.Warning) error {
	err := s.vcFullStore.FinalizeResponse(ctx, lease, principal, agent, method, key, revision, warnings)
	s.note(ctx, vcStoreFinalize, err)
	return err
}

func (s *vcCountingStore) PutCoreSession(ctx context.Context, value driver.CoreSessionRecord, now time.Time, max int) error {
	err := s.vcFullStore.PutCoreSession(ctx, value, now, max)
	s.note(ctx, vcStoreSession, err)
	return err
}

func (s *vcCountingStore) RevokeCoreSession(ctx context.Context, id string) (bool, error) {
	ok, err := s.vcFullStore.RevokeCoreSession(ctx, id)
	s.note(ctx, vcStoreSession, err)
	return ok, err
}

func (s *vcCountingStore) Migrate(ctx context.Context, to driver.SchemaVersion) (driver.MigrationReport, error) {
	report, err := s.vcFullStore.Migrate(ctx, to)
	s.note(ctx, vcStoreMigrate, err)
	return report, err
}

func (s *vcCountingStore) BuildGraphSourceIndexes(ctx context.Context, lease driver.ActiveLease, decode driver.GraphSourceDecoder) error {
	err := s.vcFullStore.BuildGraphSourceIndexes(ctx, lease, decode)
	s.note(ctx, vcStoreIndex, err)
	return err
}

package v1fence_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// Store-side trace kinds. Every store-level entry point that can write or
// take the SQLite publication gate / BEGIN IMMEDIATE or a PostgreSQL write
// transaction is reported; Read and LoadCheckpoint are reported as reads.
const (
	storeWriteOpen  = "write_open"
	storeCheckpoint = "checkpoint_save"
	storeFinalize   = "finalize_response"
	storeSession    = "session_write"
	storeMigrate    = "migrate"
	storeIndex      = "index_build"
	storeRead       = "read_open"
	storeLoad       = "checkpoint_load"
)

// writeKinds are the store-side kinds that open a write transaction or
// publish directly.
var writeKinds = map[string]bool{storeWriteOpen: true, storeCheckpoint: true, storeFinalize: true, storeSession: true, storeMigrate: true, storeIndex: true}

// fullStore is the exported store surface shared by the SQLite and
// PostgreSQL drivers. Both concrete stores implement all of it, so the
// counting wrapper below satisfies exactly the optional interfaces that the
// real store does and changes no behavior.
type fullStore interface {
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
	_ fullStore = (*sqlite.Store)(nil)
	_ fullStore = (*postgres.Store)(nil)
)

// countingStore reports every store-level call to the shared evidence trace
// with the request identity bound by the owner (publication.WithRequest).
// It never wraps a transaction, so no optional transaction capability is
// hidden.
type countingStore struct {
	fullStore
	tracer publication.Tracer
}

func newCountingStore(t *testing.T, inner driver.Store, tracer publication.Tracer) *countingStore {
	t.Helper()
	full, ok := inner.(fullStore)
	if !ok {
		t.Fatalf("store %T lacks the shared driver surface", inner)
	}
	return &countingStore{fullStore: full, tracer: tracer}
}

func (s *countingStore) note(ctx context.Context, kind string, err error) {
	event := publication.Event{Source: publication.SourceStore, Kind: kind, Stream: publication.RequestFrom(ctx), Connection: publication.ConnectionFrom(ctx)}
	if err != nil {
		event.Error = err.Error()
	}
	s.tracer.Trace(event)
}

func (s *countingStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	tx, err := s.fullStore.Write(ctx, lease)
	s.note(ctx, storeWriteOpen, err)
	return tx, err
}

func (s *countingStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	r, err := s.fullStore.Read(ctx, view)
	s.note(ctx, storeRead, err)
	return r, err
}

func (s *countingStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	cp, err := s.fullStore.LoadCheckpoint(ctx, key)
	s.note(ctx, storeLoad, err)
	return cp, err
}

func (s *countingStore) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte) (driver.Checkpoint, error) {
	cp, err := s.fullStore.SaveCheckpoint(ctx, lease, key, expected, payload)
	s.note(ctx, storeCheckpoint, err)
	return cp, err
}

func (s *countingStore) SaveCheckpointAtHead(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte, head driver.CoreSnapshotExpectation) (driver.Checkpoint, error) {
	cp, err := s.fullStore.SaveCheckpointAtHead(ctx, lease, key, expected, payload, head)
	s.note(ctx, storeCheckpoint, err)
	return cp, err
}

func (s *countingStore) SaveCheckpointIfRecord(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte, ref driver.Ref, revision model.Revision, incarnation string) (driver.Checkpoint, error) {
	cp, err := s.fullStore.SaveCheckpointIfRecord(ctx, lease, key, expected, payload, ref, revision, incarnation)
	s.note(ctx, storeCheckpoint, err)
	return cp, err
}

func (s *countingStore) FinalizeResponse(ctx context.Context, lease driver.ActiveLease, principal, agent, method, key string, revision model.Revision, warnings []model.Warning) error {
	err := s.fullStore.FinalizeResponse(ctx, lease, principal, agent, method, key, revision, warnings)
	s.note(ctx, storeFinalize, err)
	return err
}

func (s *countingStore) PutCoreSession(ctx context.Context, value driver.CoreSessionRecord, now time.Time, max int) error {
	err := s.fullStore.PutCoreSession(ctx, value, now, max)
	s.note(ctx, storeSession, err)
	return err
}

func (s *countingStore) RevokeCoreSession(ctx context.Context, id string) (bool, error) {
	ok, err := s.fullStore.RevokeCoreSession(ctx, id)
	s.note(ctx, storeSession, err)
	return ok, err
}

func (s *countingStore) Migrate(ctx context.Context, to driver.SchemaVersion) (driver.MigrationReport, error) {
	report, err := s.fullStore.Migrate(ctx, to)
	s.note(ctx, storeMigrate, err)
	return report, err
}

func (s *countingStore) BuildGraphSourceIndexes(ctx context.Context, lease driver.ActiveLease, decode driver.GraphSourceDecoder) error {
	err := s.fullStore.BuildGraphSourceIndexes(ctx, lease, decode)
	s.note(ctx, storeIndex, err)
	return err
}

// engineProbe samples engine-level write evidence through a separate
// read-only connection: for SQLite the WAL and main file sizes plus PRAGMA
// data_version on one pinned connection (it changes when any other
// connection commits); for PostgreSQL the next transaction ID (a write
// transaction assigns one; a read-only transaction does not) and the WAL
// insert position (diagnostic only: reads can prune pages).
type engineProbe struct {
	engine string
	path   string
	db     *sql.DB
	conn   *sql.Conn
}

type engineSample struct {
	DataVersion int64  `json:"dataVersion,omitempty"`
	WALBytes    int64  `json:"walBytes,omitempty"`
	MainBytes   int64  `json:"mainBytes,omitempty"`
	NextXID     string `json:"nextXid,omitempty"`
	WALLSN      string `json:"walLsn,omitempty"`
}

func newEngineProbe(t *testing.T, e engine) *engineProbe {
	t.Helper()
	ctx := context.Background()
	// The probe connection only runs PRAGMA data_version (SQLite) or one
	// snapshot query (PostgreSQL); it never writes.
	db, err := sql.Open(e.sqlDriver, e.dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	p := &engineProbe{engine: e.name, path: e.dsn, db: db, conn: conn}
	t.Cleanup(func() {
		_ = conn.Close()
		_ = db.Close()
	})
	return p
}

func (p *engineProbe) sample(t *testing.T) engineSample {
	t.Helper()
	s, err := p.sampleErr()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// sampleErr samples without a testing.T so a server-side hook can call it.
func (p *engineProbe) sampleErr() (engineSample, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var s engineSample
	switch p.engine {
	case "sqlite":
		if err := p.conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&s.DataVersion); err != nil {
			return s, err
		}
		if info, err := os.Stat(p.path + "-wal"); err == nil {
			s.WALBytes = info.Size()
		}
		info, err := os.Stat(p.path)
		if err != nil {
			return s, err
		}
		s.MainBytes = info.Size()
	default:
		if err := p.conn.QueryRowContext(ctx, "SELECT pg_snapshot_xmax(pg_current_snapshot())::text, pg_current_wal_insert_lsn()::text").Scan(&s.NextXID, &s.WALLSN); err != nil {
			return s, err
		}
	}
	return s, nil
}

// sameWrites reports whether two samples show no engine write in between.
// For PostgreSQL only the next transaction ID is compared (the probe's own
// statement assigns none). For SQLite data_version and the WAL size are
// compared.
func (p *engineProbe) sameWrites(before, after engineSample) (bool, string) {
	switch p.engine {
	case "sqlite":
		if before.DataVersion != after.DataVersion || before.WALBytes != after.WALBytes || before.MainBytes != after.MainBytes {
			return false, fmt.Sprintf("sqlite changed: data_version %d->%d wal %d->%d main %d->%d", before.DataVersion, after.DataVersion, before.WALBytes, after.WALBytes, before.MainBytes, after.MainBytes)
		}
	default:
		if before.NextXID != after.NextXID {
			return false, fmt.Sprintf("postgres assigned transaction ids: next %s->%s", before.NextXID, after.NextXID)
		}
	}
	return true, ""
}

// releaseWindow returns the evidence events strictly between the fence
// stage event and the write_end event of one frame, and fails if any store
// write or floor call falls inside it.
func releaseWindow(t *testing.T, events []publication.Event, route, stream string, sequence uint64) []publication.Event {
	t.Helper()
	start, end := -1, -1
	for i, event := range events {
		if event.Source != publication.SourceFence || event.Route != route || event.Stream != stream || event.Sequence != sequence {
			continue
		}
		switch event.Kind {
		case publication.EventStage:
			start = i
		case publication.EventWriteEnd:
			end = i
		}
	}
	if start < 0 || end < 0 || end < start {
		t.Fatalf("release window for %s/%s#%d not found (stage=%d end=%d)", route, stream, sequence, start, end)
	}
	window := append([]publication.Event(nil), events[start:end+1]...)
	for _, event := range window {
		switch {
		case event.Source == publication.SourceStore && writeKinds[event.Kind]:
			t.Errorf("store write %q inside the release window of %s/%s#%d (request %s)", event.Kind, route, stream, sequence, event.Stream)
		case event.Source == publication.SourceFloor:
			t.Errorf("floor call %q inside the release window of %s/%s#%d", event.Kind, route, stream, sequence)
		}
	}
	return window
}

// redactDSN removes connection strings from text written to evidence.
func redactDSN(text string) string {
	for _, prefix := range []string{"postgres://", "postgresql://"} {
		for {
			i := strings.Index(text, prefix)
			if i < 0 {
				break
			}
			j := i + len(prefix)
			for j < len(text) && !strings.ContainsRune(" \t\r\n\"'", rune(text[j])) {
				j++
			}
			text = text[:i] + "<redacted-dsn>" + text[j:]
		}
	}
	return text
}

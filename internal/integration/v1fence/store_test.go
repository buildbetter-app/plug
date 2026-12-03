package v1fence_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	// TEST-ONLY begin events: reported immediately BEFORE the inner Read or
	// Write call, so a window shows that no store transaction even started
	// (an open event is reported only after the call returns). They carry
	// the same request and connection attribution as the open events. They
	// are not writeKinds: a write_begin is always followed by its own
	// write_open (or an error-carrying write_open), which is the counted
	// write.
	storeReadBegin  = "read_begin"
	storeWriteBegin = "write_begin"
	// storeFaultInjected marks the TEST-ONLY SIMULATED indeterminate commit
	// (faults_test.go): COMMIT not performed, outcome reported unknown.
	storeFaultInjected = "fault_injected"
	// TEST-ONLY events of the write pause (writePause): the paused Write
	// reports write_paused after its write_open and write_resumed when the
	// test opens the pause, both with the request attribution. They are not
	// writeKinds: the paused write is counted once, by its write_open.
	storeWritePaused  = "write_paused"
	storeWriteResumed = "write_resumed"
)

// writeKinds are the store-side kinds that open a write transaction or
// publish directly.
var writeKinds = map[string]bool{storeWriteOpen: true, storeCheckpoint: true, storeFinalize: true, storeSession: true, storeMigrate: true, storeIndex: true}

// storeBegins returns the TEST-ONLY store begin events (read_begin and
// write_begin) among events, in order. An empty result over a window means
// no store Read or Write call started inside it through the host's counting
// store. It cannot see store calls that bypass the counting store (h.raw,
// the engine probe, lease renewals on h.lease, direct readback handles).
func storeBegins(events []publication.Event) []publication.Event {
	var out []publication.Event
	for _, event := range events {
		if event.Source == publication.SourceStore && (event.Kind == storeReadBegin || event.Kind == storeWriteBegin) {
			out = append(out, event)
		}
	}
	return out
}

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
// hidden, with one TEST-ONLY exception: while a SIMULATED indeterminate
// commit is armed (faults_test.go), the armed request's SQLite write
// transaction is returned inside a wrapper whose exported method set is
// checked at runtime to equal the inner transaction's exactly. A TEST-ONLY
// write pause (writePause) can hold one Write before it returns; it wraps
// nothing.
type countingStore struct {
	fullStore
	tracer publication.Tracer

	faultMu sync.Mutex
	fault   *simulatedCommitFault

	pauseMu sync.Mutex
	pause   *writePause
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
	s.note(ctx, storeWriteBegin, nil)
	tx, err := s.fullStore.Write(ctx, lease)
	s.note(ctx, storeWriteOpen, err)
	if err != nil {
		return tx, err
	}
	// Unarmed (the normal case) this returns at once.
	s.holdIfPaused(ctx)
	// Unarmed (the normal case) this returns tx itself, unwrapped.
	return s.simulatedFor(ctx, tx)
}

// TEST-ONLY write pause (F5 ordering (b), commit half).
//
// writePause holds the first Write whose context satisfies match just after
// the inner Write returned. At that point the write transaction is open
// (SQLite: its read snapshot is pinned; PostgreSQL: BEGIN ran and the lease
// and meta rows were read, without a row lock) and a pipeline writer has
// already built its write and lock sets (pipeline apply builds them before
// it calls Write). The writer has not called Lock or Head yet, so it holds
// no guard stripe, no record lock and no head lock. The paused Write reports
// write_paused, closes reached and waits until open is called; it then
// reports write_resumed and returns the inner transaction unchanged. Every
// later Write passes straight through, including the paused request's own
// later Writes. The pause wraps nothing and changes no store behavior.
type writePause struct {
	match   func(context.Context) bool
	fired   atomic.Bool
	reached chan struct{}
	release chan struct{}
	opened  sync.Once
	// request is the paused Write's request identity
	// (publication.RequestFrom). It is set before reached closes.
	request string
}

// pauseWrite arms the write pause on the host's countingStore for the first
// Write whose context satisfies match (matchKeyMethod, for example). match
// runs on server goroutines and must not call testing.T failure methods.
// Call it on the test goroutine after newHost: the cleanup registered here
// runs before the host's (cleanups run last-in first-out), so a test that
// fails inside the pause window opens the pause before the host's servers
// close, which wait for every active handler, and then disarms it.
func (s *countingStore) pauseWrite(t *testing.T, match func(context.Context) bool) *writePause {
	t.Helper()
	if match == nil {
		t.Fatal("the write pause needs a request predicate")
	}
	p := &writePause{match: match, reached: make(chan struct{}), release: make(chan struct{})}
	s.pauseMu.Lock()
	if prior := s.pause; prior != nil && !prior.fired.Load() {
		s.pauseMu.Unlock()
		t.Fatal("a write pause is already armed on this store")
	}
	s.pause = p
	s.pauseMu.Unlock()
	t.Cleanup(func() {
		p.open()
		s.pauseMu.Lock()
		if s.pause == p {
			s.pause = nil
		}
		s.pauseMu.Unlock()
	})
	return p
}

// holdIfPaused runs the armed write pause for a Write whose transaction just
// opened. Unarmed, spent or unmatched it returns at once.
func (s *countingStore) holdIfPaused(ctx context.Context) {
	s.pauseMu.Lock()
	p := s.pause
	s.pauseMu.Unlock()
	if p == nil || p.fired.Load() || !p.match(ctx) || !p.fired.CompareAndSwap(false, true) {
		return
	}
	p.request = publication.RequestFrom(ctx)
	s.note(ctx, storeWritePaused, nil)
	close(p.reached)
	<-p.release
	s.note(ctx, storeWriteResumed, nil)
}

// wait returns the paused Write's request identity once the pause is
// reached, and fails the test after 20 s.
func (p *writePause) wait(t *testing.T) string {
	t.Helper()
	select {
	case <-p.reached:
		return p.request
	case <-time.After(20 * time.Second):
		t.Fatal("the paused store write was not reached")
		return ""
	}
}

// open releases the paused Write. It is safe to call more than once.
func (p *writePause) open() { p.opened.Do(func() { close(p.release) }) }

func (s *countingStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	s.note(ctx, storeReadBegin, nil)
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

// TEST-ONLY exact PostgreSQL transaction-ID boundary.
//
// xidMark returns N, the first transaction ID not yet assigned anywhere in
// the disposable cluster at the time of its last query. It starts at
// pg_snapshot_xmax(pg_current_snapshot()) (one past the highest completed
// transaction; IDs at or above it can still be assigned and running) and
// steps forward while pg_xact_status(N) answers with a status, stopping at
// the first N for which pg_xact_status raises SQLSTATE 22023 ("transaction
// ID ... is in the future", raised exactly when N >= the server's next full
// transaction ID). PostgreSQL assigns transaction IDs in strictly increasing
// order, so xidUnassigned(N) staying true later proves that no transaction
// anywhere in the cluster was assigned an ID in between: no write, no
// row lock, no pg_current_xact_id() call.
//
// What it sees: every transaction ID assignment in the cluster (all
// databases, all connections, including the host's store through a pgProxy
// and autovacuum, which TestMain disables). What it cannot see: read-only
// transactions (they never get an ID), which request caused an assignment,
// or anything outside PostgreSQL. The probe's own statements are
// autocommit SELECTs on its pinned direct connection; they never assign a
// transaction ID (the idle control in TestInstrumentControls checks that).
const sqlstateXIDInFuture = "22023"

// xidMark returns the first unassigned transaction ID (see above). It must
// run on the test goroutine; hooks use xidMarkErr.
func (p *engineProbe) xidMark(t *testing.T) uint64 {
	t.Helper()
	n, err := p.xidMarkErr()
	if err != nil {
		t.Fatalf("TEST-ONLY transaction-ID mark: %v", err)
	}
	return n
}

// xidMarkErr is xidMark without a testing.T, safe on a server-side hook.
func (p *engineProbe) xidMarkErr() (uint64, error) {
	if p.engine != "postgres" {
		return 0, fmt.Errorf("the transaction-ID boundary is PostgreSQL-only (engine %s)", p.engine)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var xmax string
	if err := p.conn.QueryRowContext(ctx, "SELECT pg_snapshot_xmax(pg_current_snapshot())::text").Scan(&xmax); err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(xmax, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("snapshot xmax %q: %w", xmax, err)
	}
	// Transactions at or above xmax that are still running are assigned:
	// step over them. A bounded walk: the tests never hold thousands open.
	for steps := 0; steps < 100000; steps++ {
		assigned, err := p.xidAssignedErr(ctx, n)
		if err != nil {
			return 0, err
		}
		if !assigned {
			return n, nil
		}
		n++
	}
	return 0, fmt.Errorf("no unassigned transaction ID within 100000 of snapshot xmax %s", xmax)
}

// xidUnassigned reports whether transaction ID n is still unassigned: true
// exactly when pg_xact_status(n) still raises SQLSTATE 22023. Any other
// error fails the test.
func (p *engineProbe) xidUnassigned(t *testing.T, n uint64) bool {
	t.Helper()
	unassigned, err := p.xidUnassignedErr(n)
	if err != nil {
		t.Fatalf("TEST-ONLY transaction-ID boundary check of %d: %v", n, err)
	}
	return unassigned
}

// xidUnassignedErr is xidUnassigned without a testing.T.
func (p *engineProbe) xidUnassignedErr(n uint64) (bool, error) {
	if p.engine != "postgres" {
		return false, fmt.Errorf("the transaction-ID boundary is PostgreSQL-only (engine %s)", p.engine)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	assigned, err := p.xidAssignedErr(ctx, n)
	return !assigned, err
}

// xidAssignedErr asks pg_xact_status about n on the pinned probe connection
// (an autocommit SELECT: no transaction ID). A returned row, including NULL
// for an ID too old to report, means n was assigned; SQLSTATE 22023 means n
// is in the future (unassigned).
func (p *engineProbe) xidAssignedErr(ctx context.Context, n uint64) (bool, error) {
	_, assigned, err := p.xactStatus(ctx, n)
	return assigned, err
}

// xactStatus returns pg_xact_status(n) ("in progress", "committed",
// "aborted", or "" for an ID too old to report) and whether n is assigned.
func (p *engineProbe) xactStatus(ctx context.Context, n uint64) (string, bool, error) {
	var status sql.NullString
	err := p.conn.QueryRowContext(ctx, "SELECT pg_xact_status($1::text::xid8)", strconv.FormatUint(n, 10)).Scan(&status)
	if err == nil {
		return status.String, true, nil
	}
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) && coded.SQLState() == sqlstateXIDInFuture {
		return "", false, nil
	}
	return "", false, err
}

// xidOutcome is the final status of one transaction ID.
type xidOutcome struct {
	XID    uint64 `json:"xid"`
	Status string `json:"status"`
}

// xidOutcomes returns the final status of every transaction ID in
// [from, to): the IDs assigned between two marks. It waits up to 10s for
// IDs still "in progress" to end (a transaction whose connection was cut
// ends when its server backend reads the closed socket) and fails the test
// if one stays in progress or an ID in the range is unassigned. TEST-ONLY:
// it sees each transaction's commit or abort, not which request owned it.
func (p *engineProbe) xidOutcomes(t *testing.T, from, to uint64) []xidOutcome {
	t.Helper()
	if p.engine != "postgres" {
		t.Fatalf("transaction-ID outcomes are PostgreSQL-only (engine %s)", p.engine)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out []xidOutcome
	for n := from; n < to; n++ {
		for {
			status, assigned, err := p.xactStatus(ctx, n)
			if err != nil {
				t.Fatalf("TEST-ONLY transaction %d status: %v", n, err)
			}
			if !assigned {
				t.Fatalf("TEST-ONLY transaction %d below the mark %d is unassigned", n, to)
			}
			if status != "in progress" {
				out = append(out, xidOutcome{XID: n, Status: status})
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("TEST-ONLY transaction %d stayed in progress", n)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	return out
}

// assignXIDControl is the TEST-ONLY positive control of the boundary: on a
// separate direct connection (not the pinned probe connection, not the
// host's store, not a pgProxy) it opens a transaction, calls
// pg_current_xact_id() (which assigns a transaction ID), rolls back and
// returns the assigned ID.
func (p *engineProbe) assignXIDControl(t *testing.T) uint64 {
	t.Helper()
	if p.engine != "postgres" {
		t.Fatalf("the transaction-ID control is PostgreSQL-only (engine %s)", p.engine)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", p.path)
	if err != nil {
		t.Fatal(redactDSN(err.Error()))
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(redactDSN(err.Error()))
	}
	defer func() { _ = tx.Rollback() }()
	var xid string
	if err := tx.QueryRowContext(ctx, "SELECT pg_current_xact_id()::text").Scan(&xid); err != nil {
		t.Fatal(redactDSN(err.Error()))
	}
	n, err := strconv.ParseUint(xid, 10, 64)
	if err != nil {
		t.Fatalf("assigned transaction ID %q: %v", xid, err)
	}
	return n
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

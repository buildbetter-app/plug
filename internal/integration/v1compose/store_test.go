package v1compose_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// fullStore is the exported store surface shared by the SQLite and
// PostgreSQL drivers (the v1fence harness surface). The instrumented wrapper
// satisfies exactly the optional interfaces the real store does.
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

// fullTx is the online transaction surface both engines implement: every
// driver interface that the SQLite and PostgreSQL transactions both satisfy,
// except the offline restore and history capabilities (offlineTxMethods),
// which no composed host path uses. TestInstrumentedTransactionForwardsSurface
// pins the wrapper's method set against both real transaction types.
type fullTx interface {
	driver.WriteTx
	driver.AllocatorContinuation
	driver.AllocatorInventoryReader
	driver.AllocatorReader
	driver.AllocatorSnapshotReader
	driver.BlobStreamReader
	driver.CheckpointGuardTx
	driver.CheckpointInventoryGuardTx
	driver.CheckpointWriteTx
	driver.CycleTopologyReader
	driver.EdgePropertyDefinitionReader
	driver.EdgePropertyIndexReader
	driver.EdgePropertyIndexWriter
	driver.EdgePropertyInstallReader
	driver.GraphSourceWriter
	driver.HashAllocatorContinuation
	driver.HierarchyChildrenExcludingReader
	driver.HierarchyChildrenReader
	driver.HierarchySourceWriter
	driver.InverseSourceLinksReader
	driver.NameRegistryReader
	driver.NativeAllocationReceiptReader
	driver.NativeHeadRecordScanner
	driver.NativeImportReceiptReader
	driver.NativeVersionScanner
	driver.NoopCommitter
	driver.NumericChildReader
	driver.ParentCounterContinuation
	driver.ParentCounterReader
	driver.ProjectGraphSourceWriter
	driver.ScopeReadyReader
	driver.SelectionReader
	retainedInventory
}

// retainedInventory is the retained-history inventory both engines'
// transactions expose (asserted ad hoc by the scope rehearsal).
type retainedInventory interface {
	VisitRetainedVersionRefs(context.Context, func(model.Ref, string) error) error
	RetainedImageDigest(context.Context) (string, error)
}

// sqliteOnlyTx is the SQLite transaction's reader surface beyond fullTx
// (driver.DerivedPrefixReader, driver.NativeHeadRecordReader and
// driver.NativeReverseReceiptReader).
type sqliteOnlyTx interface {
	DerivedRowsForPrefixes(context.Context, driver.DerivedTable, []string) ([]driver.DerivedRow, error)
	GetNativeHeadRecords(context.Context, []driver.Ref) ([]driver.Record, error)
	ReadNativeReverseReceipt(context.Context, string, string, string, string, func(driver.Ref) bool) (*driver.IdempotencyRecord, error)
}

// postgresOnlyTx is the PostgreSQL transaction's reader surface beyond
// fullTx (the driver's source recovery receipt reader).
type postgresOnlyTx interface {
	ReadSourceRecoveryReceipt(context.Context, string, string, string, string) (*driver.IdempotencyRecord, error)
}

// instrTxSQLite and instrTxPostgres add each engine's own reader surface to
// the instrumented transaction, so a capability check sees exactly what the
// real transaction offers.
type instrTxSQLite struct {
	*instrTx
	sqliteOnlyTx
}

type instrTxPostgres struct {
	*instrTx
	postgresOnlyTx
}

// offlineTxMethods are the offline restore and history transaction methods
// the wrapper deliberately does not forward.
var offlineTxMethods = map[string]bool{
	"BindSourcePlaneImport": true, "CommitOfflineHistory": true, "PrepareNativeRestore": true, "PrepareOfflineHistory": true,
	"PrepareOfflineRestore": true, "PrepareRestoreImport": true, "PrepareSourcePlaneHistory": true, "PrepareSourcePlaneImport": true,
	"RestoreNativeAllocators": true, "StageNativeHistory": true, "StageNativeRestoreBlobs": true, "StageNativeRestoreCheckpoint": true,
	"StageOfflineHistoryBlobs": true, "UseNativeRestoreRecordSpool": true,
}

// errTripwire refuses a store-level call made while a write transaction is
// open: V1 forbids store or pool reads inside a write transaction.
var errTripwire = errors.New("v1compose tripwire: store-level call while a write transaction is open")

// storeCall is one store-level call. A call made while a write transaction
// was open is a violation; it carries the open transactions, whether one of
// them belongs to the same request, and the calling frames.
type storeCall struct {
	Seq         uint64   `json:"seq"`
	Op          string   `json:"op"`
	Request     string   `json:"request,omitempty"`
	Connection  string   `json:"connection,omitempty"`
	OpenTx      []uint64 `json:"openTx,omitempty"`
	OpenPhases  []string `json:"openPhases,omitempty"`
	SameRequest bool     `json:"sameRequest,omitempty"`
	// SameGoroutine reports that the call ran on the goroutine that opened
	// one of the open transactions.
	SameGoroutine bool `json:"sameGoroutine,omitempty"`
	// Concurrent marks a call recorded, not refused, in concurrent-reader
	// mode: it belongs to no open transaction's request or goroutine.
	Concurrent bool     `json:"concurrent,omitempty"`
	Stack      []string `json:"stack,omitempty"`
}

// txRecord is one write transaction opened through the wrapper.
type txRecord struct {
	ID         uint64   `json:"id"`
	Goroutine  uint64   `json:"goroutine,omitempty"`
	Request    string   `json:"request,omitempty"`
	Connection string   `json:"connection,omitempty"`
	Phases     []string `json:"phases"`
	Staged     []string `json:"staged,omitempty"`
	Outcome    string   `json:"outcome"`
}

// storeLog is the evidence summary of one wrapper.
type storeLog struct {
	Strict       bool           `json:"strict"`
	Calls        int            `json:"calls"`
	CallsByOp    map[string]int `json:"callsByOp"`
	Violations   []storeCall    `json:"violations"`
	Transactions []txRecord     `json:"transactions"`
	Faults       []string       `json:"faults,omitempty"`
	Acknowledged int            `json:"acknowledgedControlViolations"`
	// ConcurrentReaders and ConcurrentCalls report concurrent-reader mode
	// and every call it recorded without refusing.
	ConcurrentReaders bool        `json:"concurrentReadersAllowed,omitempty"`
	ConcurrentCalls   []storeCall `json:"concurrentCalls,omitempty"`
}

// instrStore wraps the real store for every host component. It records
// every store-level call with the owner's request attribution
// (publication.RequestFrom), tracks each write transaction from Write until
// it commits or is rolled back or closed, and refuses (strict) any
// store-level call made while a transaction is open. It can inject one
// indeterminate commit outcome: the commit publishes and the reply is lost.
//
// Strict mode is global, not per request: a cell must drive the host
// sequentially, with no open watch streams, while the wrapper is strict.
// The full-host cells serve a live watch, whose manager reads the store on
// its own goroutine while other requests write. They use concurrent-reader
// mode: a call is a violation (refused when strict) when it carries the
// request of an open transaction or runs on the goroutine that opened one;
// any other call made while a transaction is open belongs to a concurrent
// reader and is recorded (concurrentCalls), not refused. A writer that hands
// a store-level read to another goroutine with a context stripped of its
// request would not be attributed in that mode.
// Reads through a driver.Reader opened before the transaction are not
// intercepted; no protected writer or owner journal path holds a Reader
// across its transaction. A cell that deliberately provokes violations
// (C6's controls) acknowledges them; the evidence fails a cell with any
// unacknowledged violation on any wrapper it created.
type instrStore struct {
	fullStore
	strict bool
	// concurrentReaders selects concurrent-reader mode (full-host cells).
	concurrentReaders bool

	mu         sync.Mutex
	seq        uint64
	nextTx     uint64
	open       map[uint64]*txRecord
	done       []txRecord
	calls      []storeCall
	violations []storeCall
	concurrent []storeCall
	byOp       map[string]int
	fault      func(staged []string) bool
	faults     []string
	// acknowledged counts deliberate violations provoked by a control.
	acknowledged int
	// slow is the fence defect probe's read delay (slowAfterCommit): the
	// request identity it applies to, the delay, whether one of that
	// request's write transactions has committed, and the delayed calls.
	slowRequest string
	slowDelay   time.Duration
	slowActive  bool
	slowed      []storeCall
}

func newInstrStore(t *testing.T, inner driver.Store) *instrStore {
	t.Helper()
	full, ok := inner.(fullStore)
	if !ok {
		t.Fatalf("store %T lacks the shared driver surface", inner)
	}
	return &instrStore{fullStore: full, strict: true, open: map[uint64]*txRecord{}, byOp: map[string]int{}}
}

// enter records one store-level call and refuses it in strict mode while any
// write transaction is open.
func (s *instrStore) enter(ctx context.Context, op string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	s.byOp[op]++
	call := storeCall{Seq: s.seq, Op: op, Request: publication.RequestFrom(ctx), Connection: publication.ConnectionFrom(ctx)}
	if len(s.open) == 0 {
		s.calls = append(s.calls, call)
		return nil
	}
	goroutine := goroutineID()
	for id, tx := range s.open {
		call.OpenTx = append(call.OpenTx, id)
		call.OpenPhases = append(call.OpenPhases, fmt.Sprintf("%d:%s", id, tx.Phases[len(tx.Phases)-1]))
		if tx.Request != "" && tx.Request == call.Request {
			call.SameRequest = true
		}
		if tx.Goroutine != 0 && tx.Goroutine == goroutine {
			call.SameGoroutine = true
		}
	}
	sort.Slice(call.OpenTx, func(i, j int) bool { return call.OpenTx[i] < call.OpenTx[j] })
	sort.Strings(call.OpenPhases)
	call.Stack = callers()
	if s.concurrentReaders && !call.SameRequest && !call.SameGoroutine {
		call.Concurrent = true
		s.calls = append(s.calls, call)
		s.concurrent = append(s.concurrent, call)
		return nil
	}
	s.calls = append(s.calls, call)
	s.violations = append(s.violations, call)
	if s.strict {
		return fmt.Errorf("%w: %s", errTripwire, op)
	}
	return nil
}

// callers returns the repository frames of the current call stack.
func callers() []string {
	pcs := make([]uintptr, 48)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var out []string
	for {
		frame, more := frames.Next()
		if strings.Contains(frame.Function, "buildbetter-app/plugs/") {
			file := frame.File
			if i := strings.Index(file, "/internal/"); i >= 0 {
				file = file[i+1:]
			}
			out = append(out, fmt.Sprintf("%s %s:%d", frame.Function[strings.LastIndex(frame.Function, "/")+1:], file, frame.Line))
		}
		if !more || len(out) == 16 {
			break
		}
	}
	return out
}

func (s *instrStore) register(ctx context.Context, tx fullTx) *instrTx {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextTx++
	id := s.nextTx
	s.open[id] = &txRecord{ID: id, Goroutine: goroutineID(), Request: publication.RequestFrom(ctx), Connection: publication.ConnectionFrom(ctx), Phases: []string{"open"}}
	return &instrTx{fullTx: tx, store: s, id: id}
}

func (s *instrStore) phase(id uint64, phase string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tx := s.open[id]; tx != nil {
		tx.Phases = append(tx.Phases, phase)
	}
}

func (s *instrStore) staged(id uint64, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tx := s.open[id]; tx != nil {
		tx.Staged = append(tx.Staged, key)
	}
}

func (s *instrStore) end(id uint64, outcome string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tx := s.open[id]; tx != nil {
		tx.Outcome = outcome
		s.done = append(s.done, *tx)
		delete(s.open, id)
		if outcome == "committed" && tx.Request != "" && tx.Request == s.slowRequest {
			s.slowActive = true
		}
	}
}

// slowAfterCommit arms the fence defect probe's read delay for one request
// identity: once a write transaction of request has committed, every later
// LoadCheckpoint carrying request waits delay, or returns its context's
// error when the context ends first, as a store whose reads outlast the
// caller's deadline does. The request's own reads before its commit are
// untouched. An empty request disarms it; it returns the calls it delayed.
func (s *instrStore) slowAfterCommit(request string, delay time.Duration) []storeCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	slowed := s.slowed
	s.slowRequest, s.slowDelay, s.slowActive, s.slowed = request, delay, false, nil
	return slowed
}

// slowFor returns the armed delay when ctx carries the slowed request after
// its commit, and records the call.
func (s *instrStore) slowFor(ctx context.Context, op string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	request := publication.RequestFrom(ctx)
	if !s.slowActive || request == "" || request != s.slowRequest {
		return 0
	}
	s.slowed = append(s.slowed, storeCall{Op: op, Request: request, Connection: publication.ConnectionFrom(ctx)})
	return s.slowDelay
}

// armIndeterminate makes the next commit of a transaction whose staged keys
// match publish and then report an indeterminate outcome.
func (s *instrStore) armIndeterminate(match func(staged []string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fault = match
}

func (s *instrStore) takeFault(id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx := s.open[id]
	if s.fault == nil || tx == nil || !s.fault(tx.Staged) {
		return false
	}
	s.fault = nil
	s.faults = append(s.faults, fmt.Sprintf("tx %d (request %q, staged %v): published, then reported indeterminate", id, tx.Request, tx.Staged))
	return true
}

// acknowledge records n deliberate violations provoked by a control.
func (s *instrStore) acknowledge(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acknowledged += n
}

// unacknowledged returns the violations beyond those acknowledged.
func (s *instrStore) unacknowledged() []storeCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.violations) <= s.acknowledged {
		return nil
	}
	return append([]storeCall(nil), s.violations...)
}

// openCount reports how many transactions are open now.
func (s *instrStore) openCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.open)
}

// mark and since give the violations and transactions after a point.
func (s *instrStore) mark() (calls, txs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls), len(s.done)
}

func (s *instrStore) since(calls, txs int) ([]storeCall, []storeCall, []txRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var violations []storeCall
	for _, call := range s.calls[calls:] {
		if len(call.OpenTx) != 0 {
			violations = append(violations, call)
		}
	}
	return append([]storeCall(nil), s.calls[calls:]...), violations, append([]txRecord(nil), s.done[txs:]...)
}

func (s *instrStore) log() storeLog {
	s.mu.Lock()
	defer s.mu.Unlock()
	byOp := map[string]int{}
	for op, n := range s.byOp {
		byOp[op] = n
	}
	txs := append([]txRecord(nil), s.done...)
	for _, tx := range s.open {
		open := *tx
		open.Outcome = "open-at-log"
		txs = append(txs, open)
	}
	return storeLog{Strict: s.strict, Calls: len(s.calls), CallsByOp: byOp, Violations: append([]storeCall{}, s.violations...), Transactions: txs, Faults: append([]string{}, s.faults...), Acknowledged: s.acknowledged,
		ConcurrentReaders: s.concurrentReaders, ConcurrentCalls: append([]storeCall(nil), s.concurrent...)}
}

// goroutineID returns the current goroutine's ID from its stack header
// ("goroutine N [...]"), or zero when it cannot be read.
func goroutineID() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	fields := strings.Fields(strings.TrimPrefix(string(buf[:n]), "goroutine "))
	if len(fields) == 0 {
		return 0
	}
	id, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0
	}
	return id
}

func (s *instrStore) Meta(ctx context.Context) (driver.Meta, error) {
	if err := s.enter(ctx, "Meta"); err != nil {
		return driver.Meta{}, err
	}
	return s.fullStore.Meta(ctx)
}

func (s *instrStore) Migrate(ctx context.Context, to driver.SchemaVersion) (driver.MigrationReport, error) {
	if err := s.enter(ctx, "Migrate"); err != nil {
		return driver.MigrationReport{}, err
	}
	return s.fullStore.Migrate(ctx, to)
}

func (s *instrStore) Lease(ctx context.Context, holder string, ttl time.Duration) (driver.ActiveLease, error) {
	if err := s.enter(ctx, "Lease"); err != nil {
		return nil, err
	}
	return s.fullStore.Lease(ctx, holder, ttl)
}

func (s *instrStore) Health(ctx context.Context) (driver.StoreHealth, error) {
	if err := s.enter(ctx, "Health"); err != nil {
		return driver.StoreHealth{}, err
	}
	return s.fullStore.Health(ctx)
}

func (s *instrStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	if err := s.enter(ctx, "Read"); err != nil {
		return nil, err
	}
	return s.fullStore.Read(ctx, view)
}

func (s *instrStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	if err := s.enter(ctx, "Write"); err != nil {
		return nil, err
	}
	tx, err := s.fullStore.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	full, ok := tx.(fullTx)
	if !ok {
		_ = tx.Close()
		return nil, fmt.Errorf("v1compose instrumented store: %T lacks the online transaction surface", tx)
	}
	base := s.register(ctx, full)
	switch extra := tx.(type) {
	case sqliteOnlyTx:
		return &instrTxSQLite{instrTx: base, sqliteOnlyTx: extra}, nil
	case postgresOnlyTx:
		return &instrTxPostgres{instrTx: base, postgresOnlyTx: extra}, nil
	}
	return base, nil
}

func (s *instrStore) Close() error {
	if err := s.enter(context.Background(), "Close"); err != nil {
		return err
	}
	return s.fullStore.Close()
}

func (s *instrStore) BuildGraphSourceIndexes(ctx context.Context, lease driver.ActiveLease, decode driver.GraphSourceDecoder) error {
	if err := s.enter(ctx, "BuildGraphSourceIndexes"); err != nil {
		return err
	}
	return s.fullStore.BuildGraphSourceIndexes(ctx, lease, decode)
}

func (s *instrStore) CurrentCheckpointGenerations(ctx context.Context) (driver.Meta, map[string]uint64, error) {
	if err := s.enter(ctx, "CurrentCheckpointGenerations"); err != nil {
		return driver.Meta{}, nil, err
	}
	return s.fullStore.CurrentCheckpointGenerations(ctx)
}

func (s *instrStore) FinalizeResponse(ctx context.Context, lease driver.ActiveLease, principal, agent, method, key string, revision model.Revision, warnings []model.Warning) error {
	if err := s.enter(ctx, "FinalizeResponse"); err != nil {
		return err
	}
	return s.fullStore.FinalizeResponse(ctx, lease, principal, agent, method, key, revision, warnings)
}

func (s *instrStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	if err := s.enter(ctx, "LoadCheckpoint"); err != nil {
		return driver.Checkpoint{}, err
	}
	if delay := s.slowFor(ctx, "LoadCheckpoint"); delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return driver.Checkpoint{}, ctx.Err()
		}
	}
	return s.fullStore.LoadCheckpoint(ctx, key)
}

func (s *instrStore) LookupCoreSession(ctx context.Context, id string) (driver.CoreSessionRecord, error) {
	if err := s.enter(ctx, "LookupCoreSession"); err != nil {
		return driver.CoreSessionRecord{}, err
	}
	return s.fullStore.LookupCoreSession(ctx, id)
}

func (s *instrStore) PutCoreSession(ctx context.Context, value driver.CoreSessionRecord, now time.Time, max int) error {
	if err := s.enter(ctx, "PutCoreSession"); err != nil {
		return err
	}
	return s.fullStore.PutCoreSession(ctx, value, now, max)
}

func (s *instrStore) ReadCheckpointInventory(ctx context.Context, view driver.View) (driver.CheckpointInventory, error) {
	if err := s.enter(ctx, "ReadCheckpointInventory"); err != nil {
		return nil, err
	}
	return s.fullStore.ReadCheckpointInventory(ctx, view)
}

func (s *instrStore) ReadCheckpointInventoryMetadata(ctx context.Context, view driver.View) (driver.CheckpointInventory, error) {
	if err := s.enter(ctx, "ReadCheckpointInventoryMetadata"); err != nil {
		return nil, err
	}
	return s.fullStore.ReadCheckpointInventoryMetadata(ctx, view)
}

func (s *instrStore) ReadSourcePlaneSnapshot(ctx context.Context, view driver.View, namespaces []string) (driver.SourcePlaneSnapshot, error) {
	if err := s.enter(ctx, "ReadSourcePlaneSnapshot"); err != nil {
		return nil, err
	}
	return s.fullStore.ReadSourcePlaneSnapshot(ctx, view, namespaces)
}

func (s *instrStore) ReadSourcePlaneSnapshotMetadata(ctx context.Context, view driver.View, namespaces []string) (driver.SourcePlaneSnapshot, error) {
	if err := s.enter(ctx, "ReadSourcePlaneSnapshotMetadata"); err != nil {
		return nil, err
	}
	return s.fullStore.ReadSourcePlaneSnapshotMetadata(ctx, view, namespaces)
}

func (s *instrStore) RevokeCoreSession(ctx context.Context, id string) (bool, error) {
	if err := s.enter(ctx, "RevokeCoreSession"); err != nil {
		return false, err
	}
	return s.fullStore.RevokeCoreSession(ctx, id)
}

func (s *instrStore) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte) (driver.Checkpoint, error) {
	if err := s.enter(ctx, "SaveCheckpoint"); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.fullStore.SaveCheckpoint(ctx, lease, key, expected, payload)
}

func (s *instrStore) SaveCheckpointAtHead(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte, head driver.CoreSnapshotExpectation) (driver.Checkpoint, error) {
	if err := s.enter(ctx, "SaveCheckpointAtHead"); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.fullStore.SaveCheckpointAtHead(ctx, lease, key, expected, payload, head)
}

func (s *instrStore) SaveCheckpointIfRecord(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte, ref driver.Ref, revision model.Revision, incarnation string) (driver.Checkpoint, error) {
	if err := s.enter(ctx, "SaveCheckpointIfRecord"); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.fullStore.SaveCheckpointIfRecord(ctx, lease, key, expected, payload, ref, revision, incarnation)
}

// instrTx forwards the online transaction surface and reports its phases
// and end to the wrapper. A transaction stays open after a failed commit
// until its owner rolls it back or closes it.
type instrTx struct {
	fullTx
	store *instrStore
	id    uint64
}

// realTx returns the wrapped engine transaction (surface test only).
func (t *instrTx) realTx() fullTx { return t.fullTx }

func (t *instrTx) Lock(ctx context.Context, requests []driver.LockRequest) ([]driver.LockState, error) {
	t.store.phase(t.id, "lock")
	return t.fullTx.Lock(ctx, requests)
}

func (t *instrTx) Head(ctx context.Context) (model.Revision, error) {
	t.store.phase(t.id, "head")
	return t.fullTx.Head(ctx)
}

func (t *instrTx) StageCheckpoint(ctx context.Context, key string, generation uint64, payload []byte) error {
	t.store.staged(t.id, key)
	return t.fullTx.StageCheckpoint(ctx, key, generation, payload)
}

func (t *instrTx) CommitNoop(ctx context.Context, header driver.ChangesetHeader) (model.Commit, error) {
	t.store.phase(t.id, "commit")
	if t.store.takeFault(t.id) {
		if _, err := t.fullTx.CommitNoop(ctx, header); err != nil {
			return model.Commit{}, err
		}
		t.store.end(t.id, "published-reply-lost")
		return model.Commit{}, driver.ErrIndeterminate{}
	}
	commit, err := t.fullTx.CommitNoop(ctx, header)
	if err == nil {
		t.store.end(t.id, "committed")
	} else {
		t.store.phase(t.id, "commit-error")
	}
	return commit, err
}

func (t *instrTx) Commit(ctx context.Context, header driver.ChangesetHeader) (model.Changeset, error) {
	t.store.phase(t.id, "commit")
	changeset, err := t.fullTx.Commit(ctx, header)
	if err == nil {
		t.store.end(t.id, "committed")
	} else {
		t.store.phase(t.id, "commit-error")
	}
	return changeset, err
}

func (t *instrTx) Rollback(ctx context.Context) error {
	err := t.fullTx.Rollback(ctx)
	t.store.end(t.id, "rolled-back")
	return err
}

func (t *instrTx) Close() error {
	err := t.fullTx.Close()
	t.store.end(t.id, "closed")
	return err
}

// TestInstrumentedTransactionForwardsSurface pins the wrapper's transaction
// method set against both real engines: every exported method of the real
// SQLite and PostgreSQL transaction is forwarded by the wrapper Write returns
// for that engine, except the offline restore and history methods, so the
// instrumented host never silently loses a capability.
func TestInstrumentedTransactionForwardsSurface(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ctx := context.Background()
		raw, err := e.open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		lease, err := raw.Lease(ctx, "v1-compose-surface", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Release(ctx)
		store := newInstrStore(t, raw)
		wrapped, err := store.Write(ctx, lease)
		if err != nil {
			t.Fatal(err)
		}
		defer wrapped.Close()
		real := wrapped.(interface{ realTx() fullTx }).realTx()
		have := map[string]bool{}
		wrappedType := reflect.TypeOf(wrapped)
		for i := 0; i < wrappedType.NumMethod(); i++ {
			have[wrappedType.Method(i).Name] = true
		}
		var missing []string
		realType := reflect.TypeOf(real)
		for i := 0; i < realType.NumMethod(); i++ {
			name := realType.Method(i).Name
			if !have[name] && !offlineTxMethods[name] {
				missing = append(missing, name)
			}
		}
		if len(missing) != 0 {
			t.Fatalf("the instrumented %s transaction (%T) hides methods of %T: %v", e.name, wrapped, real, missing)
		}
	})
}

// TestInstrStoreAttributesConcurrentReaders pins the wrapper's two modes
// while a write transaction is open. The global strict mode refuses a
// store-level call from any goroutine. Concurrent-reader mode (the full-host
// cells) refuses a call on the transaction's goroutine or carrying its
// request, and records a call from another goroutine without refusing it.
func TestInstrStoreAttributesConcurrentReaders(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ctx := context.Background()
		raw, err := e.open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		lease, err := raw.Lease(ctx, "v1-compose-attribution", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Release(ctx)
		for _, concurrent := range []bool{false, true} {
			store := newInstrStore(t, raw)
			store.concurrentReaders = concurrent
			request := publication.WithRequest(ctx, "attribution-request")
			tx, err := store.Write(request, lease)
			if err != nil {
				t.Fatal(err)
			}
			// From another goroutine: wait until the wrapper has recorded the
			// call while the transaction is open (the inner store may wait for
			// that transaction), and collect the result after it ends.
			elsewhere := func(callCtx context.Context) chan error {
				before, _ := store.mark()
				done := make(chan error, 1)
				go func() {
					_, err := store.Meta(callCtx)
					done <- err
				}()
				deadline := time.Now().Add(10 * time.Second)
				for calls, _ := store.mark(); calls == before; calls, _ = store.mark() {
					if time.Now().After(deadline) {
						t.Fatal("the call from another goroutine was never recorded")
					}
					time.Sleep(time.Millisecond)
				}
				return done
			}
			result := func(done chan error) error {
				select {
				case err := <-done:
					return err
				case <-time.After(30 * time.Second):
					t.Fatal("the call from another goroutine never returned")
					return nil
				}
			}
			_, onGoroutine := store.Meta(ctx)
			withRequestDone := elsewhere(request)
			otherGoroutineDone := elsewhere(ctx)
			_ = tx.Close()
			withRequest, otherGoroutine := result(withRequestDone), result(otherGoroutineDone)
			log := store.log()
			if !errors.Is(onGoroutine, errTripwire) || !errors.Is(withRequest, errTripwire) {
				t.Fatalf("concurrent=%v: the transaction's own goroutine (%v) and request (%v) were not refused", concurrent, onGoroutine, withRequest)
			}
			switch {
			case !concurrent && (!errors.Is(otherGoroutine, errTripwire) || len(log.Violations) != 3 || len(log.ConcurrentCalls) != 0):
				t.Fatalf("global strict: another goroutine %v, violations %d, concurrent %d", otherGoroutine, len(log.Violations), len(log.ConcurrentCalls))
			case concurrent && (otherGoroutine != nil || len(log.Violations) != 2 || len(log.ConcurrentCalls) != 1 || !log.ConcurrentCalls[0].Concurrent ||
				log.ConcurrentCalls[0].SameRequest || log.ConcurrentCalls[0].SameGoroutine || len(log.ConcurrentCalls[0].OpenTx) != 1):
				t.Fatalf("concurrent readers: another goroutine %v, violations %+v, concurrent %+v", otherGoroutine, log.Violations, log.ConcurrentCalls)
			}
			if !log.Violations[0].SameGoroutine || !log.Violations[1].SameRequest || log.Violations[1].SameGoroutine {
				t.Fatalf("concurrent=%v: attribution %+v", concurrent, log.Violations)
			}
		}
	})
}

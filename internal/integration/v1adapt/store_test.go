package v1adapt_test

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

// The AD4 store wrapper, copied from the v1compose cells
// (internal/integration/v1compose/store_test.go, the C6 strict mode),
// without the fault injection and the concurrent-reader mode: AD4 injects
// no fault, and its host serves no watch stream, so every store-level call
// made while a write transaction is open is a violation and is refused.

// fullStore is the exported store surface shared by the SQLite and
// PostgreSQL drivers. The wrapper satisfies exactly the optional interfaces
// the real store does.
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
// which no composed host path uses. TestAD4WrapperForwardsTransactionSurface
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
// transactions expose.
type retainedInventory interface {
	VisitRetainedVersionRefs(context.Context, func(model.Ref, string) error) error
	RetainedImageDigest(context.Context) (string, error)
}

// sqliteOnlyTx is the SQLite transaction's reader surface beyond fullTx.
type sqliteOnlyTx interface {
	DerivedRowsForPrefixes(context.Context, driver.DerivedTable, []string) ([]driver.DerivedRow, error)
	GetNativeHeadRecords(context.Context, []driver.Ref) ([]driver.Record, error)
	ReadNativeReverseReceipt(context.Context, string, string, string, string, func(driver.Ref) bool) (*driver.IdempotencyRecord, error)
}

// postgresOnlyTx is the PostgreSQL transaction's reader surface beyond
// fullTx.
type postgresOnlyTx interface {
	ReadSourceRecoveryReceipt(context.Context, string, string, string, string) (*driver.IdempotencyRecord, error)
}

// instrTxSQLite and instrTxPostgres add each engine's own reader surface to
// the wrapped transaction, so a capability check sees exactly what the real
// transaction offers.
type instrTxSQLite struct {
	*instrTx
	sqliteOnlyTx
}

type instrTxPostgres struct {
	*instrTx
	postgresOnlyTx
}

// offlineTxMethods are the offline restore and history transaction methods
// the wrapper deliberately does not forward; they are the only methods it
// may leave out.
var offlineTxMethods = map[string]bool{
	"BindSourcePlaneImport": true, "CommitOfflineHistory": true, "PrepareNativeRestore": true, "PrepareOfflineHistory": true,
	"PrepareOfflineRestore": true, "PrepareRestoreImport": true, "PrepareSourcePlaneHistory": true, "PrepareSourcePlaneImport": true,
	"RestoreNativeAllocators": true, "StageNativeHistory": true, "StageNativeRestoreBlobs": true, "StageNativeRestoreCheckpoint": true,
	"StageOfflineHistoryBlobs": true, "UseNativeRestoreRecordSpool": true,
}

// errTripwire refuses a store-level call made while a write transaction is
// open: V1 forbids store or pool reads inside a write transaction.
var errTripwire = errors.New("v1adapt tripwire: store-level call while a write transaction is open")

// storeCall is one store-level call. A call made while a write transaction
// was open is a violation; it carries the open transactions and their
// phases, whether one of them belongs to the same request, and the calling
// function names (no arguments, no credentials).
type storeCall struct {
	Seq           uint64   `json:"seq"`
	Op            string   `json:"op"`
	Key           string   `json:"key,omitempty"`
	Label         string   `json:"label"`
	Request       string   `json:"request,omitempty"`
	OpenTx        []uint64 `json:"openTx,omitempty"`
	OpenPhases    []string `json:"openPhases,omitempty"`
	SameRequest   bool     `json:"sameRequest,omitempty"`
	SameGoroutine bool     `json:"sameGoroutine,omitempty"`
	Stack         []string `json:"stack,omitempty"`
}

// txRecord is one write transaction opened through the wrapper.
type txRecord struct {
	ID        uint64   `json:"id"`
	Goroutine uint64   `json:"goroutine,omitempty"`
	Label     string   `json:"label"`
	Request   string   `json:"request,omitempty"`
	Phases    []string `json:"phases"`
	Commit    string   `json:"commit,omitempty"`
	Staged    []string `json:"staged,omitempty"`
	Guarded   []string `json:"guarded,omitempty"`
	Outcome   string   `json:"outcome"`
	// WriteSeq is the sequence number of this transaction's own Write
	// call; every store-level call before it has a smaller one.
	WriteSeq uint64 `json:"writeSeq"`
}

// storeLog is the evidence summary of one wrapper.
type storeLog struct {
	Strict       bool           `json:"strict"`
	Calls        []storeCall    `json:"calls"`
	CallsByOp    map[string]int `json:"callsByOp"`
	Violations   []storeCall    `json:"violations"`
	Transactions []txRecord     `json:"transactions"`
	Acknowledged int            `json:"acknowledgedControlViolations"`
}

// instrStore wraps the real store for every host component. It records
// every store-level call with the owner's request attribution
// (publication.RequestFrom) and the fixture's current label, tracks each
// write transaction from Write until it commits or is rolled back or
// closed, and refuses any store-level call made while a transaction is
// open, from any goroutine (strict mode is global: the cell drives the host
// sequentially and opens no watch stream). Reads through a driver.Reader
// opened before a transaction are not store-level calls and are not
// intercepted. A control that provokes violations on purpose acknowledges
// them; any other violation fails the cell.
type instrStore struct {
	fullStore

	mu           sync.Mutex
	label        string
	seq          uint64
	nextTx       uint64
	open         map[uint64]*txRecord
	done         []txRecord
	calls        []storeCall
	violations   []storeCall
	byOp         map[string]int
	acknowledged int
}

func newInstrStore(t *testing.T, inner driver.Store) *instrStore {
	t.Helper()
	full, ok := inner.(fullStore)
	if !ok {
		t.Fatalf("store %T lacks the shared driver surface", inner)
	}
	return &instrStore{fullStore: full, open: map[uint64]*txRecord{}, byOp: map[string]int{}}
}

// setLabel names the fixture phase of the calls that follow.
func (s *instrStore) setLabel(label string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.label = label
}

// enter records one store-level call and refuses it while any write
// transaction is open.
func (s *instrStore) enter(ctx context.Context, op, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	s.byOp[op]++
	call := storeCall{Seq: s.seq, Op: op, Key: key, Label: s.label, Request: publication.RequestFrom(ctx)}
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
	s.calls = append(s.calls, call)
	s.violations = append(s.violations, call)
	return fmt.Errorf("%w: %s", errTripwire, op)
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
	s.open[id] = &txRecord{ID: id, Goroutine: goroutineID(), Label: s.label, Request: publication.RequestFrom(ctx), Phases: []string{"open"}, WriteSeq: s.seq}
	return &instrTx{fullTx: tx, store: s, id: id}
}

func (s *instrStore) phase(id uint64, phase string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tx := s.open[id]; tx != nil {
		tx.Phases = append(tx.Phases, phase)
	}
}

func (s *instrStore) commitKind(id uint64, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tx := s.open[id]; tx != nil {
		tx.Commit = kind
	}
}

func (s *instrStore) staged(id uint64, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tx := s.open[id]; tx != nil {
		tx.Staged = append(tx.Staged, key)
	}
}

func (s *instrStore) guarded(id uint64, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tx := s.open[id]; tx != nil {
		tx.Guarded = append(tx.Guarded, key)
	}
}

func (s *instrStore) end(id uint64, outcome string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tx := s.open[id]; tx != nil {
		tx.Outcome = outcome
		s.done = append(s.done, *tx)
		delete(s.open, id)
	}
}

// acknowledge records n deliberate violations provoked by a control.
func (s *instrStore) acknowledge(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acknowledged += n
}

// openCount reports how many transactions are open now.
func (s *instrStore) openCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.open)
}

// mark and since give the calls, violations and ended transactions after a
// point.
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
	return storeLog{Strict: true, Calls: append([]storeCall{}, s.calls...), CallsByOp: byOp, Violations: append([]storeCall{}, s.violations...),
		Transactions: txs, Acknowledged: s.acknowledged}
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
	if err := s.enter(ctx, "Meta", ""); err != nil {
		return driver.Meta{}, err
	}
	return s.fullStore.Meta(ctx)
}

func (s *instrStore) Migrate(ctx context.Context, to driver.SchemaVersion) (driver.MigrationReport, error) {
	if err := s.enter(ctx, "Migrate", ""); err != nil {
		return driver.MigrationReport{}, err
	}
	return s.fullStore.Migrate(ctx, to)
}

func (s *instrStore) Lease(ctx context.Context, holder string, ttl time.Duration) (driver.ActiveLease, error) {
	if err := s.enter(ctx, "Lease", ""); err != nil {
		return nil, err
	}
	return s.fullStore.Lease(ctx, holder, ttl)
}

func (s *instrStore) Health(ctx context.Context) (driver.StoreHealth, error) {
	if err := s.enter(ctx, "Health", ""); err != nil {
		return driver.StoreHealth{}, err
	}
	return s.fullStore.Health(ctx)
}

func (s *instrStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	if err := s.enter(ctx, "Read", ""); err != nil {
		return nil, err
	}
	return s.fullStore.Read(ctx, view)
}

func (s *instrStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	if err := s.enter(ctx, "Write", ""); err != nil {
		return nil, err
	}
	tx, err := s.fullStore.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	full, ok := tx.(fullTx)
	if !ok {
		_ = tx.Close()
		return nil, fmt.Errorf("v1adapt instrumented store: %T lacks the online transaction surface", tx)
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
	if err := s.enter(context.Background(), "Close", ""); err != nil {
		return err
	}
	return s.fullStore.Close()
}

func (s *instrStore) BuildGraphSourceIndexes(ctx context.Context, lease driver.ActiveLease, decode driver.GraphSourceDecoder) error {
	if err := s.enter(ctx, "BuildGraphSourceIndexes", ""); err != nil {
		return err
	}
	return s.fullStore.BuildGraphSourceIndexes(ctx, lease, decode)
}

func (s *instrStore) CurrentCheckpointGenerations(ctx context.Context) (driver.Meta, map[string]uint64, error) {
	if err := s.enter(ctx, "CurrentCheckpointGenerations", ""); err != nil {
		return driver.Meta{}, nil, err
	}
	return s.fullStore.CurrentCheckpointGenerations(ctx)
}

func (s *instrStore) FinalizeResponse(ctx context.Context, lease driver.ActiveLease, principal, agent, method, key string, revision model.Revision, warnings []model.Warning) error {
	if err := s.enter(ctx, "FinalizeResponse", ""); err != nil {
		return err
	}
	return s.fullStore.FinalizeResponse(ctx, lease, principal, agent, method, key, revision, warnings)
}

func (s *instrStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	if err := s.enter(ctx, "LoadCheckpoint", key); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.fullStore.LoadCheckpoint(ctx, key)
}

func (s *instrStore) LookupCoreSession(ctx context.Context, id string) (driver.CoreSessionRecord, error) {
	if err := s.enter(ctx, "LookupCoreSession", ""); err != nil {
		return driver.CoreSessionRecord{}, err
	}
	return s.fullStore.LookupCoreSession(ctx, id)
}

func (s *instrStore) PutCoreSession(ctx context.Context, value driver.CoreSessionRecord, now time.Time, max int) error {
	if err := s.enter(ctx, "PutCoreSession", ""); err != nil {
		return err
	}
	return s.fullStore.PutCoreSession(ctx, value, now, max)
}

func (s *instrStore) ReadCheckpointInventory(ctx context.Context, view driver.View) (driver.CheckpointInventory, error) {
	if err := s.enter(ctx, "ReadCheckpointInventory", ""); err != nil {
		return nil, err
	}
	return s.fullStore.ReadCheckpointInventory(ctx, view)
}

func (s *instrStore) ReadCheckpointInventoryMetadata(ctx context.Context, view driver.View) (driver.CheckpointInventory, error) {
	if err := s.enter(ctx, "ReadCheckpointInventoryMetadata", ""); err != nil {
		return nil, err
	}
	return s.fullStore.ReadCheckpointInventoryMetadata(ctx, view)
}

func (s *instrStore) ReadSourcePlaneSnapshot(ctx context.Context, view driver.View, namespaces []string) (driver.SourcePlaneSnapshot, error) {
	if err := s.enter(ctx, "ReadSourcePlaneSnapshot", ""); err != nil {
		return nil, err
	}
	return s.fullStore.ReadSourcePlaneSnapshot(ctx, view, namespaces)
}

func (s *instrStore) ReadSourcePlaneSnapshotMetadata(ctx context.Context, view driver.View, namespaces []string) (driver.SourcePlaneSnapshot, error) {
	if err := s.enter(ctx, "ReadSourcePlaneSnapshotMetadata", ""); err != nil {
		return nil, err
	}
	return s.fullStore.ReadSourcePlaneSnapshotMetadata(ctx, view, namespaces)
}

func (s *instrStore) RevokeCoreSession(ctx context.Context, id string) (bool, error) {
	if err := s.enter(ctx, "RevokeCoreSession", ""); err != nil {
		return false, err
	}
	return s.fullStore.RevokeCoreSession(ctx, id)
}

func (s *instrStore) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte) (driver.Checkpoint, error) {
	if err := s.enter(ctx, "SaveCheckpoint", key); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.fullStore.SaveCheckpoint(ctx, lease, key, expected, payload)
}

func (s *instrStore) SaveCheckpointAtHead(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte, head driver.CoreSnapshotExpectation) (driver.Checkpoint, error) {
	if err := s.enter(ctx, "SaveCheckpointAtHead", key); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.fullStore.SaveCheckpointAtHead(ctx, lease, key, expected, payload, head)
}

func (s *instrStore) SaveCheckpointIfRecord(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte, ref driver.Ref, revision model.Revision, incarnation string) (driver.Checkpoint, error) {
	if err := s.enter(ctx, "SaveCheckpointIfRecord", key); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.fullStore.SaveCheckpointIfRecord(ctx, lease, key, expected, payload, ref, revision, incarnation)
}

// instrTx forwards the online transaction surface and reports its phases,
// staged and guarded checkpoint keys and end to the wrapper. A transaction
// stays open after a failed commit until its owner rolls it back or closes
// it.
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

func (t *instrTx) ExpectCheckpoint(ctx context.Context, key string, generation uint64) error {
	t.store.guarded(t.id, key)
	return t.fullTx.ExpectCheckpoint(ctx, key, generation)
}

func (t *instrTx) CommitNoop(ctx context.Context, header driver.ChangesetHeader) (model.Commit, error) {
	t.store.phase(t.id, "commit")
	t.store.commitKind(t.id, "commit-noop")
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
	t.store.commitKind(t.id, "commit")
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

// surfaceReport is the AD4 surface prerequisite of one engine: the methods
// of the real transaction the wrapped one hides (outside offlineTxMethods),
// and the difference between the wrapper's and the real store's exported
// method sets.
type surfaceReport struct {
	Engine          string   `json:"engine"`
	RealTx          string   `json:"realTx"`
	WrappedTx       string   `json:"wrappedTx"`
	TxMethods       int      `json:"realTxMethods"`
	HiddenTxMethods []string `json:"hiddenTxMethods"`
	OfflineLeftOut  []string `json:"offlineMethodsLeftOut"`
	RealStore       string   `json:"realStore"`
	StoreMethods    int      `json:"realStoreMethods"`
	StoreOnlyReal   []string `json:"storeMethodsOnlyOnReal"`
	StoreOnlyWrap   []string `json:"storeMethodsOnlyOnWrapper"`
}

func (r surfaceReport) ok() bool {
	return len(r.HiddenTxMethods) == 0 && len(r.StoreOnlyReal) == 0 && len(r.StoreOnlyWrap) == 0
}

func methodNames(typ reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < typ.NumMethod(); i++ {
		out[typ.Method(i).Name] = true
	}
	return out
}

// checkSurface compares a throwaway wrapper around raw with raw itself: the
// transaction Write returns for this engine must export every method of
// the real engine transaction except offlineTxMethods, and the wrapper must
// export exactly the real store's methods. It opens one transaction on the
// throwaway wrapper and closes it unused.
func checkSurface(ctx context.Context, t *testing.T, engineName string, raw driver.Store, lease driver.ActiveLease) surfaceReport {
	t.Helper()
	store := newInstrStore(t, raw)
	wrapped, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatalf("surface: open a transaction through the wrapper: %v", err)
	}
	defer wrapped.Close()
	real := wrapped.(interface{ realTx() fullTx }).realTx()
	report := surfaceReport{Engine: engineName, RealTx: fmt.Sprintf("%T", real), WrappedTx: fmt.Sprintf("%T", wrapped),
		RealStore: fmt.Sprintf("%T", raw), HiddenTxMethods: []string{}, OfflineLeftOut: []string{}, StoreOnlyReal: []string{}, StoreOnlyWrap: []string{}}
	have := methodNames(reflect.TypeOf(wrapped))
	realMethods := methodNames(reflect.TypeOf(real))
	report.TxMethods = len(realMethods)
	for _, name := range sortedKeys(realMethods) {
		switch {
		case have[name]:
		case offlineTxMethods[name]:
			report.OfflineLeftOut = append(report.OfflineLeftOut, name)
		default:
			report.HiddenTxMethods = append(report.HiddenTxMethods, name)
		}
	}
	wrapperMethods := methodNames(reflect.TypeOf(store))
	storeMethods := methodNames(reflect.TypeOf(raw))
	report.StoreMethods = len(storeMethods)
	for _, name := range sortedKeys(storeMethods) {
		if !wrapperMethods[name] {
			report.StoreOnlyReal = append(report.StoreOnlyReal, name)
		}
	}
	for _, name := range sortedKeys(wrapperMethods) {
		if !storeMethods[name] {
			report.StoreOnlyWrap = append(report.StoreOnlyWrap, name)
		}
	}
	return report
}

// surfaceOnBothEngines opens a fresh store on each engine and checks the
// wrapper's surface against it.
func surfaceOnBothEngines(t *testing.T, check func(t *testing.T, report surfaceReport)) {
	for _, name := range engineNames {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e := openEngine(t, name)
			raw, err := e.driver.Open(ctx, driver.Config{DSN: e.dsn})
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			lease, err := raw.Lease(ctx, "v1-adapt-surface", driver.LeaseTTL)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Release(ctx)
			check(t, checkSurface(ctx, t, name, raw, lease))
		})
	}
}

// TestAD4WrapperForwardsTransactionSurface pins the wrapper's transaction
// method set against both real engines: every exported method of the real
// SQLite and PostgreSQL transaction is forwarded by the wrapper Write
// returns for that engine, except the offline restore and history methods.
func TestAD4WrapperForwardsTransactionSurface(t *testing.T) {
	surfaceOnBothEngines(t, func(t *testing.T, report surfaceReport) {
		if len(report.HiddenTxMethods) != 0 {
			t.Fatalf("the wrapped %s transaction (%s) hides methods of %s: %v", report.Engine, report.WrappedTx, report.RealTx, report.HiddenTxMethods)
		}
	})
}

// TestAD4WrapperForwardsStoreSurface pins the wrapper's store method set:
// it exports exactly the real store's methods on both engines, with no
// exemption.
func TestAD4WrapperForwardsStoreSurface(t *testing.T) {
	surfaceOnBothEngines(t, func(t *testing.T, report surfaceReport) {
		if len(report.StoreOnlyReal) != 0 || len(report.StoreOnlyWrap) != 0 {
			t.Fatalf("the wrapper's method set differs from %s: only on the real store %v, only on the wrapper %v", report.RealStore, report.StoreOnlyReal, report.StoreOnlyWrap)
		}
	})
}

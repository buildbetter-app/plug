package v1fence_test

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// simulatedCommitLabel names the TEST-ONLY fault everywhere it is reported:
// the trace event, the fault records and the evidence.
const simulatedCommitLabel = "SIMULATED (test-only): COMMIT not performed, outcome reported unknown"

// TEST-ONLY SIMULATED indeterminate commit for SQLite.
//
// SQLite gives no wire to cut, so this is a store wrapper mode of the
// host's countingStore, armed for exactly one request: the first Write whose
// context matches the caller's predicate binds the fault to that Write's
// request (publication.RequestFrom); every Write of that request then
// returns its SQLite write transaction inside simulatedIndeterminateTx, until
// one Commit or CommitNoop fires the fault. That call runs
// driver.ValidateWorkflowScopeAuthority(ctx) exactly as the driver does
// immediately before its native COMMIT (the owner binds its fence's
// CheckCommit there), and if that refuses, returns the refusal unchanged
// (as the driver would; nothing is simulated). Otherwise it rolls the inner
// transaction back (releasing its snapshot, guard stripes and head lock;
// the publication lock and BEGIN IMMEDIATE are never taken because the
// driver's Commit never runs), reports a store trace event fault_injected
// with the request attribution, and returns
// driver.ErrIndeterminate{IdempotencyKey: header.IdempotencyKey}, the error
// the SQLite driver constructs when its native COMMIT fails with an unknown
// outcome. The fault is then spent; later Writes are returned unwrapped.
//
// What it simulates: a COMMIT whose outcome the driver cannot report, where
// in fact nothing was published. It is NOT a native fault: no publication
// lock, BEGIN IMMEDIATE or COMMIT happens, and it cannot model a COMMIT that
// did publish (use the PostgreSQL pgProxy armCommitAckDrop for that).
//
// Exact surface: the wrapper's exported method set is the complete exported
// method set of the SQLite write transaction (sqliteWriteSurface). At wrap
// time the inner transaction must implement that interface, and the
// wrapper's and the inner's exported method sets (names and signatures) are
// compared by reflection; any mismatch rolls the inner transaction back,
// fails Write and fails the test, so the armed request can never take a
// different capability path than an ordinary write.
type sqliteWriteSurface interface {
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
	driver.DerivedPrefixReader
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
	driver.NativeAllocatorRestoreTx
	driver.NativeHeadRecordReader
	driver.NativeHeadRecordScanner
	driver.NativeHistoryTx
	driver.NativeImportReceiptReader
	driver.NativeRestoreBlobTx
	driver.NativeRestoreCheckpointTx
	driver.NativeRestoreRecordTx
	driver.NativeRestoreTx
	driver.NativeReverseReceiptReader
	driver.NativeVersionScanner
	driver.NoopCommitter
	driver.NumericChildReader
	driver.OfflineHistoryBlobTx
	driver.OfflineHistoryTx
	driver.OfflineRestoreTx
	driver.ParentCounterContinuation
	driver.ParentCounterReader
	driver.ProjectGraphSourceWriter
	driver.Reader
	driver.RestoreImportTx
	driver.ScopeReadyReader
	driver.SelectionReader
	driver.SourcePlaneHistoryRestoreTx
	driver.SourcePlaneRestoreTx
	// Exported methods of the SQLite write transaction that no driver
	// interface declares.
	RetainedImageDigest(context.Context) (string, error)
	VisitRetainedVersionRefs(context.Context, func(model.Ref, string) error) error
}

// simulatedIndeterminateTx is the SIMULATED (test-only) indeterminate
// commit wrapper: COMMIT not performed, outcome reported unknown.
type simulatedIndeterminateTx struct {
	sqliteWriteSurface
	fault *simulatedCommitFault
}

func (tx *simulatedIndeterminateTx) Commit(ctx context.Context, h driver.ChangesetHeader) (model.Changeset, error) {
	return model.Changeset{}, tx.simulate(ctx, "Commit", h)
}

func (tx *simulatedIndeterminateTx) CommitNoop(ctx context.Context, h driver.ChangesetHeader) (model.Commit, error) {
	return model.Commit{}, tx.simulate(ctx, "CommitNoop", h)
}

// CommitOfflineHistory is outside the ordinary write path; the simulation
// refuses it loudly rather than let a real publication through unsimulated.
func (tx *simulatedIndeterminateTx) CommitOfflineHistory(ctx context.Context, h driver.ChangesetHeader) (model.Changeset, error) {
	err := fmt.Errorf("%s: CommitOfflineHistory is not covered by the simulated indeterminate commit", simulatedCommitLabel)
	tx.fault.t.Error(err)
	return model.Changeset{}, err
}

func (tx *simulatedIndeterminateTx) simulate(ctx context.Context, method string, h driver.ChangesetHeader) error {
	// The driver's last check before its native COMMIT. A refusal here is
	// returned unchanged, as the driver would; nothing is simulated.
	if err := driver.ValidateWorkflowScopeAuthority(ctx); err != nil {
		tx.fault.add(ctx, method, h.IdempotencyKey, "refused_before_commit", err)
		return err
	}
	if rollbackErr := tx.sqliteWriteSurface.Rollback(context.WithoutCancel(ctx)); rollbackErr != nil {
		err := fmt.Errorf("%s: inner rollback failed: %w", simulatedCommitLabel, rollbackErr)
		tx.fault.add(ctx, method, h.IdempotencyKey, "rollback_failed", err)
		tx.fault.t.Error(err)
		return err
	}
	tx.fault.fire(ctx, method, h.IdempotencyKey)
	return driver.ErrIndeterminate{IdempotencyKey: h.IdempotencyKey}
}

// simulatedCommitFault is one armed SIMULATED indeterminate commit.
type simulatedCommitFault struct {
	t      *testing.T
	tracer publication.Tracer
	match  func(context.Context) bool

	mu      sync.Mutex
	request string
	spent   bool
	wraps   []simulatedWrap
	records []simulatedCommitRecord
}

// simulatedWrap is the evidence of one wrapped write transaction.
type simulatedWrap struct {
	Request      string `json:"request"`
	InnerType    string `json:"innerType"`
	Methods      int    `json:"exportedMethods"`
	SurfaceEqual bool   `json:"surfaceEqual"`
}

// simulatedCommitRecord is the evidence of one wrapped commit call.
type simulatedCommitRecord struct {
	Label             string    `json:"label"`
	Call              string    `json:"call"`
	Outcome           string    `json:"outcome"`
	Request           string    `json:"request"`
	Connection        string    `json:"connection"`
	PublicationMethod string    `json:"publicationMethod"`
	IdempotencyKey    string    `json:"idempotencyKey"`
	Error             string    `json:"error,omitempty"`
	At                time.Time `json:"at"`
}

// Outcomes of simulatedCommitRecord.
const (
	simulatedReportedUnknown = "reported_unknown"
)

// armSimulatedIndeterminateCommit arms the TEST-ONLY SIMULATED
// indeterminate commit on the host's countingStore for one request: the
// first Write whose context satisfies match binds it. match runs on server
// goroutines and must not call testing.T failure methods. Use
// matchRequest for a known request identity or matchKeyMethod for a
// credential and RPC method. It must be called on the test goroutine; the
// fault is disarmed at test cleanup. SQLite only.
func (s *countingStore) armSimulatedIndeterminateCommit(t *testing.T, match func(context.Context) bool) *simulatedCommitFault {
	t.Helper()
	if _, ok := s.fullStore.(*sqlite.Store); !ok {
		t.Fatalf("%s wraps the SQLite write transaction only (store %T); use the pgProxy COMMIT cut for PostgreSQL", simulatedCommitLabel, s.fullStore)
	}
	if match == nil {
		t.Fatal("the simulated commit fault needs a request predicate")
	}
	f := &simulatedCommitFault{t: t, tracer: s.tracer, match: match}
	s.faultMu.Lock()
	if s.fault != nil && !s.fault.isSpent() {
		s.faultMu.Unlock()
		t.Fatal("a simulated commit fault is already armed on this store")
	}
	s.fault = f
	s.faultMu.Unlock()
	t.Cleanup(func() {
		s.faultMu.Lock()
		if s.fault == f {
			s.fault = nil
		}
		s.faultMu.Unlock()
	})
	return f
}

// matchRequest matches the Write of one known request identity.
func matchRequest(request string) func(context.Context) bool {
	return func(ctx context.Context) bool { return request != "" && publication.RequestFrom(ctx) == request }
}

// matchKeyMethod matches a Write made for an RPC method (as bound by the
// RPC server, driver.PublicationMethod) on behalf of a credential key.
func matchKeyMethod(key publication.Key, method string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		if driver.PublicationMethod(ctx) != method {
			return false
		}
		for _, k := range publication.KeysFrom(ctx) {
			if k == key {
				return true
			}
		}
		return false
	}
}

// simulatedFor returns tx unchanged unless an armed fault claims this Write.
func (s *countingStore) simulatedFor(ctx context.Context, tx driver.WriteTx) (driver.WriteTx, error) {
	s.faultMu.Lock()
	f := s.fault
	s.faultMu.Unlock()
	if f == nil || !f.claim(ctx) {
		return tx, nil
	}
	wrapped, err := f.wrap(ctx, tx)
	if err != nil {
		_ = tx.Close()
		f.t.Error(err)
		return nil, err
	}
	return wrapped, nil
}

func (f *simulatedCommitFault) isSpent() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.spent
}

// claim binds the fault to the first matching request; afterwards only
// that request's Writes are claimed, until the fault fires.
func (f *simulatedCommitFault) claim(ctx context.Context) bool {
	request := publication.RequestFrom(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.spent || request == "" {
		return false
	}
	if f.request != "" {
		return request == f.request
	}
	if !f.match(ctx) {
		return false
	}
	f.request = request
	return true
}

// wrap builds the exact-surface wrapper or reports why it cannot.
func (f *simulatedCommitFault) wrap(ctx context.Context, tx driver.WriteTx) (driver.WriteTx, error) {
	surface, ok := tx.(sqliteWriteSurface)
	if !ok {
		return nil, fmt.Errorf("%s: write transaction %T lacks the SQLite write surface", simulatedCommitLabel, tx)
	}
	wrapped := &simulatedIndeterminateTx{sqliteWriteSurface: surface, fault: f}
	missing, extra := surfaceDiff(reflect.TypeOf(tx), reflect.TypeOf(wrapped))
	f.mu.Lock()
	f.wraps = append(f.wraps, simulatedWrap{Request: publication.RequestFrom(ctx), InnerType: fmt.Sprintf("%T", tx),
		Methods: reflect.TypeOf(tx).NumMethod(), SurfaceEqual: len(missing) == 0 && len(extra) == 0})
	f.mu.Unlock()
	if len(missing) != 0 || len(extra) != 0 {
		return nil, fmt.Errorf("%s: wrapper surface differs from %T: hides %v, adds %v", simulatedCommitLabel, tx, missing, extra)
	}
	return wrapped, nil
}

// fire records the simulated unknown outcome and spends the fault in one
// step, then reports the fault_injected store event with the request
// attribution.
func (f *simulatedCommitFault) fire(ctx context.Context, call, key string) {
	f.record(ctx, call, key, simulatedReportedUnknown, nil, true)
	f.tracer.Trace(publication.Event{Source: publication.SourceStore, Kind: storeFaultInjected, Stream: publication.RequestFrom(ctx),
		Connection: publication.ConnectionFrom(ctx), Method: driver.PublicationMethod(ctx), Error: simulatedCommitLabel})
}

func (f *simulatedCommitFault) add(ctx context.Context, call, key, outcome string, err error) {
	f.record(ctx, call, key, outcome, err, false)
}

func (f *simulatedCommitFault) record(ctx context.Context, call, key, outcome string, err error, spend bool) {
	record := simulatedCommitRecord{Label: simulatedCommitLabel, Call: call, Outcome: outcome, Request: publication.RequestFrom(ctx),
		Connection: publication.ConnectionFrom(ctx), PublicationMethod: driver.PublicationMethod(ctx), IdempotencyKey: key, At: time.Now().UTC()}
	if err != nil {
		record.Error = err.Error()
	}
	f.mu.Lock()
	f.records = append(f.records, record)
	f.spent = f.spent || spend
	f.mu.Unlock()
}

// fired returns the records of every wrapped commit call so far.
func (f *simulatedCommitFault) fired() []simulatedCommitRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]simulatedCommitRecord(nil), f.records...)
}

// wrapped returns the evidence of every wrapped write transaction so far.
func (f *simulatedCommitFault) wrapped() []simulatedWrap {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]simulatedWrap(nil), f.wraps...)
}

// boundRequest returns the request the fault bound to, if any.
func (f *simulatedCommitFault) boundRequest() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.request
}

// surfaceDiff compares the exported method sets of two concrete types by
// name and signature (receiver excluded). missing lists methods of inner
// that wrapper lacks; extra lists methods wrapper adds or changes.
func surfaceDiff(inner, wrapper reflect.Type) (missing, extra []string) {
	want, got := exportedMethods(inner), exportedMethods(wrapper)
	for name, signature := range want {
		if got[name] != signature {
			missing = append(missing, name+signature)
		}
	}
	for name, signature := range got {
		if want[name] != signature {
			extra = append(extra, name+signature)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

// exportedMethods maps each exported method of a concrete type to its
// signature without the receiver.
func exportedMethods(typ reflect.Type) map[string]string {
	out := map[string]string{}
	for i := 0; i < typ.NumMethod(); i++ {
		method := typ.Method(i)
		fn := method.Type
		in := make([]string, 0, fn.NumIn())
		for j := 1; j < fn.NumIn(); j++ {
			text := fn.In(j).String()
			if fn.IsVariadic() && j == fn.NumIn()-1 {
				text = "..." + fn.In(j).Elem().String()
			}
			in = append(in, text)
		}
		results := make([]string, 0, fn.NumOut())
		for j := 0; j < fn.NumOut(); j++ {
			results = append(results, fn.Out(j).String())
		}
		out[method.Name] = "(" + strings.Join(in, ", ") + ") (" + strings.Join(results, ", ") + ")"
	}
	return out
}

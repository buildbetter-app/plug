package v1compose_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// faultMode selects one storage fault injected at the protected commit. Each
// mode reproduces a driver outcome the gate must classify; none of them
// fabricates a proof, a principal or a receipt.
type faultMode int

const (
	faultNone faultMode = iota
	// faultIndeterminate publishes, then loses the reply.
	faultIndeterminate
	// faultBypass publishes without running the pre-COMMIT callback.
	faultBypass
	// faultBypassUnknown publishes without the callback, then loses the reply.
	faultBypassUnknown
	// faultPanicAfterCheck runs the pre-COMMIT callbacks, then panics before
	// COMMIT.
	faultPanicAfterCheck
	// faultPanicBeforeCheck panics before any callback runs.
	faultPanicBeforeCheck
	// faultConflict changes the key between the writer's load and its
	// commit, so the commit-time compare-and-set fails.
	faultConflict
	// faultRefuseAfterCheck runs the pre-COMMIT callbacks, then fails the
	// commit determinately without publishing.
	faultRefuseAfterCheck
)

type faultStore struct {
	driver.Store
	lease driver.ActiveLease
	mode  faultMode
	key   string
}

func (s *faultStore) checkpoints() driver.CheckpointStore { return s.Store.(driver.CheckpointStore) }

func (s *faultStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	return s.checkpoints().LoadCheckpoint(ctx, key)
}

func (s *faultStore) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, gen uint64, payload []byte) (driver.Checkpoint, error) {
	return s.checkpoints().SaveCheckpoint(ctx, lease, key, gen, payload)
}

func (s *faultStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	if s.mode == faultConflict {
		cp, err := s.LoadCheckpoint(ctx, s.key)
		if err != nil {
			return nil, err
		}
		if _, err := s.SaveCheckpoint(ctx, s.lease, s.key, cp.Generation, []byte(`{"concurrent":true}`)); err != nil {
			return nil, err
		}
	}
	tx, err := s.Store.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	return &faultTx{WriteTx: tx, store: s}, nil
}

type faultTx struct {
	driver.WriteTx
	store *faultStore
}

func (t *faultTx) StageCheckpoint(ctx context.Context, key string, gen uint64, payload []byte) error {
	return t.WriteTx.(driver.CheckpointWriteTx).StageCheckpoint(ctx, key, gen, payload)
}

func (t *faultTx) ExpectCheckpoint(ctx context.Context, key string, gen uint64) error {
	return t.WriteTx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, key, gen)
}

func (t *faultTx) CommitNoop(ctx context.Context, h driver.ChangesetHeader) (model.Commit, error) {
	commit := t.WriteTx.(driver.NoopCommitter)
	switch t.store.mode {
	case faultIndeterminate:
		if _, err := commit.CommitNoop(ctx, h); err != nil {
			return model.Commit{}, err
		}
		return model.Commit{}, driver.ErrIndeterminate{}
	case faultBypass:
		// A context carrying none of the request's values: the driver runs
		// no pre-COMMIT callback.
		return commit.CommitNoop(context.Background(), h)
	case faultBypassUnknown:
		if _, err := commit.CommitNoop(context.Background(), h); err != nil {
			return model.Commit{}, err
		}
		return model.Commit{}, driver.ErrIndeterminate{}
	case faultPanicAfterCheck:
		if err := driver.ValidateWorkflowScopeAuthority(ctx); err != nil {
			return model.Commit{}, err
		}
		panic("injected driver panic after the pre-COMMIT callback")
	case faultPanicBeforeCheck:
		panic("injected driver panic before the pre-COMMIT callback")
	case faultRefuseAfterCheck:
		if err := driver.ValidateWorkflowScopeAuthority(ctx); err != nil {
			return model.Commit{}, err
		}
		return model.Commit{}, driver.ErrCheckpointConflict
	default:
		return commit.CommitNoop(ctx, h)
	}
}

type bench struct {
	t      *testing.T
	ctx    context.Context
	raw    driver.Store
	store  *faultStore
	lease  driver.ActiveLease
	fence  *publication.Fence
	record *publication.Recorder
	mark   uint64
}

// newBench opens a real SQLite store and a real fence. open opens the fence
// term the way the owner journal does: a control commit staging the term.
func newBench(t *testing.T, config publication.Config, open bool) *bench {
	t.Helper()
	ctx := context.Background()
	raw, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "gate.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	lease, err := raw.Lease(ctx, "v1compose-gate", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	record := &publication.Recorder{}
	config.Tracer = record
	fence, err := publication.New(config)
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, ctx: ctx, raw: raw, store: &faultStore{Store: raw, lease: lease}, lease: lease, fence: fence, record: record}
	if open {
		ticket, err := fence.BeginCommit(ctx, publication.CommitIntent{Control: true, Method: "test.open"})
		if err != nil {
			t.Fatal(err)
		}
		if err := ticket.Open(1, nil); err != nil {
			t.Fatal(err)
		}
		ticket.Committed()
		if !fence.Serving() {
			t.Fatal("fence did not open")
		}
	}
	// Assertions count only events after the bench setup.
	b.mark = record.Mark()
	return b
}

func (b *bench) gate(method string) principal.CommitGate {
	b.t.Helper()
	gate, err := v1compose.CommitGate(b.fence, method)
	if err != nil {
		b.t.Fatal(err)
	}
	return gate
}

// write runs one protected write of key through the production writer with
// the fence-bound gate.
func (b *bench) write(ctx context.Context, key string) (map[string]driver.Checkpoint, error) {
	return principal.RunProtectedWrite(ctx, b.store, b.lease, time.Now, principal.ProtectedWrite{
		Principal: principal.HostCapability, Update: []string{key}, Gate: b.gate(v1compose.MethodRegistryCommit),
		Stage: func(_ context.Context, _ map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
			return map[string][]byte{key: []byte(`{"v":1}`)}, nil
		},
	})
}

func (b *bench) generation(key string) uint64 {
	b.t.Helper()
	cp, err := b.raw.(driver.CheckpointStore).LoadCheckpoint(b.ctx, key)
	if err != nil {
		b.t.Fatal(err)
	}
	return cp.Generation
}

func (b *bench) events(kind string) []publication.Event {
	var out []publication.Event
	for _, event := range b.record.Since(b.mark) {
		if event.Kind == kind {
			out = append(out, event)
		}
	}
	return out
}

// sideFree proves the exclusive side is not held: a control acquisition
// succeeds within the budget and is released.
func (b *bench) sideFree() {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, 2*time.Second)
	defer cancel()
	ticket, err := b.fence.BeginCommit(ctx, publication.CommitIntent{Control: true, Method: "test.probe"})
	if err != nil {
		b.t.Fatalf("exclusive side is still held: %v", err)
	}
	ticket.Aborted()
}

func requestContext(ctx context.Context, request string, keys ...publication.Key) context.Context {
	return publication.WithRequest(publication.WithKeys(ctx, keys...), request)
}

func TestCommitGateCommitsUnderTheExclusiveSideAfterTheRequestCheck(t *testing.T) {
	b := newBench(t, publication.Config{}, true)
	key := publication.CredentialKey("bearer-a")
	// The owner's request context: stop key, request identity and the
	// ordinary commit check bound at admission.
	ctx := driver.WithWorkflowScopeAuthority(requestContext(b.ctx, "req-1", key), b.fence.CheckCommit)
	published, err := b.write(ctx, "principal/v1compose/a")
	if err != nil || published["principal/v1compose/a"].Generation != 1 || b.generation("principal/v1compose/a") != 1 {
		t.Fatalf("published %v (%v)", published, err)
	}
	var order []string
	for _, event := range b.record.Since(b.mark) {
		switch event.Kind {
		case publication.EventCommitChecked, publication.EventCommitBegin, publication.EventCommitted:
			order = append(order, event.Kind)
		}
	}
	if strings.Join(order, ",") != "commit_checked,commit_begin,committed" {
		t.Fatalf("fence order %v, want the request check, then the exclusive acquisition, then the commit", order)
	}
	begin := b.events(publication.EventCommitBegin)[0]
	if begin.Method != v1compose.MethodRegistryCommit || begin.Stream != "req-1" || len(begin.Keys) != 1 || begin.Keys[0] != key {
		t.Fatalf("commit intent %+v does not carry the request's keys and identity", begin)
	}
	if !b.fence.Serving() {
		t.Fatal("a committed protected write latched admission")
	}
	b.sideFree()
}

func TestCommitGateRefusesAKeyStoppedBeforeCommit(t *testing.T) {
	b := newBench(t, publication.Config{}, true)
	key := publication.CredentialKey("bearer-stopped")
	deny, err := b.fence.BeginCommit(b.ctx, publication.CommitIntent{Control: true, Method: "test.deny"})
	if err != nil {
		t.Fatal(err)
	}
	if err := deny.Deny(publication.StopRecord{Key: key, StopID: "stop-1", Lifetime: "credential", Term: 1, Sequence: 1}); err != nil {
		t.Fatal(err)
	}
	deny.Committed()
	// No request check is bound: the gate's own intent keys refuse.
	_, err = b.write(requestContext(b.ctx, "req-stopped", key), "principal/v1compose/stopped")
	if !errors.Is(err, publication.ErrStopped) || b.generation("principal/v1compose/stopped") != 0 {
		t.Fatalf("stopped key: err %v, generation %d", err, b.generation("principal/v1compose/stopped"))
	}
	refused := b.events(publication.EventCommitRefused)
	if len(refused) != 1 || refused[0].Error != "stopped" || refused[0].Method != v1compose.MethodRegistryCommit || refused[0].Stream != "req-stopped" {
		t.Fatalf("refusal trace %+v", refused)
	}
	assertMapped(t, err, "unauthenticated", false)
	// Another key still commits.
	if _, err := b.write(requestContext(b.ctx, "req-other", publication.CredentialKey("bearer-b")), "principal/v1compose/other"); err != nil {
		t.Fatal(err)
	}
	b.sideFree()
}

func TestCommitGateIndeterminateLatchesUntilRecover(t *testing.T) {
	b := newBench(t, publication.Config{}, true)
	b.store.mode = faultIndeterminate
	_, err := b.write(requestContext(b.ctx, "req-unknown"), "principal/v1compose/unknown")
	if _, unknown := driver.Indeterminate(err); !unknown {
		t.Fatalf("want an indeterminate outcome, got %v", err)
	}
	// The publication happened; only the reply was lost.
	if b.generation("principal/v1compose/unknown") != 1 {
		t.Fatal("the injected fault did not publish")
	}
	if b.fence.Serving() || len(b.events(publication.EventIndeterminate)) != 1 {
		t.Fatalf("indeterminate commit did not latch: serving %v, events %v", b.fence.Serving(), b.events(publication.EventIndeterminate))
	}
	b.sideFree()
	b.store.mode = faultNone
	_, err = b.write(requestContext(b.ctx, "req-latched"), "principal/v1compose/after")
	if !errors.Is(err, publication.ErrLatched) || b.generation("principal/v1compose/after") != 0 {
		t.Fatalf("latched admission: err %v", err)
	}
	assertMapped(t, err, "lease_not_held", true)
	if err := b.fence.Recover(b.ctx, b.fence.LatchEpoch(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.write(requestContext(b.ctx, "req-recovered"), "principal/v1compose/after"); err != nil || !b.fence.Serving() {
		t.Fatalf("after recovery: %v (serving %v)", err, b.fence.Serving())
	}
}

func TestCommitGateLatchesAPublicationOutsideTheFence(t *testing.T) {
	for _, c := range []struct {
		name    string
		mode    faultMode
		unknown bool
		reason  string
	}{
		{"bypass", faultBypass, false, "protected publication bypassed the fence"},
		{"unknown-outside", faultBypassUnknown, true, "protected publication outcome unknown outside the fence"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t, publication.Config{}, true)
			b.store.mode = c.mode
			_, err := b.write(requestContext(b.ctx, "req-"+c.name), "principal/v1compose/outside")
			if _, unknown := driver.Indeterminate(err); unknown != c.unknown || (!c.unknown && err != nil) {
				t.Fatalf("err %v", err)
			}
			if b.generation("principal/v1compose/outside") != 1 {
				t.Fatal("the injected fault did not publish")
			}
			latched := b.events(publication.EventLatched)
			if b.fence.Serving() || len(latched) != 1 || latched[0].Error != c.reason || len(b.events(publication.EventCommitBegin)) != 0 {
				t.Fatalf("serving %v, latch events %+v", b.fence.Serving(), latched)
			}
			b.sideFree()
		})
	}
}

func TestCommitGateAbortsADeterminateConflict(t *testing.T) {
	b := newBench(t, publication.Config{}, true)
	b.store.mode, b.store.key = faultConflict, "principal/v1compose/conflict"
	_, err := b.write(requestContext(b.ctx, "req-conflict"), "principal/v1compose/conflict")
	if !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("want a checkpoint conflict, got %v", err)
	}
	// Three attempts. SQLite detects the stale generation before the
	// pre-COMMIT callback, so no attempt acquires the exclusive side; any
	// attempt that did acquire it must have aborted it. The generation is
	// the concurrent writer's, never this writer's.
	begun, aborted := len(b.events(publication.EventCommitBegin)), len(b.events(publication.EventAborted))
	if begun != aborted || len(b.events(publication.EventCommitted)) != 0 {
		t.Fatalf("commit_begin %d, aborted %d", begun, aborted)
	}
	if b.generation("principal/v1compose/conflict") != 3 || !b.fence.Serving() || len(b.events(publication.EventLatched)) != 0 {
		t.Fatalf("generation %d, serving %v", b.generation("principal/v1compose/conflict"), b.fence.Serving())
	}
	assertMapped(t, err, "write_conflict", true)
	b.sideFree()
}

func TestCommitGateAbortsADeterminateRefusalAfterAcquisition(t *testing.T) {
	b := newBench(t, publication.Config{}, true)
	b.store.mode = faultRefuseAfterCheck
	_, err := b.write(requestContext(b.ctx, "req-refused"), "principal/v1compose/refused")
	if !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("want the determinate refusal, got %v", err)
	}
	// Every attempt acquired the exclusive side inside the commit and
	// released it as aborted: no latch, nothing published.
	if begun, aborted := len(b.events(publication.EventCommitBegin)), len(b.events(publication.EventAborted)); begun != 3 || aborted != 3 {
		t.Fatalf("commit_begin %d, aborted %d", begun, aborted)
	}
	if b.generation("principal/v1compose/refused") != 0 || !b.fence.Serving() || len(b.events(publication.EventLatched)) != 0 || len(b.events(publication.EventIndeterminate)) != 0 {
		t.Fatalf("generation %d, serving %v", b.generation("principal/v1compose/refused"), b.fence.Serving())
	}
	b.sideFree()
}

func TestCommitGateFinishIsPanicSafe(t *testing.T) {
	for _, c := range []struct {
		name  string
		mode  faultMode
		event string
	}{
		{"after-check", faultPanicAfterCheck, publication.EventIndeterminate},
		{"before-check", faultPanicBeforeCheck, publication.EventLatched},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t, publication.Config{}, true)
			b.store.mode = c.mode
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("the injected panic did not propagate")
					}
				}()
				_, _ = b.write(requestContext(b.ctx, "req-panic"), "principal/v1compose/panic")
			}()
			// The outcome was unknown to the writer: admission latches once,
			// the exclusive side is released, nothing was published.
			if b.fence.Serving() || len(b.events(c.event)) != 1 || b.generation("principal/v1compose/panic") != 0 {
				t.Fatalf("serving %v, %s events %d, generation %d", b.fence.Serving(), c.event, len(b.events(c.event)), b.generation("principal/v1compose/panic"))
			}
			b.sideFree()
		})
	}
}

func TestCommitGateMapsTheFenceDeadlineAndTermState(t *testing.T) {
	b := newBench(t, publication.Config{PublicationBudget: 40 * time.Millisecond}, true)
	hold, err := b.fence.BeginCommit(b.ctx, publication.CommitIntent{Control: true, Method: "test.hold"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.write(requestContext(b.ctx, "req-deadline"), "principal/v1compose/deadline")
	hold.Aborted()
	if !errors.Is(err, publication.ErrDeadline) || b.generation("principal/v1compose/deadline") != 0 {
		t.Fatalf("held exclusive side: err %v", err)
	}
	assertMapped(t, err, "busy", true)

	fresh := newBench(t, publication.Config{}, false)
	_, err = fresh.write(requestContext(fresh.ctx, "req-new"), "principal/v1compose/new")
	if !errors.Is(err, publication.ErrNotServing) {
		t.Fatalf("before the term opens: %v", err)
	}
	assertMapped(t, err, "lease_not_held", true)
	if err := b.fence.BeginClose(b.ctx); err != nil {
		t.Fatal(err)
	}
	_, err = b.write(requestContext(b.ctx, "req-closing"), "principal/v1compose/closing")
	if !errors.Is(err, publication.ErrNotServing) {
		t.Fatalf("after the term starts closing: %v", err)
	}
}

func TestClassifyCoversEveryOutcome(t *testing.T) {
	cases := []struct {
		err    error
		ticket bool
		want   v1compose.Outcome
	}{
		{nil, true, v1compose.OutcomeCommitted},
		{nil, false, v1compose.OutcomeBypassLatched},
		{driver.ErrIndeterminate{}, true, v1compose.OutcomeIndeterminate},
		{driver.ErrIndeterminate{}, false, v1compose.OutcomeUnknownLatch},
		{driver.ErrCheckpointConflict, true, v1compose.OutcomeAborted},
		{publication.ErrStopped, false, v1compose.OutcomeAborted},
	}
	for _, c := range cases {
		if got := v1compose.Classify(c.err, c.ticket); got != c.want {
			t.Fatalf("Classify(%v, %v) = %s, want %s", c.err, c.ticket, got, c.want)
		}
	}
	if _, err := v1compose.CommitGate(nil, "x"); !errors.Is(err, v1compose.ErrNoFence) {
		t.Fatalf("nil fence: %v", err)
	}
}

// assertMapped maps err through the step-up classification and then the
// dispatcher's own closed-catalog encoding, so code and retryable are
// exactly what reaches the wire.
func assertMapped(t *testing.T, err error, code model.ErrorCode, retryable bool) {
	t.Helper()
	catalog, cerr := wire.DefaultCatalog()
	if cerr != nil {
		t.Fatal(cerr)
	}
	encoded := catalog.MapError(stepup.MapError(context.Background(), err, nil))
	if encoded.Data.Code != string(code) || encoded.Data.Retryable != retryable {
		t.Fatalf("%v reaches the wire as %s retryable=%v, want %s retryable=%v", err, encoded.Data.Code, encoded.Data.Retryable, code, retryable)
	}
}

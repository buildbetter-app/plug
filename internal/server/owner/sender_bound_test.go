package owner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// These tests bound the single floor sender (R-2). The owner runs on a real
// SQLite store with the real in-process registry (termHarness). The only
// TEST-ONLY part added here is senderReadHold, a wrapper installed as the
// owner journal's store only, which stalls the first read of a floor
// sender confirmation the way a pooled PostgreSQL connection that never
// answers does (black-holed after a failover or a dropped NAT entry).

// senderReadHold (TEST-ONLY) wraps the owner journal's store. Once armed it
// holds the first Meta read made on a context without request attribution:
// the first read of a floor sender confirmation (journal.mutateOnce reads
// Meta first; the sender carries no request, while every RPC request does).
// The held read ends only when its context ends, as a driver that honours
// its context returns from a black-holed read, or when the test opens it
// (at the latest at cleanup). Every other call passes through unchanged.
type senderReadHold struct {
	driver.Store
	checkpoints driver.CheckpointStore

	reached chan struct{}
	ended   chan struct{}
	opened  chan struct{}
	once    sync.Once

	mu          sync.Mutex
	armed       bool
	heldAt      time.Time
	deadline    time.Time
	hasDeadline bool
	endedAt     time.Time
	err         error
}

// holdSenderRead installs an unarmed senderReadHold as the journal store of
// h's owner, over the harness's journalFaults. It must run before the floor
// sender first runs.
func holdSenderRead(t *testing.T, h *termHarness) *senderReadHold {
	t.Helper()
	hold := &senderReadHold{Store: h.faults, checkpoints: h.faults,
		reached: make(chan struct{}), ended: make(chan struct{}), opened: make(chan struct{})}
	t.Cleanup(hold.open)
	h.owner.journal.store = hold
	return hold
}

// arm holds the next sender read.
func (s *senderReadHold) arm() {
	s.mu.Lock()
	s.armed = true
	s.mu.Unlock()
}

// open lets the held read through (once).
func (s *senderReadHold) open() { s.once.Do(func() { close(s.opened) }) }

func (s *senderReadHold) Meta(ctx context.Context) (driver.Meta, error) {
	s.mu.Lock()
	take := s.armed && publication.RequestFrom(ctx) == ""
	if take {
		s.armed = false
		s.heldAt = time.Now()
		s.deadline, s.hasDeadline = ctx.Deadline()
	}
	s.mu.Unlock()
	if !take {
		return s.Store.Meta(ctx)
	}
	close(s.reached)
	var err error
	select {
	case <-s.opened:
	case <-ctx.Done():
		err = ctx.Err()
	}
	s.mu.Lock()
	s.endedAt, s.err = time.Now(), err
	s.mu.Unlock()
	close(s.ended)
	if err != nil {
		return driver.Meta{}, err
	}
	return s.Store.Meta(ctx)
}

func (s *senderReadHold) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	return s.checkpoints.LoadCheckpoint(ctx, key)
}

func (s *senderReadHold) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte) (driver.Checkpoint, error) {
	return s.checkpoints.SaveCheckpoint(ctx, lease, key, expected, payload)
}

// held returns when the held read began and its context's deadline, if any.
func (s *senderReadHold) held() (at, deadline time.Time, bounded bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heldAt, s.deadline, s.hasDeadline
}

// result returns when and how the held read ended.
func (s *senderReadHold) result() (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.endedAt, s.err
}

// done reports whether the held read has ended.
func (s *senderReadHold) done() bool {
	select {
	case <-s.ended:
		return true
	default:
		return false
	}
}

// stopSenderAtCleanup ends o's lifetime and waits for its floor sender to
// stop at cleanup, before the harness closes the store and the registry: a
// scheduled resume must not outlive the test.
func stopSenderAtCleanup(t *testing.T, o *Owner) {
	t.Helper()
	t.Cleanup(func() {
		o.life.end()
		deadline := time.Now().Add(30 * time.Second)
		for {
			o.sender.mu.Lock()
			running := o.sender.running
			o.sender.mu.Unlock()
			if !running {
				return
			}
			if time.Now().After(deadline) {
				t.Error("the floor sender did not stop after the owner lifetime ended")
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

// senderRunning reports whether o's floor sender goroutine runs, and how
// many signals it has had.
func senderRunning(o *Owner) (bool, uint64) {
	o.sender.mu.Lock()
	defer o.sender.mu.Unlock()
	return o.sender.running, o.sender.requested
}

// callAdmitted posts one call and resends it, at most twice, while the
// transport answers a retryable authn_unavailable or authz_unavailable: the
// 50 ms admission budgets on a loaded host. Such a refusal dispatched
// nothing, so resending the same idempotency key is safe; every resend is
// logged.
func callAdmitted(t *testing.T, h *termHarness, token, method string, params map[string]any) rpcReply {
	t.Helper()
	for attempt := 0; ; attempt++ {
		reply := h.call(token, method, params)
		if attempt == 2 || reply.Error == nil || !reply.Error.Data.Retryable ||
			reply.Error.Data.Code != "authn_unavailable" && reply.Error.Data.Code != "authz_unavailable" {
			return reply
		}
		t.Logf("%s: resend %d after a retryable %s at admission (host load): HTTP %d %s", method, attempt+1, reply.Error.Data.Code, reply.status, reply.raw)
	}
}

// returnsByItsDeadline calls call with a context that ends after short and
// requires it to return that context's deadline error within short plus a
// load allowance, while the sender's pass stalls far longer.
func returnsByItsDeadline(t *testing.T, name string, short time.Duration, call func(context.Context) error) time.Duration {
	t.Helper()
	const allowance = 2 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), short)
	defer cancel()
	done := make(chan error, 1)
	started := time.Now()
	go func() { done <- call(ctx) }()
	select {
	case err := <-done:
		elapsed := time.Since(started)
		if !errors.Is(err, context.DeadlineExceeded) || elapsed > short+allowance {
			t.Fatalf("%s while the sender's confirmation read stalls = %v after %v; want its own deadline error within %v", name, err, elapsed, short+allowance)
		}
		return elapsed
	case <-time.After(short + allowance):
		t.Fatalf("%s did not return within %v while the sender's confirmation read stalled", name, short+allowance)
		return 0
	}
}

// TestStalledConfirmReadHoldsNoStopRecoverOrClose is the R-2 control. A
// pending stop's floor confirmation stalls in its first store read while
// its pass holds the single sender. TEST-ONLY: the journal publication
// budget is 30 s here, so the read stays stalled until the test opens it
// (TestSenderResumesAndEndsAStalledReadAtItsBound lets it run out). While
// it stalls:
//   - a new identity.stop with _meta.deadlineMs 1000 commits and answers
//     HTTP 200 with the durable floor-pending status, and its key is refused
//     with 401: the confirmation takes journalSlot only around its write
//     transaction, so the stop never queues behind its read;
//   - Recover and Close each return their own deadline error within a short
//     deadline instead of waiting for the pass;
//   - the read's context is bounded by the journal publication budget.
//
// Once the read goes through both stops are confirmed, and Close drains the
// sender, seals the term binding both entries and ends the sender.
func TestStalledConfirmReadHoldsNoStopRecoverOrClose(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	h.owner.journal.budget = 30 * time.Second
	hold := holdSenderRead(t, h)
	stopSenderAtCleanup(t, h.owner)

	first := h.issue(termAgent)
	h.floor.setDown(true)
	if status, err := h.owner.Stop(h.ctx, selfStop(first, "stalled-read-first")); err != nil || status.Status != StatusFloorPending {
		t.Fatalf("stop while the floor is down = %+v %v; want floor-pending", status, err)
	}
	hold.arm()
	h.floor.setDown(false)
	reconciled := make(chan error, 1)
	go func() { reconciled <- h.owner.Reconcile(h.ctx) }()
	awaitClosed(t, hold.reached, "the sender confirmation's first read")
	appends := h.floor.appends.Load()

	// A new 1 s stop commits while the confirmation's read stalls.
	second := h.issue(termAgent)
	key := publication.CredentialKey(second)
	mark := h.recorder.Mark()
	started := time.Now()
	reply := callAdmitted(t, h, second, StopMethod, map[string]any{"_meta": map[string]any{"idempotencyKey": idempotencyKey("stalled-read-second"), "deadlineMs": 1000}})
	answered := time.Since(started)
	var status StopStatus
	if reply.status != http.StatusOK || reply.Error != nil || json.Unmarshal(reply.Result, &status) != nil {
		t.Fatalf("identity.stop while the confirmation's read stalls: HTTP %d %s after %v; want HTTP 200 with the committed stop's status", reply.status, reply.raw, answered)
	}
	if status.Status != StatusFloorPending || status.Confirmed || status.Sequence != 2 {
		t.Fatalf("identity.stop while the confirmation's read stalls = %+v; want the floor-pending status of sequence 2", status)
	}
	if hold.done() {
		t.Fatal("the stalled read ended before the stop answered; the stop proves nothing")
	}
	if record, denied := h.owner.Fence().Denied(key); !denied || record.Sequence != 2 {
		t.Fatalf("the new stop's deny = %+v %v", record, denied)
	}
	committed := 0
	for _, event := range fenceEvents(h.recorder, mark, publication.EventCommitted) {
		if event.Method == StopMethod {
			committed++
		}
	}
	if committed != 1 {
		t.Fatalf("identity.stop journal commits while the read stalls = %d, want 1", committed)
	}
	if refused := callAdmitted(t, h, second, "bead.ready", map[string]any{"limit": 5}); refused.status != http.StatusUnauthorized || refused.Error == nil || refused.Error.Data.Code != "unauthenticated" {
		t.Fatalf("the new stop's key: HTTP %d %s; want 401 unauthenticated", refused.status, refused.raw)
	}
	state, _ := h.journal()
	if stop, ok := stopIn(state, key); !ok || stop.Confirmation != nil {
		t.Fatalf("journal entry of the new stop = %+v %v; want durable and unconfirmed", stop, ok)
	}

	// Recover and Close return by their own deadlines while the pass holds
	// the sender.
	const short = 300 * time.Millisecond
	recoverElapsed := returnsByItsDeadline(t, "Recover", short, h.owner.Recover)
	closeElapsed := returnsByItsDeadline(t, "Close", short, func(ctx context.Context) error {
		_, err := h.owner.Close(ctx)
		return err
	})
	if hold.done() {
		t.Fatal("the stalled read ended before Recover and Close returned; they prove nothing")
	}
	if h.owner.life.context().Err() != nil {
		t.Fatal("a failed close ended the owner lifetime")
	}
	if got := h.floor.appends.Load(); got != appends {
		t.Fatalf("%d floor appends while the pass's confirmation stalled; want none", got-appends)
	}

	// The read's context carries the journal publication budget.
	heldAt, deadline, bounded := hold.held()
	if budget := h.owner.journal.publicationBudget(); !bounded || deadline.After(heldAt.Add(budget)) {
		t.Fatalf("the confirmation's read context: deadline %v (set %v) for a read at %v; want at most the %v journal publication budget", deadline, bounded, heldAt, budget)
	}

	// Let the read through: both stops are confirmed, and Close seals the
	// term and ends the sender.
	hold.open()
	if err := awaitErr(t, reconciled, "the reconcile"); err != nil {
		t.Fatalf("reconcile after the read went through: %v", err)
	}
	waitUntil(t, "both confirmations", 30*time.Second, func() bool {
		state, _ := h.journal()
		return len(state.Stops) == 2 && !state.pending()
	})
	closed, err := h.owner.Close(h.ctx)
	if err != nil || closed.Status != authorityfloor.StatusClosed || closed.Entries != 2 || closed.Sequence != 2 {
		t.Fatalf("close after the read went through = %+v %v; want the sealed term binding both stops", closed, err)
	}
	if h.owner.life.context().Err() == nil {
		t.Fatal("a sealed close left the owner lifetime open")
	}
	if running, _ := senderRunning(h.owner); running {
		t.Fatal("the floor sender still runs after the sealed close")
	}
	h.owner.signalFloor()
	if running, _ := senderRunning(h.owner); running {
		t.Fatal("a floor sender started after the sealed close")
	}
	if h.owner.Fence().Status().Latched {
		t.Fatal("admission latched")
	}
	t.Logf("stalled read: stop answered floor-pending after %v; Recover returned after %v and Close after %v (deadline %v)", answered, recoverElapsed, closeElapsed, short)
}

// TestSenderResumesAndEndsAStalledReadAtItsBound (Authority §5.4, R-2): a
// stop is left floor-pending by a registry outage, and after that nothing
// signals the sender. It resumes on its own with bounded backoff and
// reaches the stop's confirmation, whose first read stalls and is never let
// through. The read ends at the journal publication budget (TEST-ONLY 1 s)
// with its deadline error, the pass ends as an outage without latching
// admission, and the sender resumes again and confirms the stop, still
// without a signal. Close then seals the term and ends the sender.
func TestSenderResumesAndEndsAStalledReadAtItsBound(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	const budget = time.Second
	h.owner.journal.budget = budget
	hold := holdSenderRead(t, h)
	stopSenderAtCleanup(t, h.owner)

	token := h.issue(termAgent)
	key := publication.CredentialKey(token)
	h.floor.setDown(true)
	if status, err := h.owner.Stop(h.ctx, selfStop(token, "bounded-read")); err != nil || status.Status != StatusFloorPending {
		t.Fatalf("stop while the floor is down = %+v %v; want floor-pending", status, err)
	}
	_, signals := senderRunning(h.owner)
	hold.arm()
	h.floor.setDown(false)
	// Nothing below signals the sender: the journal is read straight from
	// the store.
	awaitClosed(t, hold.reached, "the resumed pass's confirmation read")
	heldAt, deadline, bounded := hold.held()
	if !bounded || deadline.After(heldAt.Add(budget)) {
		t.Fatalf("the confirmation's read context: deadline %v (set %v) for a read at %v; want at most the %v journal publication budget", deadline, bounded, heldAt, budget)
	}
	awaitClosed(t, hold.ended, "the end of the stalled read")
	// The read context ends at the bound with the deadline error, or with
	// the cancellation that readContext propagates from the bounded caller
	// context at the same instant. The owner lifetime is still open, so
	// either way the bound ended it.
	endedAt, readErr := hold.result()
	if !errors.Is(readErr, context.DeadlineExceeded) && !errors.Is(readErr, context.Canceled) || endedAt.Before(deadline) || h.owner.life.context().Err() != nil {
		t.Fatalf("the stalled read ended with %v at %v (owner lifetime %v); want its context's end at its %v deadline", readErr, endedAt, h.owner.life.context().Err(), deadline)
	}
	waitUntil(t, "the confirmation after the timed-out pass", 30*time.Second, func() bool {
		state, _ := h.journal()
		stop, ok := stopIn(state, key)
		return ok && stop.Confirmation != nil
	})
	if _, after := senderRunning(h.owner); after != signals {
		t.Fatalf("%d signals after the stop's own; the resumes must need none", after-signals)
	}
	if h.owner.Fence().Status().Latched {
		t.Fatal("the timed-out pass latched admission")
	}
	closed, err := h.owner.Close(h.ctx)
	if err != nil || closed.Status != authorityfloor.StatusClosed || closed.Entries != 1 {
		t.Fatalf("close after the resumed confirmation = %+v %v", closed, err)
	}
	if running, _ := senderRunning(h.owner); running {
		t.Fatal("the floor sender still runs after the sealed close")
	}
	t.Logf("stalled read: held at %v, ended %v later with %v (bound %v)", heldAt, endedAt.Sub(heldAt), readErr, budget)
}

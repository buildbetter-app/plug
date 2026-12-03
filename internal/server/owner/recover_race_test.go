package owner

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// TestRecoverRefusesAStopThatTurnedIndeterminate is the stop interleaving.
// A keyed stop holds the fence's exclusive side and the journal lock through
// its COMMIT while an unrelated fault latches admission. The operator's
// Recover reads the latch epoch and drains the journal lock, which the stop
// still holds. The stop's COMMIT then publishes but reports an unknown
// outcome, which latches again and drops its staged deny. Recover must not
// reopen admission against its older epoch (the durably stopped key would be
// admitted); a second Recover installs the stop and reopens.
func TestRecoverRefusesAStopThatTurnedIndeterminate(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	token := h.issue(termAgent)
	key := publication.CredentialKey(token)
	pause := h.faults.pauseNext()
	h.faults.arm(faultLandsUnknown, false)
	stopped := make(chan error, 1)
	go func() {
		_, err := h.owner.Stop(h.ctx, selfStop(token, "stop-race-indeterminate"))
		stopped <- err
	}()
	awaitClosed(t, pause.reached, "the stop's COMMIT")
	h.owner.Fence().Latch("ordinary commit outcome unknown")

	draining := make(chan struct{})
	var once sync.Once
	h.faults.setOnWrite(func(context.Context) { once.Do(func() { close(draining) }) })
	mark := h.recorder.Mark()
	recovered := make(chan error, 1)
	go func() { recovered <- h.owner.Recover(h.ctx) }()
	awaitClosed(t, draining, "Recover draining the journal lock")
	h.faults.setOnWrite(nil)
	close(pause.release)

	if err := awaitErr(t, recovered, "Recover"); !errors.Is(err, publication.ErrLatched) {
		t.Fatalf("Recover across the stop's unknown outcome = %v; want ErrLatched", err)
	}
	if err := awaitErr(t, stopped, "the stop"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	state, _ := h.journal()
	if _, ok := stopIn(state, key); !ok {
		t.Fatal("the stop is not durable")
	}
	if _, denied := h.owner.Fence().Denied(key); denied || !h.owner.Fence().Status().Latched {
		t.Fatalf("after the refused recovery: denied %v status %+v; want latched", denied, h.owner.Fence().Status())
	}
	if reply := h.call(token, "bead.ready", map[string]any{"limit": 5}); reply.status != http.StatusServiceUnavailable {
		t.Fatalf("the durably stopped key while latched: HTTP %d %s", reply.status, reply.raw)
	}
	refused := fenceEvents(h.recorder, mark, publication.EventRecoverRefused)
	indeterminate := fenceEvents(h.recorder, mark, publication.EventIndeterminate)
	if len(refused) != 1 || refused[0].Error != publication.ReasonLatchEpochChanged || len(indeterminate) != 1 || indeterminate[0].Seq > refused[0].Seq {
		t.Fatalf("trace indeterminate=%+v refused=%+v", indeterminate, refused)
	}
	if recovered := fenceEvents(h.recorder, mark, publication.EventLatchRecovered); len(recovered) != 0 {
		t.Fatalf("the stop's own resolution reopened an earlier latch: %+v", recovered)
	}

	if err := h.owner.Recover(h.ctx); err != nil {
		t.Fatalf("second Recover: %v", err)
	}
	if _, denied := h.owner.Fence().Denied(key); !denied || !h.owner.Fence().Serving() {
		t.Fatalf("after the second recovery: denied %v status %+v", denied, h.owner.Fence().Status())
	}
	if reply := h.call(token, "bead.ready", map[string]any{"limit": 5}); reply.status != http.StatusUnauthorized {
		t.Fatalf("the stopped key after recovery: HTTP %d %s", reply.status, reply.raw)
	}
}

// TestRecoverRefusesAFaultAfterItsFloorRead is the fault interleaving:
// another fault latches admission after Recover read the latch epoch, the
// journal and the floor. Recover must stay latched and return ErrLatched.
func TestRecoverRefusesAFaultAfterItsFloorRead(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	h.owner.Fence().Latch("a first fault")
	pause := h.floor.pauseRead()
	recovered := make(chan error, 1)
	go func() { recovered <- h.owner.Recover(h.ctx) }()
	awaitClosed(t, pause.reached, "Recover's floor read")
	h.owner.Fence().Latch("a fault after the floor read")
	close(pause.release)
	if err := awaitErr(t, recovered, "Recover"); !errors.Is(err, publication.ErrLatched) {
		t.Fatalf("Recover after a later fault = %v; want ErrLatched", err)
	}
	if !h.owner.Fence().Status().Latched {
		t.Fatal("Recover cleared a latch raised after its reads")
	}
	if err := h.owner.Recover(h.ctx); err != nil || !h.owner.Fence().Serving() {
		t.Fatalf("Recover after reading again: %v (status %+v)", err, h.owner.Fence().Status())
	}
}

// TestRecoverHoldsTheFloorSenderAgainstARollback: Recover reads a floor
// that agrees with the journal, the registry is then rolled back, and a
// concurrent reconcile of a pending stop would find the rollback (the
// registry refuses its append) and latch. Recover holds the single floor
// sender from its journal read through the fence recovery, so that
// reconcile runs only afterwards and its latch stands. A later Recover
// against the rolled-back floor refuses and latches.
func TestRecoverHoldsTheFloorSenderAgainstARollback(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	beforeFirst := h.floor.snapshot()
	if status, err := h.owner.Stop(h.ctx, selfStop(h.issue(termAgent), "stop-rollback-first")); err != nil || !status.Confirmed {
		t.Fatalf("first stop = %+v %v", status, err)
	}
	h.floor.setDown(true)
	if status, err := h.owner.Stop(h.ctx, selfStop(h.issue(termAgent), "stop-rollback-second")); err != nil || status.Status != StatusFloorPending {
		t.Fatalf("second stop while the floor is down = %+v %v", status, err)
	}
	h.floor.setDown(false)
	h.owner.Fence().Latch("a first fault")

	pause := h.floor.pauseRead()
	mark := h.recorder.Mark()
	recovered := make(chan error, 1)
	go func() { recovered <- h.owner.Recover(h.ctx) }()
	awaitClosed(t, pause.reached, "Recover's floor read")
	h.floor.restore(beforeFirst)
	appends := h.floor.appends.Load()
	reconciled := make(chan error, 1)
	go func() { reconciled <- h.owner.Reconcile(h.ctx) }()
	// The reconcile cannot reach the registry while Recover holds the floor
	// sender.
	time.Sleep(100 * time.Millisecond)
	if got := h.floor.appends.Load(); got != appends {
		t.Fatalf("a reconcile appended to the floor while Recover held the floor sender (%d appends)", got-appends)
	}
	close(pause.release)

	if err := awaitErr(t, recovered, "Recover"); err != nil {
		t.Fatalf("Recover with the floor read before the rollback: %v", err)
	}
	if err := awaitErr(t, reconciled, "reconcile"); !errors.Is(err, ErrFloorContinuity) {
		t.Fatalf("reconcile against the rolled-back registry = %v; want a floor continuity fault", err)
	}
	recoveredAt := fenceEvents(h.recorder, mark, publication.EventLatchRecovered)
	latchedAt := fenceEvents(h.recorder, mark, publication.EventLatched)
	if len(recoveredAt) != 1 || len(latchedAt) != 1 || latchedAt[0].Seq < recoveredAt[0].Seq || !h.owner.Fence().Status().Latched {
		t.Fatalf("trace recovered=%+v latched=%+v status %+v; want the rollback's latch after the recovery, standing", recoveredAt, latchedAt, h.owner.Fence().Status())
	}
	if err := h.owner.Recover(h.ctx); !errors.Is(err, ErrContinuity) || !h.owner.Fence().Status().Latched {
		t.Fatalf("Recover against the rolled-back floor = %v (status %+v); want ErrContinuity and latched", err, h.owner.Fence().Status())
	}
}

// TestRecoverLatchesOnAContinuityFault: Recover called while admission is
// open, against a registry rolled back behind a confirmed local stop,
// refuses with ErrContinuity and latches admission closed instead of
// leaving it open against a floor it refuses.
func TestRecoverLatchesOnAContinuityFault(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	beforeStop := h.floor.snapshot()
	if status, err := h.owner.Stop(h.ctx, selfStop(h.issue(termAgent), "stop-continuity")); err != nil || !status.Confirmed {
		t.Fatalf("stop = %+v %v", status, err)
	}
	h.floor.restore(beforeStop)
	if !h.owner.Fence().Serving() {
		t.Fatal("the fence does not serve before Recover")
	}
	mark := h.recorder.Mark()
	err := h.owner.Recover(h.ctx)
	if !errors.Is(err, ErrContinuity) {
		t.Fatalf("Recover against a rolled-back floor = %v; want ErrContinuity", err)
	}
	latched := fenceEvents(h.recorder, mark, publication.EventLatched)
	if h.owner.Fence().Serving() || len(latched) != 1 || !strings.HasPrefix(latched[0].Error, "recover: ") {
		t.Fatalf("after the refused Recover: status %+v latched %+v; want latched by Recover", h.owner.Fence().Status(), latched)
	}
	if reply := h.call(h.issue(termUser), "bead.ready", map[string]any{"limit": 5}); reply.status != http.StatusServiceUnavailable {
		t.Fatalf("a request after the refused Recover: HTTP %d %s", reply.status, reply.raw)
	}
}

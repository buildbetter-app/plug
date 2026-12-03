package owner

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// awaitClosed waits for ch to close.
func awaitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// awaitErr receives one error.
func awaitErr(t *testing.T, ch <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

// TestStopCommitsWhenItsCallerLeavesDuringTheCommit holds a stop's journal
// publication after its fence gate was acquired, cancels the caller and
// releases it: the publication runs on the owner's own context, so the
// stop commits, its deny is installed, nothing latches, and a later
// reconcile records the floor confirmation.
func TestStopCommitsWhenItsCallerLeavesDuringTheCommit(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	token := h.issue(termAgent)
	key := publication.CredentialKey(token)
	pause := h.faults.pauseNext()
	caller, cancel := context.WithCancel(h.ctx)
	done := make(chan error, 1)
	go func() {
		_, err := h.owner.Stop(caller, selfStop(token, "stop-caller-leaves"))
		done <- err
	}()
	awaitClosed(t, pause.reached, "the stop's COMMIT")
	cancel()
	// A context derived from the caller with context.AfterFunc ends on its
	// own goroutine shortly after the caller: wait, so a publication that
	// still ended with its caller would observe the cancellation before
	// COMMIT.
	time.Sleep(100 * time.Millisecond)
	pause.unhold()
	// The caller is gone, but its stop committed: the answer comes from the
	// committed entry and the floor confirmation runs on the owner's own
	// lifetime context, so the caller's cancellation never turns a
	// committed stop into an error.
	if err := awaitErr(t, done, "the stop"); err != nil {
		t.Fatalf("stop of a caller that left = %v; want the committed stop's answer", err)
	}
	if status := h.owner.Fence().Status(); status.Latched || !h.owner.Fence().Serving() {
		t.Fatalf("fence after the caller left = %+v; want serving, not latched", status)
	}
	if record, denied := h.owner.Fence().Denied(key); !denied || record.Sequence != 1 {
		t.Fatalf("deny after the caller left = %+v %v", record, denied)
	}
	// The confirmation may already have been recorded by the owner's sender
	// or may still be pending; the stop itself must be durable.
	state, _ := h.journal()
	if stop, ok := stopIn(state, key); !ok {
		t.Fatalf("journal stop after the caller left = %+v %v; want durable", stop, ok)
	}
	if reply := h.call(token, "bead.ready", map[string]any{"limit": 5}); reply.status != http.StatusUnauthorized {
		t.Fatalf("the stopped key after the caller left: HTTP %d %s", reply.status, reply.raw)
	}
	if err := h.owner.Reconcile(h.ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	state, _ = h.journal()
	if stop, _ := stopIn(state, key); stop.Confirmation == nil {
		t.Fatalf("the floor confirmation was not recorded: %+v", stop)
	}
}

// TestJournalResolvesAPublishedUnknownStop: the stop's COMMIT publishes but
// reports an unknown outcome. The owner drains the journal lock, reads the
// staged write back, reopens admission with the stop installed and returns
// the stop's full acknowledgement.
func TestJournalResolvesAPublishedUnknownStop(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	token := h.issue(termAgent)
	key := publication.CredentialKey(token)
	h.faults.arm(faultLandsUnknown, false)
	mark := h.recorder.Mark()
	status, err := h.owner.Stop(h.ctx, selfStop(token, "stop-published-unknown"))
	if err != nil || status.Status != StatusStopped || !status.Confirmed {
		t.Fatalf("stop with a published unknown outcome = %+v %v; want the full acknowledgement", status, err)
	}
	if h.faults.firedCount() != 1 {
		t.Fatal("the fault did not fire")
	}
	if fence := h.owner.Fence().Status(); fence.Latched {
		t.Fatalf("fence after the resolved stop = %+v", fence)
	}
	if _, denied := h.owner.Fence().Denied(key); !denied {
		t.Fatal("the resolved stop's deny is not installed")
	}
	indeterminate := fenceEvents(h.recorder, mark, publication.EventIndeterminate)
	resolved := ownerEvents(h.recorder, mark, EventJournalResolved)
	recovered := fenceEvents(h.recorder, mark, publication.EventLatchRecovered)
	if len(indeterminate) != 1 || indeterminate[0].Method != StopMethod || len(resolved) != 1 || resolved[0].Error != ResolvedCommitted ||
		resolved[0].Method != StopMethod || len(recovered) != 1 || !(indeterminate[0].Seq < resolved[0].Seq && resolved[0].Seq < recovered[0].Seq) {
		t.Fatalf("trace indeterminate=%+v resolved=%+v recovered=%+v", indeterminate, resolved, recovered)
	}
}

// TestJournalResolvesARolledBackUnknownStop: the stop's transaction rolls
// back after its fence gate but reports an unknown outcome. The owner reads
// the unchanged journal back after the drain, reopens admission without the
// stop and answers a retryable busy refusal on the wire, not the unknown
// outcome; a retry commits the stop.
func TestJournalResolvesARolledBackUnknownStop(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	token := h.issue(termAgent)
	key := publication.CredentialKey(token)
	_, before := h.journal()
	h.faults.arm(faultDropsUnknown, false)
	mark := h.recorder.Mark()
	reply := h.call(token, StopMethod, map[string]any{"_meta": map[string]any{"idempotencyKey": idempotencyKey("stop-rolled-back")}})
	if reply.Error == nil || len(reply.Result) != 0 || reply.Error.Data.Code != "busy" || !reply.Error.Data.Retryable || reply.Error.Data.Details["outcome"] != nil {
		t.Fatalf("identity.stop with a rolled-back unknown outcome: HTTP %d %s; want a retryable busy refusal", reply.status, reply.raw)
	}
	if h.faults.firedCount() != 1 {
		t.Fatal("the fault did not fire")
	}
	if fence := h.owner.Fence().Status(); fence.Latched {
		t.Fatalf("fence after the resolved rollback = %+v", fence)
	}
	if _, denied := h.owner.Fence().Denied(key); denied {
		t.Fatal("a rolled-back stop installed its deny")
	}
	if _, generation := h.journal(); generation != before {
		t.Fatalf("journal generation %d -> %d after a rolled-back stop", before, generation)
	}
	resolved := ownerEvents(h.recorder, mark, EventJournalResolved)
	if len(resolved) != 1 || resolved[0].Error != ResolvedNotCommitted || len(ownerEvents(h.recorder, mark, EventIndeterminateLatched)) != 0 {
		t.Fatalf("trace resolved=%+v indeterminate_latched=%+v", resolved, ownerEvents(h.recorder, mark, EventIndeterminateLatched))
	}

	status, err := h.owner.Stop(h.ctx, selfStop(token, "stop-rolled-back-retry"))
	if err != nil || status.Status != StatusStopped {
		t.Fatalf("retry after the resolved rollback = %+v %v", status, err)
	}
	if _, denied := h.owner.Fence().Denied(key); !denied {
		t.Fatal("the retried stop's deny is not installed")
	}

	_, err = h.owner.Stop(h.ctx, selfStop(h.issue(termAgent), "stop-rolled-back-direct"))
	if err != nil {
		t.Fatalf("a later stop: %v", err)
	}
	h.faults.arm(faultDropsUnknown, false)
	_, err = h.owner.Stop(h.ctx, selfStop(h.issue(termAgent), "stop-rolled-back-typed"))
	var typed *model.Error
	if !errors.Is(err, ErrNotPublished) || !errors.As(err, &typed) || typed.Data.Code != "busy" || !typed.Data.Retryable {
		t.Fatalf("a resolved rollback = %v; want ErrNotPublished with a retryable busy refusal", err)
	}
	if _, unknown := driver.Indeterminate(err); unknown {
		t.Fatalf("a resolved rollback still reports an unknown outcome: %v", err)
	}
}

// TestJournalKeepsAnUndecidedStopLatched: the stop's COMMIT publishes but
// reports an unknown outcome, and the owner cannot drain the journal lock.
// The outcome stays unknown, the caller gets it, and admission stays
// latched; Recover then installs the durable stop and reopens admission.
func TestJournalKeepsAnUndecidedStopLatched(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	token := h.issue(termAgent)
	key := publication.CredentialKey(token)
	h.faults.arm(faultLandsUnknown, true)
	mark := h.recorder.Mark()
	_, err := h.owner.Stop(h.ctx, selfStop(token, "stop-undecided"))
	if _, unknown := driver.Indeterminate(err); !unknown {
		t.Fatalf("an undecided stop = %v; want the unknown outcome", err)
	}
	if fence := h.owner.Fence().Status(); !fence.Latched {
		t.Fatalf("fence after an undecided stop = %+v", fence)
	}
	if _, denied := h.owner.Fence().Denied(key); denied {
		t.Fatal("an undecided stop installed its deny without a read back")
	}
	if resolved := ownerEvents(h.recorder, mark, EventJournalResolved); len(resolved) != 1 || resolved[0].Error != ResolvedUnknown {
		t.Fatalf("trace resolved=%+v", resolved)
	}
	if recovered := fenceEvents(h.recorder, mark, publication.EventLatchRecovered); len(recovered) != 0 {
		t.Fatalf("an undecided outcome reopened admission: %+v", recovered)
	}
	state, _ := h.journal()
	if _, ok := stopIn(state, key); !ok {
		t.Fatal("the published stop is not in the journal")
	}
	if err := h.owner.Recover(h.ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if _, denied := h.owner.Fence().Denied(key); !denied || !h.owner.Fence().Serving() {
		t.Fatalf("after Recover: denied %v status %+v", denied, h.owner.Fence().Status())
	}
}

// TestJournalLeavesAnEarlierLatchToItsOwnRecovery: admission is already
// latched by an unrelated fault when a floor confirmation's COMMIT reports
// an unknown outcome. The owner resolves the confirmation as committed but
// does not reopen admission: the earlier latch has a cause of its own.
func TestJournalLeavesAnEarlierLatchToItsOwnRecovery(t *testing.T) {
	h := newTermHarness(t)
	h.start()
	token := h.issue(termAgent)
	key := publication.CredentialKey(token)
	h.floor.setDown(true)
	status, err := h.owner.Stop(h.ctx, selfStop(token, "stop-confirmed-late"))
	if err != nil || status.Status != StatusFloorPending {
		t.Fatalf("stop while the floor is down = %+v %v", status, err)
	}
	h.floor.setDown(false)
	h.owner.Fence().Latch("an unrelated fault")
	h.faults.arm(faultLandsUnknown, false)
	mark := h.recorder.Mark()
	if err := h.owner.Reconcile(h.ctx); err != nil {
		t.Fatalf("reconcile with a published unknown confirmation: %v", err)
	}
	state, _ := h.journal()
	if stop, _ := stopIn(state, key); stop.Confirmation == nil {
		t.Fatal("the resolved confirmation is not recorded")
	}
	resolved := ownerEvents(h.recorder, mark, EventJournalResolved)
	if len(resolved) != 1 || resolved[0].Error != ResolvedCommitted || resolved[0].Method != "owner.confirm" {
		t.Fatalf("trace resolved=%+v", resolved)
	}
	if recovered := fenceEvents(h.recorder, mark, publication.EventLatchRecovered); len(recovered) != 0 || !h.owner.Fence().Status().Latched {
		t.Fatalf("the confirmation's resolution reopened an earlier latch: %+v", recovered)
	}
	if err := h.owner.Recover(h.ctx); err != nil || !h.owner.Fence().Serving() {
		t.Fatalf("Recover: %v (status %+v)", err, h.owner.Fence().Status())
	}
}

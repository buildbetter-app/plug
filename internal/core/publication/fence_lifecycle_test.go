package publication

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestNewFenceRefusesDataUntilTheTermOpens(t *testing.T) {
	recorder := &Recorder{}
	f := newTestFence(t, Config{Tracer: recorder})
	ctx := context.Background()
	if status := f.Status(); status.Phase != PhaseNew || status.Term != 0 || status.Latched || status.Denied != 0 {
		t.Fatalf("new status = %+v", status)
	}
	if f.Serving() {
		t.Fatal("a new fence reports serving")
	}

	// Staging only reserves capacity; admission refuses and releases it.
	staged := stageFrame(t, f, testFrame("conn", "early", 1, "prepared before the term opened"))
	if admitted, err := staged.Admit(ctx); !errors.Is(err, ErrNotServing) || admitted != nil {
		t.Fatalf("Admit before open = %v, %v; want ErrNotServing and no write capability", admitted, err)
	}
	assertIdle(t, f, "after the refused admission")
	refused := eventsOf(recorder.Events(), EventAdmitRefused)
	if len(refused) != 1 || refused[0].Error != "not_serving" {
		t.Fatalf("admission refusal events = %+v", refused)
	}

	if _, err := f.BeginCommit(ctx, CommitIntent{Method: "bead.update"}); !errors.Is(err, ErrNotServing) {
		t.Fatalf("data BeginCommit before open: %v, want ErrNotServing", err)
	}
	if err := f.CheckCommit(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("CheckCommit before open: %v, want ErrNotServing", err)
	}
	if err := f.Gate(CommitIntent{Method: "bead.update"}).Acquire(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("data gate before open: %v, want ErrNotServing", err)
	}

	// The owner's own control path is admitted while the term is new.
	ticket, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.start"})
	if err != nil {
		t.Fatalf("control BeginCommit before open: %v", err)
	}
	ticket.Aborted()
	if status := f.Status(); status.Phase != PhaseNew || status.Stats.CommitRefusals != 3 {
		t.Fatalf("status after control abort = %+v", status)
	}
}

func TestTermOpenInstallsDurableStopsAtCommitted(t *testing.T) {
	recorder := &Recorder{}
	f := newTestFence(t, Config{AdmissionBudget: testTimeout, Tracer: recorder})
	ctx := context.Background()
	stoppedKey := CredentialKey("bearer-stopped-before-start")
	durable := StopRecord{Key: stoppedKey, StopID: "stop-durable", Lifetime: "credential", Term: 1, Sequence: 4}

	gate := f.Gate(CommitIntent{Control: true, Method: "owner.start", Request: "open-2"})
	if err := gate.Open(2, []StopRecord{durable}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	stopped := stageFrame(t, f, testFrame("conn", "stopped", 1, "stopped body", stoppedKey))
	free := stageFrame(t, f, testFrame("conn", "free", 1, "free body", CredentialKey("bearer-free")))
	if err := gate.Acquire(ctx); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	// Until Committed the fence is still new and the stop is not visible
	// to authentication admission.
	if status := f.Status(); status.Phase != PhaseNew || status.Denied != 0 {
		t.Fatalf("status while the open is held = %+v", status)
	}
	if _, denied := f.Denied(stoppedKey); denied {
		t.Fatal("durable stop visible before the start publication committed")
	}

	stoppedCtx, freeCtx := newBlockSignal(ctx), newBlockSignal(ctx)
	stoppedDone, freeDone := admitAsync(stopped, stoppedCtx), admitAsync(free, freeCtx)
	awaitSignal(t, stoppedCtx.blocked, "the stopped frame to wait")
	awaitSignal(t, freeCtx.blocked, "the free frame to wait")
	gate.Committed()

	// Both admissions observe the open term and the stop together.
	var stoppedErr *StoppedError
	if result := awaitAdmit(t, stoppedDone); !errors.As(result.err, &stoppedErr) || stoppedErr.Record != durable {
		t.Fatalf("stopped frame = %v, want the durable stop", result.err)
	}
	result := awaitAdmit(t, freeDone)
	if result.err != nil {
		t.Fatalf("free frame: %v", result.err)
	}
	if got := writeAll(t, result.admitted); string(got) != "free body" {
		t.Fatalf("free frame wrote %q", got)
	}
	if status := f.Status(); status.Phase != PhaseOpen || status.Term != 2 || status.Denied != 1 || status.Latched || !f.Serving() {
		t.Fatalf("status after open = %+v", status)
	}
	if record, denied := f.Denied(stoppedKey); !denied || record != durable {
		t.Fatalf("Denied = %+v, %v", record, denied)
	}
	if stats := f.Stats(); stats.Denies != 1 {
		t.Fatalf("Denies = %d, want 1", stats.Denies)
	}

	// The trace reports the installed stop and the open inside the start
	// publication, before every admission that observed them.
	events := recorder.Events()
	installed := oneEvent(t, events, EventDenyInstalled, "stop-durable")
	opened := eventsOf(events, EventTermOpened)
	committed := oneEvent(t, events, EventCommitted, "open-2")
	admit := oneEvent(t, events, EventAdmit, "free")
	refused := oneEvent(t, events, EventAdmitRefused, "stopped")
	if len(opened) != 1 || opened[0].Term != 2 {
		t.Fatalf("term_opened events = %+v", opened)
	}
	if !(installed.Seq < committed.Seq && opened[0].Seq < committed.Seq && committed.Seq < admit.Seq && committed.Seq < refused.Seq) {
		t.Fatalf("trace order deny=%d opened=%d committed=%d admit=%d refused=%d", installed.Seq, opened[0].Seq, committed.Seq, admit.Seq, refused.Seq)
	}
	if !sameKeys(installed.Keys, []Key{stoppedKey}) || installed.Term != 1 || installed.Sequence != 4 {
		t.Fatalf("deny_installed = %+v", installed)
	}
}

func TestOpenValidatesTermPhaseAndStops(t *testing.T) {
	ctx := context.Background()
	f := newTestFence(t, Config{})
	ticket, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.start"})
	if err != nil {
		t.Fatalf("BeginCommit: %v", err)
	}
	if err := ticket.Open(0, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Open(0) = %v, want ErrInvalid", err)
	}
	if err := ticket.Open(1, []StopRecord{{Key: "credential:x", StopID: "stop-x"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Open with an incomplete stop = %v, want ErrInvalid", err)
	}
	ticket.Aborted()
	if f.Status().Phase != PhaseNew {
		t.Fatal("an aborted open changed the phase")
	}
	var missing *CommitTicket
	if err := missing.Open(1, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil ticket Open = %v", err)
	}

	// A stop staged on a gate before Acquire is validated when the gate is
	// acquired, and the refusal releases the exclusive side.
	gate := f.Gate(CommitIntent{Control: true, Method: "owner.start"})
	if err := gate.Open(1, []StopRecord{{Key: "credential:y"}}); err != nil {
		t.Fatalf("gate Open staging: %v", err)
	}
	if err := gate.Acquire(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("gate Acquire with an invalid opening stop = %v, want ErrInvalid", err)
	}
	if _, _, writer := gateCounts(f.gate); writer {
		t.Fatal("refused gate kept the exclusive side")
	}
	if err := f.Gate(CommitIntent{Method: "bead.update"}).Open(1, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("data gate Open = %v, want ErrInvalid", err)
	}
	if err := f.Gate(CommitIntent{Control: true}).Open(0, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("gate Open(0) = %v, want ErrInvalid", err)
	}

	openTerm(t, f, 1)
	// Only a new fence can open, and only a control commit opens it.
	control, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.start"})
	if err != nil {
		t.Fatalf("control BeginCommit: %v", err)
	}
	if err := control.Open(2, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second Open = %v, want ErrInvalid", err)
	}
	control.Aborted()
	data, err := f.BeginCommit(ctx, CommitIntent{Method: "bead.update"})
	if err != nil {
		t.Fatalf("data BeginCommit: %v", err)
	}
	if err := data.Open(2, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("data ticket Open = %v, want ErrInvalid", err)
	}
	data.Committed()
	if status := f.Status(); status.Phase != PhaseOpen || status.Term != 1 {
		t.Fatalf("status = %+v, want term 1 open", status)
	}
}

func TestBeginCloseStopsDataButNotControlCommits(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	ctx := context.Background()
	early := admitFrame(t, f, testFrame("conn", "early", 1, "admitted before close"))
	late := stageFrame(t, f, testFrame("conn", "late", 1, "staged before close"))

	if err := f.BeginClose(ctx); err != nil {
		t.Fatalf("BeginClose: %v", err)
	}
	if status := f.Status(); status.Phase != PhaseClosing || status.Term != 1 || f.Serving() {
		t.Fatalf("status after BeginClose = %+v serving=%v", status, f.Serving())
	}
	if _, err := late.Admit(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("Admit while closing = %v, want ErrNotServing", err)
	}
	if _, err := f.BeginCommit(ctx, CommitIntent{Method: "bead.update"}); !errors.Is(err, ErrNotServing) {
		t.Fatalf("data BeginCommit while closing = %v, want ErrNotServing", err)
	}
	if err := f.CheckCommit(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("CheckCommit while closing = %v, want ErrNotServing", err)
	}
	if err := f.Gate(CommitIntent{Method: "identity.stop"}).Acquire(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("data gate while closing = %v, want ErrNotServing", err)
	}

	// The bounded close path still commits control publications.
	key := CredentialKey("bearer-closing")
	record := stopRecord(key, "stop-closing", 1)
	control, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.confirm"})
	if err != nil {
		t.Fatalf("control BeginCommit while closing: %v", err)
	}
	if err := control.Deny(record); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	control.Committed()
	if got, denied := f.Denied(key); !denied || got != record {
		t.Fatalf("Denied after a closing control commit = %+v, %v", got, denied)
	}

	// A frame admitted before the close began may still drain.
	if got := writeAll(t, early); string(got) != "admitted before close" {
		t.Fatalf("drained %q", got)
	}
	if err := f.BeginClose(ctx); err != nil || f.Status().Phase != PhaseClosing {
		t.Fatalf("repeated BeginClose = %v, phase %s", err, f.Status().Phase)
	}
	assertIdle(t, f, "after draining")
	closing := eventsOf(recorder.Events(), EventTermClosing)
	if len(closing) != 2 || closing[0].Term != 1 {
		t.Fatalf("term_closing events = %+v", closing)
	}
}

func TestCloseRefusesEveryLaterAdmissionCommitAndWrite(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	ctx := context.Background()
	undrained := admitFrame(t, f, testFrame("conn", "undrained", 1, "never drained"))
	staged := stageFrame(t, f, testFrame("conn", "staged", 1, "staged"))
	if err := f.BeginClose(ctx); err != nil {
		t.Fatalf("BeginClose: %v", err)
	}
	if err := f.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if status := f.Status(); status.Phase != PhaseClosed || f.Serving() {
		t.Fatalf("status after Close = %+v", status)
	}
	if _, err := staged.Admit(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("Admit after Close = %v", err)
	}
	for _, intent := range []CommitIntent{{Control: true, Method: "owner.confirm"}, {Method: "bead.update"}} {
		if _, err := f.BeginCommit(ctx, intent); !errors.Is(err, ErrNotServing) {
			t.Fatalf("BeginCommit(control=%v) after Close = %v", intent.Control, err)
		}
		if err := f.Gate(intent).Acquire(ctx); !errors.Is(err, ErrNotServing) {
			t.Fatalf("gate(control=%v) after Close = %v", intent.Control, err)
		}
	}
	if err := f.CheckCommit(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("CheckCommit after Close = %v", err)
	}
	if err := f.Recover(ctx, f.LatchEpoch(), nil); !errors.Is(err, ErrNotServing) {
		t.Fatalf("Recover after Close = %v", err)
	}
	if err := f.BeginClose(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("BeginClose after Close = %v", err)
	}
	if err := f.Close(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("second Close = %v", err)
	}

	// Closing the term revoked egress: an admitted frame that never drained
	// cannot reach the transport afterwards.
	called := false
	err := undrained.Write(func([]byte) error {
		called = true
		return nil
	})
	if called || !errors.Is(err, ErrNotServing) {
		t.Fatalf("Write after Close = %v (callback ran: %v), want ErrNotServing and zero bytes", err, called)
	}
	assertIdle(t, f, "after Close")
	if refused := eventsOf(recorder.Events(), EventWriteRefused); len(refused) != 1 || refused[0].Error != "not_serving" {
		t.Fatalf("write_refused events = %+v", refused)
	}
	if closed := eventsOf(recorder.Events(), EventTermClosed); len(closed) != 1 || closed[0].Term != 1 {
		t.Fatalf("term_closed events = %+v", closed)
	}
}

func TestIndeterminateLatchesDataButNotControl(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	ctx := context.Background()
	key := CredentialKey("bearer-uncertain")
	before := stageFrame(t, f, testFrame("conn", "before", 1, "staged before the uncertain commit"))

	ticket, err := f.BeginCommit(ctx, CommitIntent{Method: "identity.stop", Request: "uncertain"})
	if err != nil {
		t.Fatalf("BeginCommit: %v", err)
	}
	if err := ticket.Deny(stopRecord(key, "stop-uncertain", 1)); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	ticket.Indeterminate("commit outcome unknown")

	if status := f.Status(); !status.Latched || status.Phase != PhaseOpen || f.Serving() {
		t.Fatalf("status after Indeterminate = %+v", status)
	}
	// The outcome is unknown, so the staged deny is not installed; recovery
	// reads the durable outcome back.
	if _, denied := f.Denied(key); denied {
		t.Fatal("an indeterminate commit installed its deny")
	}
	if _, err := before.Admit(ctx); !errors.Is(err, ErrLatched) {
		t.Fatalf("Admit while latched = %v, want ErrLatched", err)
	}
	if _, err := f.BeginCommit(ctx, CommitIntent{Method: "bead.update"}); !errors.Is(err, ErrLatched) {
		t.Fatalf("data BeginCommit while latched = %v", err)
	}
	if err := f.CheckCommit(ctx); !errors.Is(err, ErrLatched) {
		t.Fatalf("CheckCommit while latched = %v", err)
	}
	if err := f.Gate(CommitIntent{Method: "identity.stop"}).Acquire(ctx); !errors.Is(err, ErrLatched) {
		t.Fatalf("data gate while latched = %v", err)
	}
	control, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.confirm"})
	if err != nil {
		t.Fatalf("control BeginCommit while latched: %v", err)
	}
	control.Committed()

	// A ticket finishes once: later calls change nothing.
	ticket.Committed()
	ticket.Aborted()
	if _, denied := f.Denied(key); denied || !f.Status().Latched {
		t.Fatal("a finished ticket changed the fence")
	}
	events := recorder.Events()
	if latched := eventsOf(events, EventIndeterminate); len(latched) != 1 || latched[0].Error != "commit outcome unknown" || latched[0].Stream != "uncertain" {
		t.Fatalf("indeterminate events = %+v", latched)
	}
	if installed := eventsOf(events, EventDenyInstalled); len(installed) != 0 {
		t.Fatalf("deny_installed after an indeterminate commit: %+v", installed)
	}

	// A gate's Indeterminate latches the same way.
	g, _ := newOpenFence(t, Config{})
	gate := g.Gate(CommitIntent{Method: "identity.stop"})
	if err := gate.Acquire(ctx); err != nil {
		t.Fatalf("gate Acquire: %v", err)
	}
	gate.Indeterminate("gate commit outcome unknown")
	if !g.Status().Latched {
		t.Fatal("gate Indeterminate did not latch")
	}
}

func TestRecoverInstallsDurableStopsAndClearsTheLatch(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	ctx := context.Background()
	key := CredentialKey("bearer-recovered")
	latch(t, f)

	// An invalid read-back refuses recovery, keeps the latch and releases
	// the exclusive side.
	if err := f.Recover(ctx, f.LatchEpoch(), []StopRecord{{Key: key}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Recover with an invalid record = %v, want ErrInvalid", err)
	}
	if !f.Status().Latched {
		t.Fatal("failed recovery cleared the latch")
	}
	if _, _, writer := gateCounts(f.gate); writer {
		t.Fatal("failed recovery kept the exclusive side")
	}

	durable := stopRecord(key, "stop-recovered", 3)
	if err := f.Recover(ctx, f.LatchEpoch(), []StopRecord{durable}); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if status := f.Status(); status.Latched || !f.Serving() || status.Denied != 1 {
		t.Fatalf("status after Recover = %+v", status)
	}
	if record, denied := f.Denied(key); !denied || record != durable {
		t.Fatalf("Denied after Recover = %+v, %v", record, denied)
	}
	var stopped *StoppedError
	if _, err := stageFrame(t, f, testFrame("conn", "keyed", 1, "keyed", key)).Admit(ctx); !errors.As(err, &stopped) {
		t.Fatalf("keyed Admit after Recover = %v, want StoppedError", err)
	}
	if got := writeAll(t, admitFrame(t, f, testFrame("conn", "free", 1, "free"))); string(got) != "free" {
		t.Fatalf("free frame wrote %q", got)
	}
	if err := f.CheckCommit(WithKeys(ctx, key)); !errors.As(err, &stopped) {
		t.Fatalf("CheckCommit for the recovered key = %v", err)
	}
	if err := f.CheckCommit(WithKeys(ctx, CredentialKey("bearer-other"))); err != nil {
		t.Fatalf("CheckCommit for another key: %v", err)
	}
	events := recorder.Events()
	installed := oneEvent(t, events, EventDenyInstalled, "stop-recovered")
	recovered := eventsOf(events, EventLatchRecovered)
	if len(recovered) != 1 || installed.Seq > recovered[0].Seq {
		t.Fatalf("recovery trace deny=%+v recovered=%+v", installed, recovered)
	}
}

// TestRecoverPublishesStopsTogetherWithTheLatchClear checks that the latch
// never reads as clear while a recovered stop is still missing: the
// lock-free authentication check (Denied) and Serving must not see a
// reopened fence with an old stop set.
//
// The test holds a read lock on the fence state so that Recover's state
// update queues behind it, then queues an observer behind that update.
// sync.RWMutex hands the lock to queued readers as soon as the update
// releases it, before any later update, so the observer sees exactly the
// state that the first update published.
func TestRecoverPublishesStopsTogetherWithTheLatchClear(t *testing.T) {
	f, _ := newOpenFence(t, Config{})
	key := CredentialKey("bearer-recovered-atomically")
	latch(t, f)
	epoch := f.LatchEpoch()

	f.state.RLock()
	recoverDone := make(chan error, 1)
	go func() {
		recoverDone <- f.Recover(context.Background(), epoch, []StopRecord{stopRecord(key, "stop-atomic", 1)})
	}()
	// TryRLock fails once Recover's state update is queued.
	deadline := time.Now().Add(testTimeout)
	for {
		if !f.state.TryRLock() {
			break
		}
		f.state.RUnlock()
		if time.Now().After(deadline) {
			f.state.RUnlock()
			t.Fatal("Recover never reached its state update")
		}
		time.Sleep(time.Millisecond)
	}
	type view struct{ latched, denied bool }
	observed := make(chan view, 1)
	go func() {
		f.state.RLock()
		_, denied := f.denied[key]
		observed <- view{latched: f.latched, denied: denied}
		f.state.RUnlock()
	}()
	time.Sleep(50 * time.Millisecond) // let the observer queue behind the update
	f.state.RUnlock()

	select {
	case v := <-observed:
		if !v.latched && !v.denied {
			t.Fatal("the latch read as clear before the recovered stop was installed")
		}
	case <-time.After(testTimeout):
		t.Fatal("observer never ran")
	}
	if err := awaitError(t, recoverDone, "Recover"); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if _, denied := f.Denied(key); !denied || f.Status().Latched {
		t.Fatal("recovery did not finish")
	}
}

// TestLatchClosesAdmissionWithoutWaiting checks that Latch closes data
// admission and data commits at once, even while another writer holds the
// exclusive side, and that Recover clears it.
func TestLatchClosesAdmissionWithoutWaiting(t *testing.T) {
	ctx := context.Background()
	f, recorder := newOpenFence(t, Config{})
	staged := stageFrame(t, f, testFrame("conn", "before", 1, "before"))
	admitted, err := staged.Admit(ctx)
	if err != nil {
		t.Fatalf("Admit before the latch: %v", err)
	}
	holder, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "test.hold"})
	if err != nil {
		t.Fatalf("BeginCommit(test.hold): %v", err)
	}
	done := make(chan struct{})
	go func() {
		f.Latch("test fault")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(f.Config().PublicationBudget):
		t.Fatal("Latch waited for the exclusive side")
	}
	holder.Aborted()
	f.Latch("second fault")
	if status := f.Status(); !status.Latched || f.Serving() {
		t.Fatalf("status after Latch = %+v", status)
	}
	if got := writeAll(t, admitted); string(got) != "before" {
		t.Fatalf("frame admitted before the latch wrote %q", got)
	}
	if _, err := stageFrame(t, f, testFrame("conn", "after", 1, "after")).Admit(ctx); !errors.Is(err, ErrLatched) {
		t.Fatalf("Admit after Latch = %v, want ErrLatched", err)
	}
	if _, err := f.BeginCommit(ctx, CommitIntent{Method: "bead.create"}); !errors.Is(err, ErrLatched) {
		t.Fatalf("data BeginCommit after Latch = %v, want ErrLatched", err)
	}
	if err := f.Recover(ctx, f.LatchEpoch(), nil); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if !f.Serving() {
		t.Fatal("Recover did not clear the latch")
	}
	latched := eventsOf(recorder.Events(), EventLatched)
	if len(latched) != 1 || latched[0].Error != "test fault" || latched[0].Term != 1 {
		t.Fatalf("latch trace = %+v, want exactly the first latch", latched)
	}
}

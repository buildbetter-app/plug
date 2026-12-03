package publication

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// These tests cover the control lane (StageControl): a reservation outside
// the ordinary lane's caps for typed control responses that depend on no
// key, admitted within the caller's control budget instead of the ordinary
// admission budget, and still refused while the term is not open or
// admission is latched.

func controlFrame(connection, stream, body string) Frame {
	return Frame{Route: "rpc", Connection: connection, Stream: stream, Sequence: 1, Bytes: []byte(body)}
}

func stageControl(t *testing.T, f *Fence, frame Frame, budget time.Duration) *Staged {
	t.Helper()
	staged, err := f.StageControl(context.Background(), frame, budget)
	if err != nil {
		t.Fatalf("StageControl(%s/%s): %v", frame.Connection, frame.Stream, err)
	}
	return staged
}

// TestControlLaneIsOutsideTheOrdinaryCaps: with the ordinary lane's one slot
// and one per-connection frame taken, an ordinary frame is refused at
// reservation, but a control response on the same connection is staged,
// admitted and written. Its events carry the control lane and no key, and
// its reservation is counted and released apart from the ordinary lane's.
func TestControlLaneIsOutsideTheOrdinaryCaps(t *testing.T) {
	f, recorder := newOpenFence(t, Config{MaxSlots: 1, MaxPerConnection: 1})
	held := stageFrame(t, f, testFrame("conn-1", "data", 1, "held data frame", "k1"))
	if _, err := f.Stage(context.Background(), testFrame("conn-1", "data-2", 1, "refused data frame")); !errors.Is(err, ErrCapacity) {
		t.Fatalf("ordinary Stage on a full lane = %v, want ErrCapacity", err)
	}
	staged := stageControl(t, f, controlFrame("conn-1", "answer", "stop status"), time.Second)
	if info := staged.Info(); !info.Control || len(info.Keys) != 0 || info.Length != len("stop status") {
		t.Fatalf("control frame binding %+v", info)
	}
	if stats := f.Stats(); stats.OutstandingControl != 1 || stats.OutstandingFrames != 1 || stats.OutstandingBytes != int64(len("held data frame")) {
		t.Fatalf("stats while both lanes hold a frame: %+v", stats)
	}
	admitted, err := staged.Admit(context.Background())
	if err != nil {
		t.Fatalf("control Admit on a full ordinary lane: %v", err)
	}
	if written := writeAll(t, admitted); string(written) != "stop status" {
		t.Fatalf("control frame wrote %q", written)
	}
	if stats := f.Stats(); stats.OutstandingControl != 0 || stats.OutstandingFrames != 1 {
		t.Fatalf("stats after the control write: %+v", stats)
	}
	for _, kind := range []string{EventStage, EventAdmit} {
		event := oneEvent(t, recorder.Events(), kind, "answer")
		if event.Detail != LaneControl || len(event.Keys) != 0 {
			t.Fatalf("control %s event %+v; want the control lane and no key", kind, event)
		}
	}
	if event := oneEvent(t, recorder.Events(), EventStage, "data"); event.Detail != "" {
		t.Fatalf("ordinary stage event %+v carries a lane", event)
	}
	held.Discard()
	assertIdle(t, f, "after both lanes drained")
}

// TestControlLaneRefusesInvalidFrames: a control response depends on no key
// and needs a positive budget; a frame over MaxFrameBytes is too large and a
// frame whose authority ended is expired, each before any reservation.
func TestControlLaneRefusesInvalidFrames(t *testing.T) {
	f, recorder := newOpenFence(t, Config{MaxFrameBytes: 8, MaxPayloadBytes: 64})
	keyed := controlFrame("conn-1", "keyed", "status")
	keyed.Keys = []Key{"k1"}
	for name, tc := range map[string]struct {
		frame  Frame
		budget time.Duration
		want   error
	}{
		"keys":      {keyed, time.Second, ErrInvalid},
		"no budget": {controlFrame("conn-1", "budget", "status"), 0, ErrInvalid},
		"no bytes":  {controlFrame("conn-1", "empty", ""), time.Second, ErrInvalid},
		"too large": {controlFrame("conn-1", "large", "status over eight bytes"), time.Second, ErrTooLarge},
		"expired":   {Frame{Route: "rpc", Connection: "conn-1", Stream: "expired", Bytes: []byte("status"), NotAfter: time.Now().Add(-time.Second)}, time.Second, ErrExpired},
	} {
		if staged, err := f.StageControl(context.Background(), tc.frame, tc.budget); staged != nil || !errors.Is(err, tc.want) {
			t.Fatalf("%s: StageControl = %v, %v; want %v", name, staged, err, tc.want)
		}
	}
	if refused := oneEvent(t, recorder.Events(), EventStageRefused, "large"); refused.Error != "too_large" || refused.Detail != LaneControl {
		t.Fatalf("too large control refusal %+v", refused)
	}
	if stats := f.Stats(); stats.OutstandingControl != 0 {
		t.Fatalf("refused control frames left %d reservations", stats.OutstandingControl)
	}
}

// TestControlAdmissionOutwaitsAnExclusiveHolder: while an exclusive holder
// keeps the fence past the ordinary admission budget, an ordinary admission
// is refused at that budget, but a control response's admission keeps
// waiting within its control budget and is admitted once the holder lets
// go.
func TestControlAdmissionOutwaitsAnExclusiveHolder(t *testing.T) {
	const ordinary = 20 * time.Millisecond
	f, _ := newOpenFence(t, Config{AdmissionBudget: ordinary, PublicationBudget: testTimeout})
	data := stageFrame(t, f, testFrame("conn-1", "data", 1, "data"))
	answer := stageControl(t, f, controlFrame("conn-2", "answer", "stop status"), testTimeout)
	holder := holdExclusive(t, f)
	signal := newBlockSignal(context.Background())
	pending := admitAsync(answer, signal)
	awaitSignal(t, signal.blocked, "the control admission to wait on the fence")
	if refused := awaitAdmit(t, admitAsync(data, context.Background())); !errors.Is(refused.err, ErrDeadline) {
		t.Fatalf("ordinary admission under the holder = %v, want ErrDeadline", refused.err)
	}
	select {
	case result := <-pending:
		t.Fatalf("the control admission returned under the holder: %v", result.err)
	case <-time.After(5 * ordinary):
	}
	holder.Aborted()
	result := awaitAdmit(t, pending)
	if result.err != nil || result.elapsed <= 5*ordinary {
		t.Fatalf("control admission = %v after %v; want admitted after the holder let go", result.err, result.elapsed)
	}
	if written := writeAll(t, result.admitted); string(written) != "stop status" {
		t.Fatalf("control frame wrote %q", written)
	}
	assertIdle(t, f, "after the holder")
}

// TestControlAdmissionIsBounded: a control admission still ends at its
// control budget, or earlier at the caller's deadline, and releases its
// reservation.
func TestControlAdmissionIsBounded(t *testing.T) {
	const budget = 150 * time.Millisecond
	f, recorder := newOpenFence(t, Config{AdmissionBudget: 10 * time.Millisecond, PublicationBudget: testTimeout})
	holder := holdExclusive(t, f)
	defer holder.Aborted()
	result := awaitAdmit(t, admitAsync(stageControl(t, f, controlFrame("conn-1", "budget", "status"), budget), context.Background()))
	if !errors.Is(result.err, ErrDeadline) || result.elapsed < budget {
		t.Fatalf("control admission over its budget = %v after %v; want ErrDeadline after %v", result.err, result.elapsed, budget)
	}
	if refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "budget"); refused.Error != "deadline" || refused.Detail != LaneControl {
		t.Fatalf("control admission refusal %+v", refused)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	staged, err := f.StageControl(ctx, controlFrame("conn-1", "caller", "status"), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	result = awaitAdmit(t, admitAsync(staged, ctx))
	if !errors.Is(result.err, ErrDeadline) || result.elapsed > testTimeout/2 {
		t.Fatalf("control admission past the caller's deadline = %v after %v", result.err, result.elapsed)
	}
	if stats := f.Stats(); stats.OutstandingControl != 0 {
		t.Fatalf("refused control admissions left %d reservations", stats.OutstandingControl)
	}
}

// TestControlAdmissionRefusesWithoutAServingTerm: the control lane admits
// nothing while the term is not open or admission is latched.
func TestControlAdmissionRefusesWithoutAServingTerm(t *testing.T) {
	fresh := newTestFence(t, Config{})
	if _, err := stageControl(t, fresh, controlFrame("conn-1", "new", "status"), time.Second).Admit(context.Background()); !errors.Is(err, ErrNotServing) {
		t.Fatalf("control admission before the term opens = %v, want ErrNotServing", err)
	}
	f, _ := newOpenFence(t, Config{})
	latch(t, f)
	if _, err := stageControl(t, f, controlFrame("conn-1", "latched", "status"), time.Second).Admit(context.Background()); !errors.Is(err, ErrLatched) {
		t.Fatalf("control admission while latched = %v, want ErrLatched", err)
	}
	if err := f.Recover(context.Background(), f.LatchEpoch(), nil); err != nil {
		t.Fatal(err)
	}
	if err := f.BeginClose(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := stageControl(t, f, controlFrame("conn-1", "closing", "status"), time.Second).Admit(context.Background()); !errors.Is(err, ErrNotServing) {
		t.Fatalf("control admission while closing = %v, want ErrNotServing", err)
	}
	if stats := f.Stats(); stats.OutstandingControl != 0 {
		t.Fatalf("refused control admissions left %d reservations", stats.OutstandingControl)
	}
}

// TestControlLaneIsBoundedAndWaitsForASlot: the control lane holds at most
// ControlSlots frames. A full lane makes the next control response wait
// within its budget: it is refused with ErrCapacity when no slot frees, is
// staged as soon as one frees, and a cancelled caller stops waiting.
func TestControlLaneIsBoundedAndWaitsForASlot(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	held := make([]*Staged, ControlSlots)
	for i := range held {
		held[i] = stageControl(t, f, controlFrame(fmt.Sprintf("conn-%d", i), "held", "status"), time.Second)
	}
	const budget = 100 * time.Millisecond
	began := time.Now()
	if staged, err := f.StageControl(context.Background(), controlFrame("conn-x", "full", "status"), budget); staged != nil || !errors.Is(err, ErrCapacity) || time.Since(began) < budget {
		t.Fatalf("StageControl on a full control lane = %v, %v after %v; want ErrCapacity after %v", staged, err, time.Since(began), budget)
	}
	if refused := oneEvent(t, recorder.Events(), EventStageRefused, "full"); refused.Error != "capacity" || refused.Detail != LaneControl || refused.WaitNanos < budget.Nanoseconds() {
		t.Fatalf("full control lane refusal %+v", refused)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancelled := make(chan error, 1)
	go func() {
		_, err := f.StageControl(ctx, controlFrame("conn-y", "cancelled", "status"), testTimeout)
		cancelled <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := awaitError(t, cancelled, "the cancelled control reservation"); !errors.Is(err, ErrCancelled) {
		t.Fatalf("cancelled control reservation = %v, want ErrCancelled", err)
	}

	waiting := make(chan error, 1)
	go func() {
		staged, err := f.StageControl(context.Background(), controlFrame("conn-z", "waiting", "status"), testTimeout)
		if err == nil {
			staged.Discard()
		}
		waiting <- err
	}()
	time.Sleep(20 * time.Millisecond)
	held[0].Discard()
	if err := awaitError(t, waiting, "the waiting control reservation"); err != nil {
		t.Fatalf("control reservation after a slot freed = %v", err)
	}
	for _, staged := range held[1:] {
		staged.Discard()
	}
	if stats := f.Stats(); stats.OutstandingControl != 0 {
		t.Fatalf("the control lane kept %d reservations", stats.OutstandingControl)
	}
}

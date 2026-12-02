package publication

import (
	"context"
	"errors"
	"testing"
	"time"
)

// assertBoundedRefusal checks a refused acquisition: it returned no earlier
// than its deadline (Go timers never fire early) and its measured wait is
// close to the budget, with generous bounds for a loaded host.
func assertBoundedRefusal(t *testing.T, what string, err error, wait time.Duration, returned, deadline time.Time, budget time.Duration) {
	t.Helper()
	if !errors.Is(err, ErrDeadline) {
		t.Fatalf("%s: err = %v, want ErrDeadline", what, err)
	}
	if returned.Before(deadline) {
		t.Fatalf("%s: refused %v before its deadline", what, deadline.Sub(returned))
	}
	if wait < budget/2 || wait > budget+2*time.Second {
		t.Fatalf("%s: measured wait %v, want about %v", what, wait, budget)
	}
}

func TestGateSharedAcquisitionsCoexist(t *testing.T) {
	g := newGate()
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := g.rlock(ctx, pastDeadline()); err != nil {
			t.Fatalf("shared acquisition %d had to wait: %v", i, err)
		}
	}
	if readers, waiting, writer := gateCounts(g); readers != 3 || waiting != 0 || writer {
		t.Fatalf("gate readers=%d waiting=%d writer=%v, want three shared holders", readers, waiting, writer)
	}
	for i := 0; i < 3; i++ {
		g.runlock()
	}
	if _, err := g.lock(ctx, pastDeadline()); err != nil {
		t.Fatalf("exclusive acquisition after the readers left: %v", err)
	}
	g.unlock()
}

func TestGateExclusiveExcludesSharedAndExclusive(t *testing.T) {
	g := newGate()
	ctx := context.Background()
	const budget = 50 * time.Millisecond
	if _, err := g.lock(ctx, pastDeadline()); err != nil {
		t.Fatalf("first exclusive acquisition: %v", err)
	}
	deadline := time.Now().Add(budget)
	wait, err := g.rlock(ctx, deadline)
	assertBoundedRefusal(t, "shared behind exclusive", err, wait, time.Now(), deadline, budget)
	deadline = time.Now().Add(budget)
	wait, err = g.lock(ctx, deadline)
	assertBoundedRefusal(t, "exclusive behind exclusive", err, wait, time.Now(), deadline, budget)
	if readers, waiting, writer := gateCounts(g); readers != 0 || waiting != 0 || !writer {
		t.Fatalf("after refusals readers=%d waiting=%d writer=%v, want only the holder", readers, waiting, writer)
	}
	g.unlock()

	if _, err := g.rlock(ctx, pastDeadline()); err != nil {
		t.Fatalf("shared acquisition after release: %v", err)
	}
	deadline = time.Now().Add(budget)
	wait, err = g.lock(ctx, deadline)
	assertBoundedRefusal(t, "exclusive behind shared", err, wait, time.Now(), deadline, budget)
	g.runlock()
	if _, err := g.lock(ctx, pastDeadline()); err != nil {
		t.Fatalf("exclusive acquisition after release: %v", err)
	}
	g.unlock()
}

func TestGateWaitingWriterBlocksNewReaders(t *testing.T) {
	g := newGate()
	ctx := context.Background()
	if _, err := g.rlock(ctx, pastDeadline()); err != nil {
		t.Fatalf("first reader: %v", err)
	}
	writer := newBlockSignal(ctx)
	writerDone := make(chan error, 1)
	go func() {
		_, err := g.lock(writer, time.Now().Add(testTimeout))
		writerDone <- err
	}()
	awaitSignal(t, writer.blocked, "the writer to wait")
	if _, waiting, _ := gateCounts(g); waiting != 1 {
		t.Fatalf("waiting writers = %d, want 1", waiting)
	}

	// Only a reader holds the gate, yet the waiting writer keeps a new
	// reader out: a stream of reads cannot starve a stop.
	const budget = 50 * time.Millisecond
	deadline := time.Now().Add(budget)
	wait, err := g.rlock(ctx, deadline)
	assertBoundedRefusal(t, "new reader behind a waiting writer", err, wait, time.Now(), deadline, budget)
	select {
	case err := <-writerDone:
		t.Fatalf("writer acquired while a reader held the gate: %v", err)
	default:
	}

	g.runlock()
	if err := awaitError(t, writerDone, "the writer after the last reader left"); err != nil {
		t.Fatalf("writer after the last reader left: %v", err)
	}
	if _, err := g.rlock(ctx, pastDeadline()); !errors.Is(err, ErrDeadline) {
		t.Fatalf("reader while the writer holds: %v, want ErrDeadline", err)
	}
	g.unlock()
	if _, err := g.rlock(ctx, pastDeadline()); err != nil {
		t.Fatalf("reader after the writer released: %v", err)
	}
	g.runlock()
}

func TestGateContextCancellationRefuses(t *testing.T) {
	g := newGate()
	if _, err := g.lock(context.Background(), pastDeadline()); err != nil {
		t.Fatalf("holder: %v", err)
	}
	for _, side := range []string{"shared", "exclusive"} {
		base, cancel := context.WithCancel(context.Background())
		ctx := newBlockSignal(base)
		type outcome struct {
			wait time.Duration
			err  error
		}
		done := make(chan outcome, 1)
		go func() {
			deadline := time.Now().Add(testTimeout)
			var o outcome
			if side == "shared" {
				o.wait, o.err = g.rlock(ctx, deadline)
			} else {
				o.wait, o.err = g.lock(ctx, deadline)
			}
			done <- o
		}()
		awaitSignal(t, ctx.blocked, side+" waiter to block")
		cancel()
		select {
		case o := <-done:
			if !errors.Is(o.err, ErrDeadline) {
				t.Fatalf("%s wait after cancellation: %v, want ErrDeadline", side, o.err)
			}
			if o.wait >= testTimeout/2 {
				t.Fatalf("%s wait %v ran toward its deadline instead of ending at cancellation", side, o.wait)
			}
		case <-time.After(testTimeout):
			t.Fatalf("%s waiter ignored cancellation", side)
		}
	}
	if readers, waiting, writer := gateCounts(g); readers != 0 || waiting != 0 || !writer {
		t.Fatalf("after canceled waiters readers=%d waiting=%d writer=%v, want only the holder", readers, waiting, writer)
	}
	g.unlock()
	if _, err := g.rlock(context.Background(), pastDeadline()); err != nil {
		t.Fatalf("reader after the canceled writer: %v", err)
	}
	g.runlock()
}

func TestGateTimedOutWriterLeavesNoWaitingCount(t *testing.T) {
	g := newGate()
	ctx := context.Background()
	if _, err := g.rlock(ctx, pastDeadline()); err != nil {
		t.Fatalf("reader: %v", err)
	}
	const budget = 50 * time.Millisecond
	deadline := time.Now().Add(budget)
	wait, err := g.lock(ctx, deadline)
	assertBoundedRefusal(t, "writer behind a reader", err, wait, time.Now(), deadline, budget)
	if readers, waiting, writer := gateCounts(g); readers != 1 || waiting != 0 || writer {
		t.Fatalf("after the timed-out writer readers=%d waiting=%d writer=%v, want one reader and no waiting writer", readers, waiting, writer)
	}
	// The original reader still holds, and a new reader proceeds without
	// waiting: no phantom writer keeps readers out.
	if _, err := g.rlock(ctx, pastDeadline()); err != nil {
		t.Fatalf("reader after the timed-out writer: %v", err)
	}
	g.runlock()
	g.runlock()
	if _, err := g.lock(ctx, pastDeadline()); err != nil {
		t.Fatalf("writer once the readers left: %v", err)
	}
	g.unlock()
}

func TestGateWriterGivingUpWakesQueuedReaders(t *testing.T) {
	g := newGate()
	ctx := context.Background()
	if _, err := g.rlock(ctx, pastDeadline()); err != nil {
		t.Fatalf("reader: %v", err)
	}
	writerBase, cancelWriter := context.WithCancel(ctx)
	writer := newBlockSignal(writerBase)
	writerDone := make(chan error, 1)
	go func() {
		_, err := g.lock(writer, time.Now().Add(testTimeout))
		writerDone <- err
	}()
	awaitSignal(t, writer.blocked, "the writer to wait")

	reader := newBlockSignal(ctx)
	readerDone := make(chan error, 1)
	go func() {
		_, err := g.rlock(reader, time.Now().Add(testTimeout))
		readerDone <- err
	}()
	awaitSignal(t, reader.blocked, "the reader to queue behind the writer")

	cancelWriter()
	if err := awaitError(t, writerDone, "the writer to give up"); !errors.Is(err, ErrDeadline) {
		t.Fatalf("writer: %v, want ErrDeadline", err)
	}
	// The queued reader must not wait for its own deadline: the writer's
	// departure wakes it.
	select {
	case err := <-readerDone:
		if err != nil {
			t.Fatalf("queued reader: %v", err)
		}
	case <-time.After(testTimeout / 2):
		t.Fatal("a queued reader stayed blocked after the waiting writer gave up")
	}
	if readers, waiting, writerHeld := gateCounts(g); readers != 2 || waiting != 0 || writerHeld {
		t.Fatalf("readers=%d waiting=%d writer=%v, want two readers", readers, waiting, writerHeld)
	}
	g.runlock()
	g.runlock()
}

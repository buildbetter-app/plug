package publication

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestRecorderAssignsIncreasingSeqAcrossGoroutines(t *testing.T) {
	recorder := &Recorder{}
	const workers, perWorker = 16, 200
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 1; i <= perWorker; i++ {
				recorder.Trace(Event{Kind: "probe", Stream: fmt.Sprintf("worker-%d", worker), Sequence: uint64(i)})
			}
		}(w)
	}
	wg.Wait()
	events := recorder.Events()
	if len(events) != workers*perWorker {
		t.Fatalf("%d events, want %d", len(events), workers*perWorker)
	}
	last := map[string]uint64{}
	for i, event := range events {
		if event.Seq != uint64(i+1) {
			t.Fatalf("event %d has Seq %d, want strictly increasing from 1", i, event.Seq)
		}
		if event.At.IsZero() {
			t.Fatalf("event %d has no time", i)
		}
		// Each goroutine's reports keep their order.
		if event.Sequence != last[event.Stream]+1 {
			t.Fatalf("%s reported %d after %d", event.Stream, event.Sequence, last[event.Stream])
		}
		last[event.Stream] = event.Sequence
	}
	if mark := recorder.Mark(); mark != workers*perWorker {
		t.Fatalf("Mark = %d", mark)
	}
}

func TestRecorderSinceMarkAndCopies(t *testing.T) {
	recorder := &Recorder{}
	recorder.Trace(Event{Kind: "before"})
	mark := recorder.Mark()
	recorder.Trace(Event{Kind: "after", Keys: []Key{"credential:a"}})
	recorder.Trace(Event{Kind: "after"})
	since := recorder.Since(mark)
	if len(since) != 2 || since[0].Seq != mark+1 || since[1].Seq != mark+2 || since[0].Kind != "after" {
		t.Fatalf("Since(%d) = %+v", mark, since)
	}
	if all := recorder.Since(0); len(all) != 3 {
		t.Fatalf("Since(0) = %d events", len(all))
	}
	if none := recorder.Since(recorder.Mark()); len(none) != 0 {
		t.Fatalf("Since(latest) = %+v", none)
	}
	// Returned events are copies: changing them changes nothing recorded.
	since[0].Keys[0] = "credential:changed"
	if got := recorder.Since(mark)[0].Keys[0]; got != "credential:a" {
		t.Fatalf("recorded keys changed to %q", got)
	}
	// Recording copies the caller's keys as well.
	keys := []Key{"credential:b"}
	recorder.Trace(Event{Kind: "copy", Keys: keys})
	keys[0] = "credential:changed"
	if got := eventsOf(recorder.Events(), "copy")[0].Keys[0]; got != "credential:b" {
		t.Fatalf("recorded keys follow the caller's slice: %q", got)
	}
	at := time.Date(2026, time.December, 2, 0, 0, 0, 0, time.UTC)
	recorder.Trace(Event{Kind: "stamped", At: at})
	if got := eventsOf(recorder.Events(), "stamped")[0].At; !got.Equal(at) {
		t.Fatalf("explicit time replaced: %v", got)
	}

	var missing *Recorder
	missing.Trace(Event{Kind: "dropped"})
	if missing.Events() != nil || missing.Mark() != 0 || len(missing.Since(0)) != 0 {
		t.Fatal("a nil recorder reports events")
	}
}

func TestTeeReportsToEveryTracerInOrder(t *testing.T) {
	first, second := &Recorder{}, &Recorder{}
	tee := Tee{first, nil, second}
	tee.Trace(Event{Kind: "one"})
	tee.Trace(Event{Kind: "two"})
	for _, recorder := range []*Recorder{first, second} {
		events := recorder.Events()
		if len(events) != 2 || events[0].Kind != "one" || events[1].Kind != "two" {
			t.Fatalf("tee delivered %+v", events)
		}
	}
}

func TestFenceEventsCarryFrameBindingKeysAndWaits(t *testing.T) {
	f, recorder := newOpenFence(t, Config{AdmissionBudget: testTimeout, PublicationBudget: testTimeout})
	ctx := context.Background()
	key := CredentialKey("bearer-trace")
	body := `{"jsonrpc":"2.0","id":3,"result":null}`
	digest := digestOf([]byte(body))
	mark := recorder.Mark()

	staged := stageFrame(t, f, Frame{Route: "watch", Connection: "conn-trace", Stream: "request-3", Sequence: 3, Keys: []Key{key}, Bytes: []byte(body)})
	const held = 20 * time.Millisecond
	holder := holdExclusive(t, f)
	waiter := newBlockSignal(ctx)
	done := admitAsync(staged, waiter)
	awaitSignal(t, waiter.blocked, "admission to wait")
	time.Sleep(held)
	holder.Aborted()
	result := awaitAdmit(t, done)
	if result.err != nil {
		t.Fatalf("Admit: %v", result.err)
	}
	writeAll(t, result.admitted)

	if err := f.CheckCommit(WithRequest(WithKeys(ctx, key), "request-3")); err != nil {
		t.Fatalf("CheckCommit: %v", err)
	}
	// A writer that waits behind a reader reports its wait.
	if _, err := f.gate.rlock(ctx, pastDeadline()); err != nil {
		t.Fatalf("reader: %v", err)
	}
	writer := newBlockSignal(ctx)
	type begun struct {
		ticket *CommitTicket
		err    error
	}
	beginDone := make(chan begun, 1)
	go func() {
		ticket, err := f.BeginCommit(writer, CommitIntent{Keys: []Key{key}, Method: "bead.update", Request: "commit-3"})
		beginDone <- begun{ticket, err}
	}()
	awaitSignal(t, writer.blocked, "the writer to wait")
	time.Sleep(held)
	f.gate.runlock()
	var commit begun
	select {
	case commit = <-beginDone:
	case <-time.After(testTimeout):
		t.Fatal("writer did not acquire")
	}
	if commit.err != nil {
		t.Fatalf("BeginCommit: %v", commit.err)
	}
	if commit.ticket.Wait() < held || commit.ticket.Term() != 1 {
		t.Fatalf("ticket wait %v term %d", commit.ticket.Wait(), commit.ticket.Term())
	}
	commit.ticket.Committed()

	events := recorder.Since(mark)
	for _, event := range events {
		if event.Source != SourceFence || event.At.IsZero() || event.Seq <= mark {
			t.Fatalf("event %+v lacks source, time or order", event)
		}
	}
	stage := oneEvent(t, events, EventStage, "request-3")
	if stage.Route != "watch" || stage.Connection != "conn-trace" || stage.Sequence != 3 || stage.Length != len(body) || stage.Digest != digest || !sameKeys(stage.Keys, []Key{key}) {
		t.Fatalf("stage = %+v", stage)
	}
	admit := oneEvent(t, events, EventAdmit, "request-3")
	if admit.Term != 1 || admit.Digest != digest || admit.Length != len(body) || admit.Sequence != 3 || !sameKeys(admit.Keys, []Key{key}) || time.Duration(admit.WaitNanos) < held {
		t.Fatalf("admit = %+v", admit)
	}
	for _, kind := range []string{EventWriteBegin, EventWriteEnd} {
		write := oneEvent(t, events, kind, "request-3")
		if write.Digest != digest || write.Length != len(body) || write.Sequence != 3 || write.Route != "watch" {
			t.Fatalf("%s = %+v", kind, write)
		}
	}
	checked := oneEvent(t, events, EventCommitChecked, "request-3")
	if checked.Term != 1 || !sameKeys(checked.Keys, []Key{key}) {
		t.Fatalf("commit_checked = %+v", checked)
	}
	begin := oneEvent(t, events, EventCommitBegin, "commit-3")
	if begin.Term != 1 || begin.Method != "bead.update" || !sameKeys(begin.Keys, []Key{key}) || time.Duration(begin.WaitNanos) < held {
		t.Fatalf("commit_begin = %+v", begin)
	}
	committed := oneEvent(t, events, EventCommitted, "commit-3")
	if committed.Term != 1 || committed.Method != "bead.update" || !sameKeys(committed.Keys, []Key{key}) {
		t.Fatalf("committed = %+v", committed)
	}
	if aborted := eventsOf(events, EventAborted); len(aborted) != 1 || aborted[0].Method != "owner.confirm" {
		t.Fatalf("aborted = %+v", aborted)
	}
	if stats := f.Stats(); stats.MaxCommitWait < held || stats.MaxAdmissionWait < held || stats.MaxExclusiveHold <= 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

// pausingTracer records into a Recorder, but the first time it receives an
// event of kind it blocks before recording it until resume is closed.
type pausingTracer struct {
	recorder *Recorder
	kind     string
	once     sync.Once
	paused   chan struct{}
	resume   chan struct{}
}

func newPausingTracer(kind string) *pausingTracer {
	return &pausingTracer{recorder: &Recorder{}, kind: kind, paused: make(chan struct{}), resume: make(chan struct{})}
}

func (p *pausingTracer) Trace(event Event) {
	if event.Kind == p.kind {
		first := false
		p.once.Do(func() { first = true })
		if first {
			close(p.paused)
			<-p.resume
		}
	}
	p.recorder.Trace(event)
}

// TestTraceOrderPlacesAnAdmissionBeforeALaterStop delays the report of an
// admission while a keyed stop for the same key runs. The admission
// linearized first, so the trace must report it first: otherwise the
// evidence would show a frame admitted after the deny that should have
// refused it.
func TestTraceOrderPlacesAnAdmissionBeforeALaterStop(t *testing.T) {
	tracer := newPausingTracer(EventAdmit)
	f := newTestFence(t, Config{Tracer: tracer, AdmissionBudget: testTimeout, PublicationBudget: testTimeout})
	openTerm(t, f, 1)
	ctx := context.Background()
	key := CredentialKey("bearer-trace-order")
	staged := stageFrame(t, f, testFrame("conn", "early", 1, "early", key))
	done := admitAsync(staged, ctx)
	awaitSignal(t, tracer.paused, "the admission report")

	stopDone := make(chan error, 1)
	go func() {
		ticket, err := f.BeginCommit(ctx, CommitIntent{Method: "identity.stop", Request: "stop-order"})
		if err == nil {
			err = ticket.Deny(stopRecord(key, "stop-trace-order", 1))
			ticket.Committed()
		}
		stopDone <- err
	}()
	// Give the stop a chance to overtake the admission's report.
	stopFinished := false
	select {
	case err := <-stopDone:
		stopFinished = true
		if err != nil {
			t.Fatalf("stop: %v", err)
		}
	case <-time.After(100 * time.Millisecond):
	}
	close(tracer.resume)
	result := awaitAdmit(t, done)
	if result.err != nil {
		t.Fatalf("Admit: %v", result.err)
	}
	if !stopFinished {
		if err := awaitError(t, stopDone, "the stop"); err != nil {
			t.Fatalf("stop: %v", err)
		}
	}
	events := tracer.recorder.Events()
	admit := oneEvent(t, events, EventAdmit, "early")
	installed := oneEvent(t, events, EventDenyInstalled, "stop-trace-order")
	if admit.Seq > installed.Seq {
		t.Fatalf("trace reports the admission (seq %d) after the deny it preceded (seq %d)", admit.Seq, installed.Seq)
	}
	// Ordering (a) still holds: the admitted frame drains after the stop.
	if got := writeAll(t, result.admitted); string(got) != "early" {
		t.Fatalf("wrote %q", got)
	}
}

// TestTraceOrderPlacesAStopBeforeTheAdmissionsItRefuses delays the report of
// an installed deny while an admission for its key runs. The admission is
// refused by that deny, so the trace must report the deny first.
func TestTraceOrderPlacesAStopBeforeTheAdmissionsItRefuses(t *testing.T) {
	tracer := newPausingTracer(EventDenyInstalled)
	f := newTestFence(t, Config{Tracer: tracer, AdmissionBudget: testTimeout, PublicationBudget: testTimeout})
	openTerm(t, f, 1)
	ctx := context.Background()
	key := CredentialKey("bearer-trace-stop")
	staged := stageFrame(t, f, testFrame("conn", "late", 1, "late", key))

	stopDone := make(chan error, 1)
	go func() {
		ticket, err := f.BeginCommit(ctx, CommitIntent{Method: "identity.stop", Request: "stop-first"})
		if err == nil {
			err = ticket.Deny(stopRecord(key, "stop-trace-stop", 1))
			ticket.Committed()
		}
		stopDone <- err
	}()
	awaitSignal(t, tracer.paused, "the deny report")
	// Give the admission a chance to overtake the deny's report.
	done := admitAsync(staged, ctx)
	var result admitResult
	finished := false
	select {
	case result = <-done:
		finished = true
	case <-time.After(100 * time.Millisecond):
	}
	close(tracer.resume)
	if !finished {
		result = awaitAdmit(t, done)
	}
	if !errors.Is(result.err, ErrStopped) || result.admitted != nil {
		t.Fatalf("admission for the stopped key = %v, %v; want ErrStopped", result.admitted, result.err)
	}
	if err := awaitError(t, stopDone, "the stop"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	events := tracer.recorder.Events()
	installed := oneEvent(t, events, EventDenyInstalled, "stop-trace-stop")
	refused := oneEvent(t, events, EventAdmitRefused, "late")
	if refused.Seq < installed.Seq {
		t.Fatalf("trace reports the refusal (seq %d) before the deny that caused it (seq %d)", refused.Seq, installed.Seq)
	}
	if refused.Error != "stopped" {
		t.Fatalf("admit_refused = %+v", refused)
	}
}

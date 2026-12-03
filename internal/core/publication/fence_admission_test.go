package publication

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestStageValidatesTheFrame(t *testing.T) {
	f, _ := newOpenFence(t, Config{})
	ctx := context.Background()
	var nilCtx context.Context
	var nilFence *Fence
	cases := map[string]struct {
		fence *Fence
		ctx   context.Context
		frame Frame
	}{
		"nil fence":     {nilFence, ctx, testFrame("conn", "stream", 1, "body")},
		"nil context":   {f, nilCtx, testFrame("conn", "stream", 1, "body")},
		"no bytes":      {f, ctx, testFrame("conn", "stream", 1, "")},
		"no route":      {f, ctx, Frame{Connection: "conn", Stream: "stream", Bytes: []byte("body")}},
		"no connection": {f, ctx, Frame{Route: "rpc", Stream: "stream", Bytes: []byte("body")}},
		"no stream":     {f, ctx, Frame{Route: "rpc", Connection: "conn", Bytes: []byte("body")}},
	}
	for name, tc := range cases {
		if staged, err := tc.fence.Stage(tc.ctx, tc.frame); !errors.Is(err, ErrInvalid) || staged != nil {
			t.Fatalf("%s: Stage = %v, %v; want ErrInvalid", name, staged, err)
		}
	}
	assertIdle(t, f, "after invalid stages")
}

func TestStageEnforcesFrameAndLaneCapacity(t *testing.T) {
	ctx := context.Background()
	t.Run("frame bytes", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{MaxFrameBytes: 16, MaxPayloadBytes: 1024})
		stageFrame(t, f, testFrame("conn", "fits", 1, strings.Repeat("a", 16)))
		if _, err := f.Stage(ctx, testFrame("conn", "large", 1, strings.Repeat("a", 17))); !errors.Is(err, ErrCapacity) || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("oversized frame = %v, want ErrTooLarge (a capacity refusal)", err)
		}
		refused := oneEvent(t, recorder.Events(), EventStageRefused, "large")
		if refused.Error != "too_large" || refused.Length != 17 {
			t.Fatalf("stage_refused = %+v", refused)
		}
		if stats := f.Stats(); stats.OutstandingFrames != 1 || stats.OutstandingBytes != 16 || stats.Refused != 1 {
			t.Fatalf("stats = %+v", stats)
		}
	})
	t.Run("slots", func(t *testing.T) {
		f, _ := newOpenFence(t, Config{MaxSlots: 3})
		var staged []*Staged
		for i := 0; i < 3; i++ {
			staged = append(staged, stageFrame(t, f, testFrame(fmt.Sprintf("conn-%d", i), "stream", 1, "body")))
		}
		if _, err := f.Stage(ctx, testFrame("conn-3", "stream", 1, "body")); !errors.Is(err, ErrCapacity) || errors.Is(err, ErrTooLarge) {
			t.Fatalf("fourth slot = %v, want a retryable full-lane ErrCapacity", err)
		}
		staged[0].Discard()
		stageFrame(t, f, testFrame("conn-3", "stream", 1, "body"))
	})
	t.Run("payload", func(t *testing.T) {
		f, _ := newOpenFence(t, Config{MaxPayloadBytes: 100, MaxFrameBytes: 60})
		stageFrame(t, f, testFrame("conn-a", "stream", 1, strings.Repeat("a", 60)))
		if _, err := f.Stage(ctx, testFrame("conn-b", "stream", 1, strings.Repeat("b", 41))); !errors.Is(err, ErrCapacity) {
			t.Fatalf("payload over the lane = %v, want ErrCapacity", err)
		}
		stageFrame(t, f, testFrame("conn-c", "stream", 1, strings.Repeat("c", 40)))
		if stats := f.Stats(); stats.OutstandingBytes != 100 || stats.OutstandingFrames != 2 {
			t.Fatalf("stats = %+v, want exactly the 100-byte lane reserved", stats)
		}
		if _, err := f.Stage(ctx, testFrame("conn-d", "stream", 1, "d")); !errors.Is(err, ErrCapacity) {
			t.Fatalf("one byte over a full lane = %v, want ErrCapacity", err)
		}
	})
	t.Run("per connection", func(t *testing.T) {
		f, _ := newOpenFence(t, Config{MaxPerConnection: 2})
		stageFrame(t, f, testFrame("conn-a", "s1", 1, "body"))
		stageFrame(t, f, testFrame("conn-a", "s2", 1, "body"))
		if _, err := f.Stage(ctx, testFrame("conn-a", "s3", 1, "body")); !errors.Is(err, ErrCapacity) {
			t.Fatalf("third frame on one connection = %v, want ErrCapacity", err)
		}
		stageFrame(t, f, testFrame("conn-b", "s3", 1, "body"))
	})
	t.Run("per stream", func(t *testing.T) {
		f, _ := newOpenFence(t, Config{})
		first := stageFrame(t, f, testFrame("conn-a", "s1", 1, "first"))
		if _, err := f.Stage(ctx, testFrame("conn-a", "s1", 2, "second")); !errors.Is(err, ErrCapacity) {
			t.Fatalf("second outstanding frame on one stream = %v, want ErrCapacity", err)
		}
		// The same stream name on another connection is another stream.
		other := stageFrame(t, f, testFrame("conn-b", "s1", 1, "other"))
		admitted, err := first.Admit(ctx)
		if err != nil {
			t.Fatalf("Admit: %v", err)
		}
		writeAll(t, admitted)
		// The stream's next frame can stage once the first one is written.
		stageFrame(t, f, testFrame("conn-a", "s1", 2, "second")).Discard()
		other.Discard()
		assertIdle(t, f, "after the stream test")
	})
}

func TestCapacityIsReleasedOnEveryTerminalPath(t *testing.T) {
	ctx := context.Background()
	clock := newManualClock()
	// One slot per fence: any leaked reservation refuses the next stage.
	f, _ := newOpenFence(t, Config{MaxSlots: 1, MaxPerConnection: 1, Clock: clock.Now})
	key := CredentialKey("bearer-capacity")
	installStop(t, f, stopRecord(key, "stop-capacity", 1))
	next := func() *Staged { return stageFrame(t, f, testFrame("conn", "stream", 1, "payload")) }
	stagedAt := clock.Now()
	expire := func() { clock.Set(clock.Now().Add(f.Config().FrameLifetime)) }

	next().Discard()
	assertIdle(t, f, "staged discard")

	if _, err := stageFrame(t, f, testFrame("conn", "stream", 1, "payload", key)).Admit(ctx); !errors.Is(err, ErrStopped) {
		t.Fatalf("stopped admission = %v", err)
	}
	assertIdle(t, f, "admission refused for a stop")

	staged := next()
	expire()
	if _, err := staged.Admit(ctx); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired admission = %v", err)
	}
	assertIdle(t, f, "admission refused for lifetime")
	clock.Set(stagedAt)

	writeAll(t, admitFrame(t, f, testFrame("conn", "stream", 1, "payload")))
	assertIdle(t, f, "completed write")

	failure := errors.New("connection reset")
	if err := admitFrame(t, f, testFrame("conn", "stream", 1, "payload")).Write(func([]byte) error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("failed write = %v", err)
	}
	assertIdle(t, f, "failed write")

	admitted := admitFrame(t, f, testFrame("conn", "stream", 1, "payload"))
	expire()
	if err := admitted.Write(func([]byte) error { t.Fatal("expired frame reached the transport"); return nil }); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired write = %v", err)
	}
	assertIdle(t, f, "write refused for lifetime")
	clock.Set(stagedAt)

	admitFrame(t, f, testFrame("conn", "stream", 1, "payload")).Discard()
	assertIdle(t, f, "admitted discard")

	// Repeated discards release a reservation once.
	g, _ := newOpenFence(t, Config{})
	keep := stageFrame(t, g, testFrame("conn", "keep", 1, "keep"))
	drop := stageFrame(t, g, testFrame("conn", "drop", 1, "drop"))
	drop.Discard()
	drop.Discard()
	if stats := g.Stats(); stats.OutstandingFrames != 1 || stats.OutstandingBytes != 4 {
		t.Fatalf("after a double discard stats = %+v, want only the kept frame", stats)
	}
	keep.Discard()
	assertIdle(t, g, "after discarding both")
}

func TestAdmitRefusesAStoppedKey(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	key := CredentialKey("bearer-stopped")
	record := stopRecord(key, "stop-a", 1)
	installStop(t, f, record)
	other := CredentialKey("bearer-other")
	staged := stageFrame(t, f, testFrame("conn", "stream", 9, "protected page", other, key))
	admitted, err := staged.Admit(context.Background())
	var stopped *StoppedError
	if admitted != nil || !errors.As(err, &stopped) || !errors.Is(err, ErrStopped) || Reason(err) != "stopped" {
		t.Fatalf("Admit = %v, %v; want a StoppedError and no write capability", admitted, err)
	}
	if stopped.Record != record {
		t.Fatalf("refusal names %+v, want %+v", stopped.Record, record)
	}
	refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "stream")
	if refused.Error != "stopped" || refused.Sequence != 9 || refused.Digest != digestOf([]byte("protected page")) || !sameKeys(refused.Keys, []Key{other, key}) || refused.Term != 1 {
		t.Fatalf("admit_refused = %+v", refused)
	}
	if stats := f.Stats(); stats.Refused != 1 || stats.Admitted != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	assertIdle(t, f, "after the refusal")
}

func TestAdmitExpiresAtTheExactLifetimeEnd(t *testing.T) {
	clock := newManualClock()
	f, recorder := newOpenFence(t, Config{Clock: clock.Now, FrameLifetime: 5 * time.Second})
	ctx := context.Background()
	stagedAt := clock.Now()
	justBefore := stageFrame(t, f, testFrame("conn", "before", 1, "before"))
	atEnd := stageFrame(t, f, testFrame("conn", "at", 1, "at"))
	deadline := stagedAt.Add(5 * time.Second)
	if got := justBefore.Info().Deadline; !got.Equal(deadline) {
		t.Fatalf("frame deadline %v, want %v", got, deadline)
	}

	clock.Set(deadline.Add(-time.Nanosecond))
	admitted, err := justBefore.Admit(ctx)
	if err != nil {
		t.Fatalf("Admit one nanosecond before the end: %v", err)
	}
	clock.Set(deadline)
	if _, err := atEnd.Admit(ctx); !errors.Is(err, ErrExpired) || Reason(err) != "expired" {
		t.Fatalf("Admit at the exact end = %v, want ErrExpired", err)
	}

	// Write rechecks the lifetime before the first byte: at the exact end
	// the transport receives nothing.
	called := false
	if err := admitted.Write(func([]byte) error { called = true; return nil }); !errors.Is(err, ErrExpired) || called {
		t.Fatalf("Write at the exact end = %v (callback ran: %v), want ErrExpired and zero bytes", err, called)
	}
	events := recorder.Events()
	if refused := oneEvent(t, events, EventWriteRefused, "before"); refused.Error != "expired" {
		t.Fatalf("write_refused = %+v", refused)
	}
	if begun := eventsOf(events, EventWriteBegin); len(begun) != 0 {
		t.Fatalf("write began for an expired frame: %+v", begun)
	}
	assertIdle(t, f, "after expiry")
}

func TestFrameLifetimeOnlyShortensTheLaneLifetime(t *testing.T) {
	clock := newManualClock()
	f, _ := newOpenFence(t, Config{Clock: clock.Now, FrameLifetime: 5 * time.Second})
	ctx := context.Background()
	start := clock.Now()
	long := testFrame("conn", "long", 1, "long")
	long.Lifetime = time.Hour
	short := testFrame("conn", "short", 1, "short")
	short.Lifetime = time.Second
	longStaged, shortStaged := stageFrame(t, f, long), stageFrame(t, f, short)
	if got, want := longStaged.Info().Deadline, start.Add(5*time.Second); !got.Equal(want) {
		t.Fatalf("a one-hour frame lifetime gave deadline %v, want the 5 s lane bound %v", got, want)
	}
	if got, want := shortStaged.Info().Deadline, start.Add(time.Second); !got.Equal(want) {
		t.Fatalf("short frame deadline %v, want %v", got, want)
	}
	clock.Set(start.Add(time.Second))
	if _, err := shortStaged.Admit(ctx); !errors.Is(err, ErrExpired) {
		t.Fatalf("short frame after its own lifetime = %v, want ErrExpired", err)
	}
	clock.Set(start.Add(5 * time.Second))
	if _, err := longStaged.Admit(ctx); !errors.Is(err, ErrExpired) {
		t.Fatalf("long frame after the lane lifetime = %v, want ErrExpired", err)
	}
}

func TestAdmitMeasuresItsWaitBehindAnExclusiveHolder(t *testing.T) {
	f, recorder := newOpenFence(t, Config{AdmissionBudget: testTimeout})
	staged := stageFrame(t, f, testFrame("conn", "waited", 1, "waited"))
	holder := holdExclusive(t, f)
	waiter := newBlockSignal(context.Background())
	done := admitAsync(staged, waiter)
	awaitSignal(t, waiter.blocked, "admission to wait behind the holder")
	const held = 30 * time.Millisecond
	time.Sleep(held)
	holder.Aborted()

	result := awaitAdmit(t, done)
	if result.err != nil {
		t.Fatalf("Admit after the holder released: %v", result.err)
	}
	admit := oneEvent(t, recorder.Events(), EventAdmit, "waited")
	if wait := time.Duration(admit.WaitNanos); wait < held || wait > testTimeout {
		t.Fatalf("measured admission wait %v, want at least %v", wait, held)
	}
	if stats := f.Stats(); stats.MaxAdmissionWait < held {
		t.Fatalf("MaxAdmissionWait %v, want at least %v", stats.MaxAdmissionWait, held)
	}
	result.admitted.Discard()
}

func TestAdmitRefusesWhenAHolderOutlastsTheBudget(t *testing.T) {
	const budget = 40 * time.Millisecond
	f, recorder := newOpenFence(t, Config{AdmissionBudget: budget})
	staged := stageFrame(t, f, testFrame("conn", "late", 1, "late"))
	holder := holdExclusive(t, f)
	start := time.Now()
	admitted, err := staged.Admit(context.Background())
	elapsed := time.Since(start)
	if !errors.Is(err, ErrDeadline) || admitted != nil {
		t.Fatalf("Admit behind a long holder = %v, %v; want ErrDeadline", admitted, err)
	}
	// The refusal is bounded by the budget, not by the hold: the holder still
	// holds the fence when the admission gives up.
	if elapsed < budget || elapsed > budget+2*time.Second {
		t.Fatalf("refusal after %v, want about the %v budget", elapsed, budget)
	}
	if !holder.Active() {
		t.Fatal("holder released before the refusal")
	}
	refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "late")
	if wait := time.Duration(refused.WaitNanos); refused.Error != "deadline" || wait < budget/2 || wait > budget+2*time.Second {
		t.Fatalf("admit_refused = %+v (wait %v), want a deadline refusal after about %v", refused, wait, budget)
	}
	holder.Aborted()
	assertIdle(t, f, "after the deadline refusal")
}

func TestAdmitWaitIsCappedByTheCallerDeadline(t *testing.T) {
	f, _ := newOpenFence(t, Config{AdmissionBudget: testTimeout})
	ctx := context.Background()
	holder := holdExclusive(t, f)
	defer holder.Aborted()

	callerCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	callerDeadline, _ := callerCtx.Deadline()
	staged := stageFrame(t, f, testFrame("conn", "capped", 1, "capped"))
	_, err := staged.Admit(callerCtx)
	returned := time.Now()
	if !errors.Is(err, ErrDeadline) {
		t.Fatalf("Admit with a short caller deadline = %v, want ErrDeadline", err)
	}
	if returned.Before(callerDeadline) || returned.Sub(callerDeadline) > 2*time.Second {
		t.Fatalf("refused %v after the caller deadline, want promptly and not before it", returned.Sub(callerDeadline))
	}

	ended, endNow := context.WithCancel(ctx)
	endNow()
	if _, err := stageFrame(t, f, testFrame("conn", "ended", 1, "ended")).Admit(ended); !errors.Is(err, ErrDeadline) {
		t.Fatalf("Admit with an ended context = %v, want ErrDeadline", err)
	}
	assertIdle(t, f, "after caller-deadline refusals")
}

// TestAdmitFinalComparisonStaysWithinTheBudgetAndCallerDeadline makes the
// final comparison itself slow (the clock read under the shared side) and
// checks that lock wait plus final admission stays within both the admission
// budget and the caller's deadline (K2).
func TestAdmitFinalComparisonStaysWithinTheBudgetAndCallerDeadline(t *testing.T) {
	const slow = 80 * time.Millisecond
	t.Run("admission budget", func(t *testing.T) {
		clock := newManualClock()
		f, _ := newOpenFence(t, Config{AdmissionBudget: 30 * time.Millisecond, Clock: clock.Now})
		staged := stageFrame(t, f, testFrame("conn", "slow", 1, "slow"))
		clock.delay.Store(int64(slow))
		admitted, err := staged.Admit(context.Background())
		clock.delay.Store(0)
		if !errors.Is(err, ErrDeadline) || admitted != nil {
			t.Fatalf("Admit with a %v final comparison and a 30ms budget = %v, %v; want ErrDeadline", slow, admitted, err)
		}
		assertIdle(t, f, "after the budget refusal")
	})
	t.Run("caller deadline", func(t *testing.T) {
		clock := newManualClock()
		f, _ := newOpenFence(t, Config{AdmissionBudget: testTimeout, Clock: clock.Now})
		staged := stageFrame(t, f, testFrame("conn", "slow", 1, "slow"))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		clock.delay.Store(int64(slow))
		admitted, err := staged.Admit(ctx)
		clock.delay.Store(0)
		if !errors.Is(err, ErrDeadline) || admitted != nil {
			t.Fatalf("Admit finishing after the caller deadline = %v, %v; want ErrDeadline", admitted, err)
		}
		assertIdle(t, f, "after the caller-deadline refusal")
	})
}

func TestWriteHandsOverTheExactFrozenBytes(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	body := []byte(`{"jsonrpc":"2.0","id":7,"result":{"count":3}}`)
	want := string(body)
	staged := stageFrame(t, f, Frame{Route: "rpc", Connection: "conn", Stream: "request-7", Sequence: 7, Bytes: body})
	body[0] = 'X' // the caller's buffer changes after staging
	if info := staged.Info(); info.Length != len(want) || info.Digest != digestOf([]byte(want)) || info.Sequence != 7 {
		t.Fatalf("frame binding = %+v", info)
	}
	admitted, err := staged.Admit(context.Background())
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	copied := admitted.Bytes()
	copied[0] = 'Y' // Bytes returns a copy
	if string(admitted.Bytes()) != want {
		t.Fatalf("Bytes = %q, want %q", admitted.Bytes(), want)
	}
	if got := writeAll(t, admitted); string(got) != want {
		t.Fatalf("transport received %q, want %q", got, want)
	}
	if info := admitted.Info(); info.Sequence != 7 || info.Connection != "conn" || info.Stream != "request-7" {
		t.Fatalf("admitted binding = %+v", info)
	}
	events := recorder.Events()
	begin := oneEvent(t, events, EventWriteBegin, "request-7")
	end := oneEvent(t, events, EventWriteEnd, "request-7")
	for _, event := range []Event{begin, end} {
		if event.Digest != digestOf([]byte(want)) || event.Length != len(want) || event.Sequence != 7 || event.Connection != "conn" || event.Error != "" {
			t.Fatalf("%s = %+v", event.Kind, event)
		}
	}
	if begin.Seq > end.Seq {
		t.Fatal("write_end reported before write_begin")
	}
	if stats := f.Stats(); stats.Written != 1 || stats.Admitted != 1 {
		t.Fatalf("stats = %+v", stats)
	}

	// A failed transport write is reported and still ends the frame. An
	// unclassified failure keeps its error unchanged; write_end carries the
	// typed reason and the transport's text.
	failed := admitFrame(t, f, testFrame("conn", "failing", 1, "failing"))
	if err := failed.Write(func([]byte) error { return errors.New("broken pipe") }); err == nil || err.Error() != "broken pipe" {
		t.Fatalf("failed write = %v", err)
	}
	if end := oneEvent(t, recorder.Events(), EventWriteEnd, "failing"); end.Error != ReasonWriteFailed || end.Detail != "broken pipe" {
		t.Fatalf("write_end for a failed write = %+v", end)
	}
	if stats := f.Stats(); stats.Written != 1 {
		t.Fatalf("a failed write counted as written: %+v", stats)
	}
	assertIdle(t, f, "after writes")
}

func TestAdmitAndWriteAreSingleUse(t *testing.T) {
	f, _ := newOpenFence(t, Config{})
	ctx := context.Background()
	var nilCtx context.Context

	staged := stageFrame(t, f, testFrame("conn", "once", 1, "once"))
	if _, err := staged.Admit(nilCtx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Admit with a nil context = %v", err)
	}
	admitted, err := staged.Admit(ctx)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if again, err := staged.Admit(ctx); !errors.Is(err, ErrInvalid) || again != nil {
		t.Fatalf("second Admit = %v, %v; want ErrInvalid", again, err)
	}
	if err := admitted.Write(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Write(nil) = %v", err)
	}
	writeAll(t, admitted)
	if err := admitted.Write(func([]byte) error { t.Fatal("second write reached the transport"); return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second Write = %v, want ErrInvalid", err)
	}

	discarded := stageFrame(t, f, testFrame("conn", "discarded", 1, "discarded"))
	discarded.Discard()
	if _, err := discarded.Admit(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Admit after Discard = %v", err)
	}

	key := CredentialKey("bearer-single-use")
	installStop(t, f, stopRecord(key, "stop-single-use", 1))
	refused := stageFrame(t, f, testFrame("conn", "refused", 1, "refused", key))
	if _, err := refused.Admit(ctx); !errors.Is(err, ErrStopped) {
		t.Fatalf("Admit = %v", err)
	}
	if _, err := refused.Admit(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Admit after a refusal = %v, want ErrInvalid", err)
	}

	dropped := admitFrame(t, f, testFrame("conn", "dropped", 1, "dropped"))
	dropped.Discard()
	if err := dropped.Write(func([]byte) error { t.Fatal("discarded frame reached the transport"); return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Write after Discard = %v", err)
	}

	// Discarding the staged handle of an admitted frame also revokes it.
	revoked := stageFrame(t, f, testFrame("conn", "revoked", 1, "revoked"))
	revokedAdmitted, err := revoked.Admit(ctx)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	revoked.Discard()
	if err := revokedAdmitted.Write(func([]byte) error { t.Fatal("discarded frame reached the transport"); return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Write after the staged handle was discarded = %v", err)
	}

	var nilStaged *Staged
	if _, err := nilStaged.Admit(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil Staged Admit = %v", err)
	}
	nilStaged.Discard()
	var nilAdmitted *Admitted
	if err := nilAdmitted.Write(func([]byte) error { return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil Admitted Write = %v", err)
	}
	nilAdmitted.Discard()
	assertIdle(t, f, "after single-use checks")
}

// TestHooksRunOutsideTheFence proves that neither hook runs while any side of
// the fence is held: inside each hook, an exclusive acquisition on another
// goroutine completes. A paused hook therefore cannot block a keyed stop.
func TestHooksRunOutsideTheFence(t *testing.T) {
	var f *Fence
	probe := func() error {
		result := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), testTimeout/2)
			defer cancel()
			ticket, err := f.BeginCommit(ctx, CommitIntent{Control: true, Method: "owner.confirm", Request: "hook-probe"})
			if err == nil {
				ticket.Committed()
			}
			result <- err
		}()
		return <-result
	}
	var stagedInfo, admittedInfo FrameInfo
	var stagedProbe, admittedProbe error
	f = newTestFence(t, Config{PublicationBudget: testTimeout, Hooks: Hooks{
		Staged: func(_ context.Context, info FrameInfo) {
			stagedInfo, stagedProbe = info, probe()
		},
		Admitted: func(_ context.Context, info FrameInfo) {
			admittedInfo, admittedProbe = info, probe()
		},
	}})
	openTerm(t, f, 1)
	key := CredentialKey("bearer-hooks")
	staged := stageFrame(t, f, testFrame("conn", "hook-frame", 3, "hook body", key))
	if stagedProbe != nil {
		t.Fatalf("exclusive acquisition inside the Staged hook: %v", stagedProbe)
	}
	admitted, err := staged.Admit(context.Background())
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if admittedProbe != nil {
		t.Fatalf("exclusive acquisition inside the Admitted hook: %v", admittedProbe)
	}
	for name, info := range map[string]FrameInfo{"staged": stagedInfo, "admitted": admittedInfo} {
		if info.Stream != "hook-frame" || info.Sequence != 3 || info.Digest != digestOf([]byte("hook body")) || !sameKeys(info.Keys, []Key{key}) {
			t.Fatalf("%s hook saw %+v", name, info)
		}
	}
	writeAll(t, admitted)
}

// TestDiscardDuringAdmissionRevokesTheWriteCapability discards a frame (for
// example on connection close) while its admission waits behind a writer.
// No byte of a discarded frame may become writable.
func TestDiscardDuringAdmissionRevokesTheWriteCapability(t *testing.T) {
	f, _ := newOpenFence(t, Config{AdmissionBudget: testTimeout})
	staged := stageFrame(t, f, testFrame("conn", "closing-connection", 1, "never sent"))
	holder := holdExclusive(t, f)
	waiter := newBlockSignal(context.Background())
	done := admitAsync(staged, waiter)
	awaitSignal(t, waiter.blocked, "admission to wait behind the holder")
	staged.Discard()
	assertIdle(t, f, "after the discard")
	holder.Aborted()

	result := awaitAdmit(t, done)
	if result.admitted != nil {
		called := false
		writeErr := result.admitted.Write(func([]byte) error { called = true; return nil })
		t.Fatalf("a discarded frame was admitted (write err %v, bytes reached the transport: %v)", writeErr, called)
	}
	if !errors.Is(result.err, ErrInvalid) {
		t.Fatalf("Admit of a discarded frame = %v, want ErrInvalid", result.err)
	}
	assertIdle(t, f, "after the refused admission")
}

// TestDiscardDuringWriteKeepsTheReservation discards the staged handle while
// its admitted bytes are being written. The slot and the stream stay
// reserved until the write returns, so a stream never has two outstanding
// frames and a close drain cannot finish while bytes are still in flight.
func TestDiscardDuringWriteKeepsTheReservation(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	ctx := context.Background()
	staged := stageFrame(t, f, testFrame("conn", "stream", 1, "in flight"))
	admitted, err := staged.Admit(ctx)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	inWrite, release := make(chan struct{}), make(chan struct{})
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- admitted.Write(func([]byte) error {
			close(inWrite)
			<-release
			return nil
		})
	}()
	awaitSignal(t, inWrite, "the write to begin")
	staged.Discard()

	stats := f.Stats()
	second, stageErr := f.Stage(ctx, testFrame("conn", "stream", 2, "next"))
	if second != nil {
		second.Discard()
	}
	close(release)
	if err := awaitError(t, writeDone, "the write"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if stats.OutstandingFrames != 1 || stats.OutstandingBytes != int64(len("in flight")) {
		t.Fatalf("during the write stats = %+v, want the in-flight frame still reserved", stats)
	}
	if !errors.Is(stageErr, ErrCapacity) {
		t.Fatalf("second frame on the stream during the write = %v, want ErrCapacity", stageErr)
	}
	if discards := eventsOf(recorder.Events(), EventDiscard); len(discards) != 0 {
		t.Fatalf("a frame being written was reported discarded: %+v", discards)
	}
	if stats := f.Stats(); stats.Written != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	assertIdle(t, f, "after the write")
	stageFrame(t, f, testFrame("conn", "stream", 2, "next")).Discard()
}

package publication

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// These tests cover the typed cancellation of the fence: a caller whose
// context is cancelled is refused with ErrCancelled (reason "cancelled"),
// while a passed context deadline or budget stays ErrDeadline, and a frame
// write is classified by why it failed.

func TestCancelledIsATypedDeadline(t *testing.T) {
	if !errors.Is(ErrCancelled, ErrDeadline) {
		t.Fatal("ErrCancelled must stay a deadline refusal for existing callers")
	}
	if errors.Is(ErrDeadline, ErrCancelled) {
		t.Fatal("a deadline must not read as a cancellation")
	}
	if got := Reason(ErrCancelled); got != "cancelled" {
		t.Fatalf("Reason(ErrCancelled) = %q", got)
	}
	if got := Reason(fmt.Errorf("commit: %w", ErrCancelled)); got != "cancelled" {
		t.Fatalf("Reason(wrapped ErrCancelled) = %q", got)
	}
	if got := Reason(ErrDeadline); got != "deadline" {
		t.Fatalf("Reason(ErrDeadline) = %q", got)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := endedError(cancelled); err != ErrCancelled {
		t.Fatalf("endedError(cancelled) = %v", err)
	}
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if err := endedError(expired); err != ErrDeadline {
		t.Fatalf("endedError(deadline exceeded) = %v", err)
	}
	// A context that is cancelled after its deadline passed reports the
	// deadline: ctx.Err keeps the first reason.
	late, cancelLate := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	cancelLate()
	if err := endedError(late); err != ErrDeadline {
		t.Fatalf("endedError(deadline then cancel) = %v", err)
	}
}

// TestGateWaitsSeparateCancellationFromDeadlines checks both sides of the
// gate: a cancelled waiter is refused with ErrCancelled, a waiter whose
// context deadline passes or whose budget runs out with ErrDeadline, and no
// refused waiter leaves a waiting count behind.
func TestGateWaitsSeparateCancellationFromDeadlines(t *testing.T) {
	g := newGate()
	if _, err := g.lock(context.Background(), pastDeadline()); err != nil {
		t.Fatalf("holder: %v", err)
	}
	wait := func(side string, ctx context.Context, deadline time.Time) error {
		if side == "shared" {
			_, err := g.rlock(ctx, deadline)
			return err
		}
		_, err := g.lock(ctx, deadline)
		return err
	}
	for _, side := range []string{"shared", "exclusive"} {
		base, cancel := context.WithCancel(context.Background())
		waiter := newBlockSignal(base)
		done := make(chan error, 1)
		go func() { done <- wait(side, waiter, time.Now().Add(testTimeout)) }()
		awaitSignal(t, waiter.blocked, side+" waiter to block")
		cancel()
		if err := awaitError(t, done, side+" waiter after cancellation"); err != ErrCancelled || Reason(err) != "cancelled" {
			t.Fatalf("%s wait after cancellation = %v, want ErrCancelled", side, err)
		}

		ctx, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
		err := wait(side, ctx, time.Now().Add(testTimeout))
		stop()
		if err != ErrDeadline || errors.Is(err, ErrCancelled) {
			t.Fatalf("%s wait past the context deadline = %v, want ErrDeadline", side, err)
		}
		if err := wait(side, context.Background(), time.Now().Add(30*time.Millisecond)); err != ErrDeadline {
			t.Fatalf("%s wait past its budget = %v, want ErrDeadline", side, err)
		}
	}
	if readers, waiting, writer := gateCounts(g); readers != 0 || waiting != 0 || !writer {
		t.Fatalf("after refused waiters readers=%d waiting=%d writer=%v, want only the holder", readers, waiting, writer)
	}
	g.unlock()
}

func TestAdmitRefusesACancelledCaller(t *testing.T) {
	t.Run("before the admission wait", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{})
		staged := stageFrame(t, f, testFrame("conn", "before", 1, "never admitted"))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		admitted, err := staged.Admit(ctx)
		if admitted != nil || err != ErrCancelled || !errors.Is(err, ErrDeadline) {
			t.Fatalf("Admit with a cancelled caller = %v, %v; want ErrCancelled", admitted, err)
		}
		refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "before")
		if refused.Error != "cancelled" || refused.Term != 0 || refused.WaitNanos != 0 {
			t.Fatalf("admit_refused = %+v, want a cancelled refusal before any wait", refused)
		}
		if stats := f.Stats(); stats.Refused != 1 || stats.Admitted != 0 {
			t.Fatalf("stats = %+v", stats)
		}
		assertIdle(t, f, "after the cancelled admission")
	})

	t.Run("during the lock wait", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{AdmissionBudget: testTimeout})
		staged := stageFrame(t, f, testFrame("conn", "waiting", 1, "never admitted"))
		holder := holdExclusive(t, f)
		base, cancel := context.WithCancel(context.Background())
		waiter := newBlockSignal(base)
		done := admitAsync(staged, waiter)
		awaitSignal(t, waiter.blocked, "admission to wait behind the holder")
		const held = 20 * time.Millisecond
		time.Sleep(held)
		cancel()
		result := awaitAdmit(t, done)
		if result.admitted != nil || result.err != ErrCancelled {
			t.Fatalf("Admit cancelled while waiting = %v, %v; want ErrCancelled", result.admitted, result.err)
		}
		if result.elapsed >= testTimeout/2 {
			t.Fatalf("the cancelled admission ran %v toward its budget", result.elapsed)
		}
		if !holder.Active() {
			t.Fatal("the holder was released before the cancellation")
		}
		refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "waiting")
		if wait := time.Duration(refused.WaitNanos); refused.Error != "cancelled" || wait < held || wait >= testTimeout/2 {
			t.Fatalf("admit_refused = %+v (wait %v), want a cancelled refusal after a measured wait", refused, wait)
		}
		if _, waiting, _ := gateCounts(f.gate); waiting != 0 {
			t.Fatalf("waiting writers = %d", waiting)
		}
		holder.Aborted()
		assertIdle(t, f, "after the cancelled wait")
	})

	t.Run("after acquisition", func(t *testing.T) {
		// The clock read of the final comparison runs under the shared side,
		// after the acquisition; it cancels the caller there.
		clock := newManualClock()
		var cancelOnRead atomic.Pointer[context.CancelFunc]
		f, recorder := newOpenFence(t, Config{AdmissionBudget: testTimeout, Clock: func() time.Time {
			if cancel := cancelOnRead.Swap(nil); cancel != nil {
				(*cancel)()
			}
			return clock.Now()
		}})
		staged := stageFrame(t, f, testFrame("conn", "acquired", 1, "never admitted"))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cancelOnRead.Store(&cancel)
		admitted, err := staged.Admit(ctx)
		if admitted != nil || err != ErrCancelled {
			t.Fatalf("Admit cancelled after acquisition = %v, %v; want ErrCancelled", admitted, err)
		}
		if cancelOnRead.Load() != nil {
			t.Fatal("the final comparison never read the clock")
		}
		// The refusal carries the term read under the shared side: it was
		// decided after the acquisition, not before the wait.
		refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "acquired")
		if refused.Error != "cancelled" || refused.Term != 1 {
			t.Fatalf("admit_refused = %+v, want a cancelled refusal under term 1", refused)
		}
		if readers, _, _ := gateCounts(f.gate); readers != 0 {
			t.Fatalf("the refused admission kept the shared side (%d readers)", readers)
		}
		assertIdle(t, f, "after the cancelled final comparison")
	})
}

func TestAdmitDeadlineStaysADeadline(t *testing.T) {
	t.Run("context deadline during the wait", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{AdmissionBudget: testTimeout})
		holder := holdExclusive(t, f)
		defer holder.Aborted()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		_, err := stageFrame(t, f, testFrame("conn", "late", 1, "late")).Admit(ctx)
		if err != ErrDeadline || Reason(err) != "deadline" {
			t.Fatalf("Admit past the caller deadline = %v, want ErrDeadline", err)
		}
		if refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "late"); refused.Error != "deadline" {
			t.Fatalf("admit_refused = %+v", refused)
		}
	})
	t.Run("context deadline before the wait", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{})
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		if _, err := stageFrame(t, f, testFrame("conn", "past", 1, "past")).Admit(ctx); err != ErrDeadline {
			t.Fatalf("Admit with a passed deadline = %v, want ErrDeadline", err)
		}
		if refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "past"); refused.Error != "deadline" {
			t.Fatalf("admit_refused = %+v", refused)
		}
		assertIdle(t, f, "after the deadline refusal")
	})
	t.Run("admission budget", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{AdmissionBudget: 30 * time.Millisecond})
		holder := holdExclusive(t, f)
		defer holder.Aborted()
		if _, err := stageFrame(t, f, testFrame("conn", "budget", 1, "budget")).Admit(context.Background()); err != ErrDeadline {
			t.Fatalf("Admit past its budget = %v, want ErrDeadline", err)
		}
		if refused := oneEvent(t, recorder.Events(), EventAdmitRefused, "budget"); refused.Error != "deadline" {
			t.Fatalf("admit_refused = %+v", refused)
		}
	})
}

func TestCommitsRefuseACancelledCaller(t *testing.T) {
	cancelledContext := func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	commitRefusal := func(t *testing.T, recorder *Recorder, request string) Event {
		t.Helper()
		for _, event := range eventsOf(recorder.Events(), EventCommitRefused) {
			if event.Stream == request {
				return event
			}
		}
		t.Fatalf("no commit_refused for %q", request)
		return Event{}
	}

	t.Run("before the wait", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{})
		before := f.Stats()
		key := CredentialKey("bearer-cancelled-commit")
		if ticket, err := f.BeginCommit(cancelledContext(), CommitIntent{Keys: []Key{key}, Method: "bead.update", Request: "begin-cancelled"}); ticket != nil || err != ErrCancelled {
			t.Fatalf("BeginCommit with a cancelled caller = %v, %v; want ErrCancelled", ticket, err)
		}
		if refused := commitRefusal(t, recorder, "begin-cancelled"); refused.Error != "cancelled" || refused.Method != "bead.update" || !sameKeys(refused.Keys, []Key{key}) {
			t.Fatalf("commit_refused = %+v", refused)
		}
		check := WithRequest(WithKeys(cancelledContext(), key), "check-cancelled")
		if err := f.CheckCommit(check); err != ErrCancelled {
			t.Fatalf("CheckCommit with a cancelled caller = %v, want ErrCancelled", err)
		}
		if refused := commitRefusal(t, recorder, "check-cancelled"); refused.Error != "cancelled" || !sameKeys(refused.Keys, []Key{key}) {
			t.Fatalf("commit_refused = %+v", refused)
		}
		gate := f.Gate(CommitIntent{Method: "identity.stop", Request: "gate-cancelled"})
		if err := gate.Acquire(cancelledContext()); err != ErrCancelled {
			t.Fatalf("gate Acquire with a cancelled caller = %v, want ErrCancelled", err)
		}
		if err := gate.Acquire(context.Background()); err != ErrCancelled {
			t.Fatalf("second Acquire of a refused gate = %v, want the same refusal", err)
		}
		if refused := commitRefusal(t, recorder, "gate-cancelled"); refused.Error != "cancelled" {
			t.Fatalf("commit_refused = %+v", refused)
		}
		if gate.Ticket() != nil {
			t.Fatal("a refused gate holds a ticket")
		}
		if stats := f.Stats(); stats.CommitRefusals-before.CommitRefusals != 3 || stats.Commits != before.Commits {
			t.Fatalf("stats = %+v (before %+v), want three refusals and no commit", stats, before)
		}
	})

	t.Run("during the wait", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{PublicationBudget: testTimeout})
		holder := holdExclusive(t, f)
		const held = 20 * time.Millisecond
		for _, check := range []bool{false, true} {
			request := "begin-waiting"
			if check {
				request = "check-waiting"
			}
			base, cancel := context.WithCancel(context.Background())
			waiter := newBlockSignal(base)
			done := make(chan error, 1)
			go func() {
				if check {
					done <- f.CheckCommit(WithRequest(waiter, request))
					return
				}
				ticket, err := f.BeginCommit(waiter, CommitIntent{Method: "bead.update", Request: request})
				if ticket != nil {
					ticket.Aborted()
				}
				done <- err
			}()
			awaitSignal(t, waiter.blocked, request+" to wait behind the holder")
			time.Sleep(held)
			cancel()
			if err := awaitError(t, done, request); err != ErrCancelled {
				t.Fatalf("%s cancelled while waiting = %v, want ErrCancelled", request, err)
			}
			refused := commitRefusal(t, recorder, request)
			if wait := time.Duration(refused.WaitNanos); refused.Error != "cancelled" || wait < held || wait >= testTimeout/2 {
				t.Fatalf("commit_refused = %+v (wait %v), want a cancelled refusal after a measured wait", refused, wait)
			}
		}
		if readers, waiting, writer := gateCounts(f.gate); readers != 0 || waiting != 0 || !writer || !holder.Active() {
			t.Fatalf("after the cancelled waiters readers=%d waiting=%d writer=%v, want only the holder", readers, waiting, writer)
		}
		holder.Aborted()

		// A context deadline during the wait stays a deadline refusal.
		holder = holdExclusive(t, f)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		ticket, err := f.BeginCommit(ctx, CommitIntent{Method: "bead.update", Request: "begin-deadline"})
		cancel()
		if ticket != nil || err != ErrDeadline {
			t.Fatalf("BeginCommit past the caller deadline = %v, %v; want ErrDeadline", ticket, err)
		}
		if refused := commitRefusal(t, recorder, "begin-deadline"); refused.Error != "deadline" {
			t.Fatalf("commit_refused = %+v", refused)
		}
		holder.Aborted()

		// The fence is unharmed: the next writer acquires at once.
		next, err := f.BeginCommit(context.Background(), CommitIntent{Method: "bead.update", Request: "after"})
		if err != nil {
			t.Fatalf("BeginCommit after the refusals: %v", err)
		}
		next.Committed()
	})
}

func TestWriteContextRefusesACancelledCallerBeforeTheWrite(t *testing.T) {
	clock := newManualClock()
	f, recorder := newOpenFence(t, Config{Clock: clock.Now})
	body := "cancelled before the write"
	admitted := admitFrame(t, f, testFrame("conn", "gone", 4, body))
	if stats := f.Stats(); stats.OutstandingFrames != 1 || stats.OutstandingBytes != int64(len(body)) {
		t.Fatalf("before the write stats = %+v, want the admitted frame reserved", stats)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := admitted.WriteContext(ctx, func([]byte) error { called = true; return nil })
	if err != ErrCancelled || called {
		t.Fatalf("WriteContext with a cancelled caller = %v (callback ran: %v), want ErrCancelled and zero bytes", err, called)
	}
	events := recorder.Events()
	if refused := oneEvent(t, events, EventWriteRefused, "gone"); refused.Error != "cancelled" || refused.Sequence != 4 || refused.Digest != digestOf([]byte(body)) {
		t.Fatalf("write_refused = %+v", refused)
	}
	if begun := eventsOf(events, EventWriteBegin); len(begun) != 0 {
		t.Fatalf("a write began for a cancelled caller: %+v", begun)
	}
	stats := f.Stats()
	if stats.OutstandingFrames != 0 || stats.OutstandingBytes != 0 || stats.Written != 0 || stats.Refused != 1 {
		t.Fatalf("after the refused write stats = %+v, want no outstanding frame", stats)
	}
	assertIdle(t, f, "after the cancelled write")
	if err := admitted.WriteContext(context.Background(), func([]byte) error { t.Fatal("a refused frame reached the transport"); return nil }); err != ErrInvalid {
		t.Fatalf("WriteContext after the refusal = %v, want ErrInvalid", err)
	}

	// A gone peer gets nothing even when the frame also expired: the refusal
	// is reported as the cancellation.
	expired := admitFrame(t, f, testFrame("conn", "gone-expired", 1, "expired too"))
	clock.Set(clock.Now().Add(f.Config().FrameLifetime))
	if err := expired.WriteContext(ctx, func([]byte) error { t.Fatal("expired frame reached the transport"); return nil }); err != ErrCancelled {
		t.Fatalf("WriteContext cancelled and expired = %v, want ErrCancelled", err)
	}
	if refused := oneEvent(t, recorder.Events(), EventWriteRefused, "gone-expired"); refused.Error != "cancelled" {
		t.Fatalf("write_refused = %+v", refused)
	}
	assertIdle(t, f, "after the cancelled expired write")
}

func TestWriteContextOtherwiseBehavesLikeWrite(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	live, cancel := context.WithCancel(context.Background())
	defer cancel()
	if got := writeContextAll(t, admitFrame(t, f, testFrame("conn", "live", 1, "live body")), live); got != "live body" {
		t.Fatalf("live caller wrote %q", got)
	}
	// A passed caller deadline does not refuse the write: the frame's own
	// lifetime bounds it, as for Write.
	passed, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if got := writeContextAll(t, admitFrame(t, f, testFrame("conn", "passed", 1, "passed body")), passed); got != "passed body" {
		t.Fatalf("caller past its deadline wrote %q", got)
	}
	var nilCtx context.Context
	pending := admitFrame(t, f, testFrame("conn", "nil-context", 1, "nil context"))
	if err := pending.WriteContext(nilCtx, func([]byte) error { t.Fatal("a nil context reached the transport"); return nil }); err != ErrInvalid {
		t.Fatalf("WriteContext(nil) = %v, want ErrInvalid", err)
	}
	if got := writeContextAll(t, pending, live); got != "nil context" {
		t.Fatalf("frame after a nil-context call wrote %q", got)
	}
	for _, stream := range []string{"live", "passed", "nil-context"} {
		if end := oneEvent(t, recorder.Events(), EventWriteEnd, stream); end.Error != "" || end.Detail != "" {
			t.Fatalf("write_end = %+v", end)
		}
	}
	if stats := f.Stats(); stats.Written != 3 || stats.Refused != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	assertIdle(t, f, "after the writes")
}

func writeContextAll(t *testing.T, admitted *Admitted, ctx context.Context) string {
	t.Helper()
	var written []byte
	if err := admitted.WriteContext(ctx, func(payload []byte) error {
		written = append([]byte(nil), payload...)
		return nil
	}); err != nil {
		t.Fatalf("WriteContext: %v", err)
	}
	return string(written)
}

// timeoutError is a net.Error that reports a timeout without wrapping
// os.ErrDeadlineExceeded.
type timeoutError struct{}

func (timeoutError) Error() string   { return "write timed out" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestWriteFailuresAreClassified(t *testing.T) {
	syscallError := func(errno syscall.Errno) error {
		return &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", errno)}
	}
	generic := errors.New("handler response already hijacked")
	cases := []struct {
		name   string
		err    error
		cancel bool // the caller's context ends with context.Canceled during the write
		want   error
		reason string
	}{
		{"broken pipe", syscallError(syscall.EPIPE), false, ErrCancelled, "cancelled"},
		{"connection reset", syscallError(syscall.ECONNRESET), false, ErrCancelled, "cancelled"},
		{"closed connection", &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed}, false, ErrCancelled, "cancelled"},
		{"closed pipe", io.ErrClosedPipe, false, ErrCancelled, "cancelled"},
		{"generic failure of a cancelled caller", generic, true, ErrCancelled, "cancelled"},
		{"write deadline", &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}, false, ErrExpired, "expired"},
		{"net timeout", timeoutError{}, false, ErrExpired, "expired"},
		// An HTTP server cancels the request of a connection whose write
		// failed: a timeout stays a timeout.
		{"write deadline of a cancelled caller", &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}, true, ErrExpired, "expired"},
		{"generic failure", generic, false, nil, ReasonWriteFailed},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, recorder := newOpenFence(t, Config{})
			stream := fmt.Sprintf("failing-%d", i)
			admitted := admitFrame(t, f, testFrame("conn", stream, 1, "payload"))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err := admitted.WriteContext(ctx, func([]byte) error {
				if tc.cancel {
					cancel()
				}
				return tc.err
			})
			if !errors.Is(err, tc.err) {
				t.Fatalf("WriteContext = %v, want it to wrap the transport error %v", err, tc.err)
			}
			if tc.want == nil {
				if err != tc.err || Reason(err) != "error" {
					t.Fatalf("WriteContext = %v, want the unclassified transport error unchanged", err)
				}
			} else if !errors.Is(err, tc.want) || Reason(err) != tc.reason {
				t.Fatalf("WriteContext = %v (reason %q), want %v (reason %q)", err, Reason(err), tc.want, tc.reason)
			}
			events := recorder.Events()
			begin, end := oneEvent(t, events, EventWriteBegin, stream), oneEvent(t, events, EventWriteEnd, stream)
			if end.Error != tc.reason || end.Detail != tc.err.Error() || end.Seq < begin.Seq || end.Length != len("payload") {
				t.Fatalf("write_end = %+v, want reason %q and detail %q", end, tc.reason, tc.err.Error())
			}
			if stats := f.Stats(); stats.Written != 0 {
				t.Fatalf("a failed write counted as written: %+v", stats)
			}
			assertIdle(t, f, "after the failed write")
		})
	}
}

// TestWriteFailuresOnRealSocketsAreClassified classifies the errors a real
// loopback TCP connection returns: a write after the peer reset the
// connection, and a write past its write deadline.
func TestWriteFailuresOnRealSocketsAreClassified(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	pair := func(t *testing.T) (server, client *net.TCPConn) {
		t.Helper()
		accepted := make(chan net.Conn, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				conn = nil
			}
			accepted <- conn
		}()
		dialed, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		var conn net.Conn
		select {
		case conn = <-accepted:
		case <-time.After(testTimeout):
			t.Fatal("accept timed out")
		}
		if conn == nil {
			t.Fatal("accept failed")
		}
		t.Cleanup(func() { _ = conn.Close(); _ = dialed.Close() })
		return conn.(*net.TCPConn), dialed.(*net.TCPConn)
	}
	payload := strings.Repeat("x", 64<<10)

	t.Run("peer reset", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{MaxFrameBytes: 1 << 20})
		server, client := pair(t)
		// Linger zero makes the peer's close a reset.
		if err := client.SetLinger(0); err != nil {
			t.Fatal(err)
		}
		_ = client.Close()
		admitted := admitFrame(t, f, testFrame("conn", "reset", 1, payload))
		err := admitted.WriteContext(context.Background(), func(b []byte) error {
			// The write deadline only guards against a hang; it is far beyond
			// the reset's arrival.
			deadline := time.Now().Add(testTimeout)
			if err := server.SetWriteDeadline(deadline); err != nil {
				return err
			}
			for time.Now().Before(deadline) {
				if _, err := server.Write(b); err != nil {
					return err
				}
				time.Sleep(5 * time.Millisecond)
			}
			return errors.New("the reset peer kept accepting writes")
		})
		if !errors.Is(err, ErrCancelled) || !(errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)) {
			t.Fatalf("write to a reset peer = %v, want ErrCancelled wrapping EPIPE or ECONNRESET", err)
		}
		if end := oneEvent(t, recorder.Events(), EventWriteEnd, "reset"); end.Error != "cancelled" || end.Detail == "" {
			t.Fatalf("write_end = %+v", end)
		}
		assertIdle(t, f, "after the reset write")
	})

	t.Run("write deadline", func(t *testing.T) {
		f, recorder := newOpenFence(t, Config{MaxFrameBytes: 1 << 20})
		server, _ := pair(t)
		admitted := admitFrame(t, f, testFrame("conn", "deadline", 1, payload))
		err := admitted.WriteContext(context.Background(), func(b []byte) error {
			if err := server.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
				return err
			}
			_, err := server.Write(b)
			return err
		})
		if !errors.Is(err, ErrExpired) || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write past its deadline = %v, want ErrExpired wrapping os.ErrDeadlineExceeded", err)
		}
		if end := oneEvent(t, recorder.Events(), EventWriteEnd, "deadline"); end.Error != "expired" || end.Detail == "" {
			t.Fatalf("write_end = %+v", end)
		}
		assertIdle(t, f, "after the timed-out write")
	})
}

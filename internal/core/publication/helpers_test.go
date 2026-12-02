package publication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testTimeout only guards a test against a hang. No assertion depends on it
// being reached or not.
const testTimeout = 10 * time.Second

// manualClock is a controllable frame-lifetime clock (Config.Clock). A
// positive delay makes every read sleep first, which stands in for a slow
// final comparison under the shared side.
type manualClock struct {
	mu    sync.Mutex
	now   time.Time
	delay atomic.Int64
}

func newManualClock() *manualClock {
	return &manualClock{now: time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)}
}

func (c *manualClock) Now() time.Time {
	if d := time.Duration(c.delay.Load()); d > 0 {
		time.Sleep(d)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Set(at time.Time) {
	c.mu.Lock()
	c.now = at
	c.mu.Unlock()
}

// blockSignal is a context that reports when a fence wait reaches its
// blocking select. gate.rlock and gate.lock read Done only after finding
// their side unavailable, so a closed blocked channel proves that the caller
// is waiting on the fence. Derive only value contexts from it: a cancelable
// child would read Done at creation.
type blockSignal struct {
	context.Context
	once    sync.Once
	blocked chan struct{}
}

func newBlockSignal(parent context.Context) *blockSignal {
	return &blockSignal{Context: parent, blocked: make(chan struct{})}
}

func (c *blockSignal) Done() <-chan struct{} {
	c.once.Do(func() { close(c.blocked) })
	return c.Context.Done()
}

func newTestFence(t *testing.T, config Config) *Fence {
	t.Helper()
	f, err := New(config)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

// openTerm opens term with a control publication that installs stops, the
// way the owner start does.
func openTerm(t *testing.T, f *Fence, term uint64, stops ...StopRecord) {
	t.Helper()
	ticket, err := f.BeginCommit(context.Background(), CommitIntent{Control: true, Method: "owner.start"})
	if err != nil {
		t.Fatalf("BeginCommit(owner.start): %v", err)
	}
	if err := ticket.Open(term, stops); err != nil {
		ticket.Aborted()
		t.Fatalf("Open(%d): %v", term, err)
	}
	ticket.Committed()
}

// newOpenFence returns a fence that reports into a fresh Recorder and whose
// term 1 is open.
func newOpenFence(t *testing.T, config Config) (*Fence, *Recorder) {
	t.Helper()
	recorder := &Recorder{}
	config.Tracer = recorder
	f := newTestFence(t, config)
	openTerm(t, f, 1)
	return f, recorder
}

func stopRecord(key Key, stopID string, sequence uint64) StopRecord {
	return StopRecord{Key: key, StopID: stopID, Lifetime: "credential", Term: 1, Sequence: sequence}
}

// installStop commits keyed denies through a data commit, the way the
// identity.stop writer does.
func installStop(t *testing.T, f *Fence, records ...StopRecord) {
	t.Helper()
	ticket, err := f.BeginCommit(context.Background(), CommitIntent{Method: "identity.stop", Request: "stop-request"})
	if err != nil {
		t.Fatalf("BeginCommit(identity.stop): %v", err)
	}
	if err := ticket.Deny(records...); err != nil {
		ticket.Aborted()
		t.Fatalf("Deny: %v", err)
	}
	ticket.Committed()
}

// latch leaves the fence latched after an indeterminate control publication.
func latch(t *testing.T, f *Fence) {
	t.Helper()
	ticket, err := f.BeginCommit(context.Background(), CommitIntent{Control: true, Method: "owner.confirm"})
	if err != nil {
		t.Fatalf("BeginCommit(owner.confirm): %v", err)
	}
	ticket.Indeterminate("test latch")
	if !f.Status().Latched {
		t.Fatal("fence did not latch")
	}
}

// holdExclusive takes the exclusive side with a control ticket.
func holdExclusive(t *testing.T, f *Fence) *CommitTicket {
	t.Helper()
	ticket, err := f.BeginCommit(context.Background(), CommitIntent{Control: true, Method: "owner.confirm"})
	if err != nil {
		t.Fatalf("BeginCommit(holder): %v", err)
	}
	return ticket
}

func testFrame(connection, stream string, sequence uint64, body string, keys ...Key) Frame {
	return Frame{Route: "rpc", Connection: connection, Stream: stream, Sequence: sequence, Keys: keys, Bytes: []byte(body)}
}

func stageFrame(t *testing.T, f *Fence, frame Frame) *Staged {
	t.Helper()
	staged, err := f.Stage(context.Background(), frame)
	if err != nil {
		t.Fatalf("Stage(%s/%s): %v", frame.Connection, frame.Stream, err)
	}
	return staged
}

func admitFrame(t *testing.T, f *Fence, frame Frame) *Admitted {
	t.Helper()
	admitted, err := stageFrame(t, f, frame).Admit(context.Background())
	if err != nil {
		t.Fatalf("Admit(%s/%s): %v", frame.Connection, frame.Stream, err)
	}
	return admitted
}

// writeAll writes an admitted frame and returns exactly the bytes handed to
// the transport.
func writeAll(t *testing.T, admitted *Admitted) []byte {
	t.Helper()
	var written []byte
	calls := 0
	err := admitted.Write(func(payload []byte) error {
		calls++
		written = append([]byte(nil), payload...)
		return nil
	})
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if calls != 1 {
		t.Fatalf("write callback ran %d times, want once", calls)
	}
	return written
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// admitResult carries the outcome of an Admit run on another goroutine.
type admitResult struct {
	admitted *Admitted
	err      error
	elapsed  time.Duration
}

func admitAsync(staged *Staged, ctx context.Context) <-chan admitResult {
	done := make(chan admitResult, 1)
	go func() {
		start := time.Now()
		admitted, err := staged.Admit(ctx)
		done <- admitResult{admitted: admitted, err: err, elapsed: time.Since(start)}
	}()
	return done
}

func awaitAdmit(t *testing.T, done <-chan admitResult) admitResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(testTimeout):
		t.Fatal("admission did not return")
		return admitResult{}
	}
}

func awaitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func awaitError(t *testing.T, ch <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(testTimeout):
		t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

func eventsOf(events []Event, kind string) []Event {
	var out []Event
	for _, event := range events {
		if event.Kind == kind {
			out = append(out, event)
		}
	}
	return out
}

// oneEvent returns the single event of kind whose Stream is stream.
func oneEvent(t *testing.T, events []Event, kind, stream string) Event {
	t.Helper()
	var found []Event
	for _, event := range eventsOf(events, kind) {
		if event.Stream == stream {
			found = append(found, event)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s events for %q, want 1: %+v", len(found), kind, stream, found)
	}
	return found[0]
}

func sameKeys(a, b []Key) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// assertIdle checks that no capacity, connection or stream reservation is
// left behind.
func assertIdle(t *testing.T, f *Fence, what string) {
	t.Helper()
	stats := f.Stats()
	f.capacity.Lock()
	connections, streams := len(f.perConn), len(f.streams)
	f.capacity.Unlock()
	if stats.OutstandingFrames != 0 || stats.OutstandingBytes != 0 || connections != 0 || streams != 0 {
		t.Fatalf("%s: %d frames, %d bytes, %d connections and %d streams still reserved",
			what, stats.OutstandingFrames, stats.OutstandingBytes, connections, streams)
	}
}

func gateCounts(g *gate) (readers, waiting int, writer bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.readers, g.waiting, g.writer
}

// pastDeadline is a deadline that has already passed: an acquisition with it
// succeeds only if its side is available without waiting.
func pastDeadline() time.Time { return time.Now().Add(-time.Second) }

package owner

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ---- TEST-ONLY resolution controls ----

// heldResolution is one resolution held in the TEST-ONLY Hooks.Resolving.
type heldResolution struct {
	request    string
	connection string
	release    chan struct{}
	once       sync.Once
}

// open lets the held resolution go on (once).
func (h *heldResolution) open() { h.once.Do(func() { close(h.release) }) }

// resolutionHolds is the TEST-ONLY Hooks.Resolving of a watch fixture: it
// reports every resolution (after the owner latched admission and traced
// the latch) and holds it until the test opens it. Cleanup opens every held
// resolution, so a failed assertion never leaves a handler blocked.
type resolutionHolds struct {
	reached chan *heldResolution
	mu      sync.Mutex
	held    []*heldResolution
}

// holdResolutions installs the hold. Install it before the first release:
// every release server starts after it, so no handler reads the hook
// concurrently with this write.
func holdResolutions(f *watchFixture) *resolutionHolds {
	r := &resolutionHolds{reached: make(chan *heldResolution, 8)}
	f.owner.cfg.Hooks.Resolving = r.hook
	f.t.Cleanup(r.openAll)
	return r
}

func (r *resolutionHolds) hook(ctx context.Context) {
	held := &heldResolution{request: publication.RequestFrom(ctx), connection: publication.ConnectionFrom(ctx), release: make(chan struct{})}
	r.mu.Lock()
	r.held = append(r.held, held)
	r.mu.Unlock()
	r.reached <- held
	<-held.release
}

func (r *resolutionHolds) openAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, held := range r.held {
		held.open()
	}
}

// wait returns the next held resolution.
func (r *resolutionHolds) wait(t *testing.T, what string) *heldResolution {
	t.Helper()
	select {
	case held := <-r.reached:
		return held
	case <-time.After(30 * time.Second):
		t.Fatalf("%s: no resolution reached the hold", what)
		return nil
	}
}

// awaitRelease waits for an asynchronous release's answer.
func awaitRelease(t *testing.T, pending <-chan releaseResult, what string) releaseResult {
	t.Helper()
	select {
	case got := <-pending:
		if got.err != nil {
			t.Fatalf("%s: %v", what, got.err)
		}
		return got
	case <-time.After(60 * time.Second):
		t.Fatalf("%s: no answer", what)
		return releaseResult{}
	}
}

// holdHead (TEST-ONLY) is another native graph writer on the fixture's store
// and lease: a write transaction holding the empty lock set and Head, as
// every graph writer holds Head through its COMMIT. While it holds Head the
// owner's drain cannot complete. It returns the rollback (once; also run at
// cleanup).
func (f *watchFixture) holdHead() func() {
	f.t.Helper()
	tx, err := f.store.Write(f.ctx, f.lease)
	if err != nil {
		f.t.Fatal(err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			_ = tx.Rollback(context.Background())
			_ = tx.Close()
		})
	}
	f.t.Cleanup(release)
	if _, err := tx.Lock(f.ctx, nil); err != nil {
		release()
		f.t.Fatal(err)
	}
	if _, err := tx.Head(f.ctx); err != nil {
		release()
		f.t.Fatal(err)
	}
	return release
}

// writeSignal (TEST-ONLY) wraps the owner's store and reports each Write
// (only the owner's drain opens one through o.store once the owner serves).
// It changes nothing.
type writeSignal struct {
	driver.Store
	writes chan struct{}
}

func (s *writeSignal) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	select {
	case s.writes <- struct{}{}:
	default:
	}
	return s.Store.Write(ctx, lease)
}

// resolvedFor returns the one indeterminate_resolved event of stream
// recorded after mark.
func resolvedFor(t *testing.T, recorder *publication.Recorder, mark uint64, stream string) publication.Event {
	t.Helper()
	var out []publication.Event
	for _, event := range ownerEvents(recorder, mark, EventIndeterminateResolved) {
		if event.Stream == stream {
			out = append(out, event)
		}
	}
	if len(out) != 1 {
		t.Fatalf("indeterminate_resolved events of %s: %+v; want one", stream, out)
	}
	return out[0]
}

func listParams() map[string]any { return map[string]any{"filter": map[string]any{}, "limit": 10} }

// ---- resolution outcomes ----

// TestIndeterminateResolutionThatCannotDrainStaysLatched: another native
// writer holds Head past the resolution budget, so the drain cannot prove
// that the unknown commit's transaction ended. The resolution traces
// unresolved, the caller gets the latched hint, admission stays latched
// (also after the other writer ends: nothing reopens it on its own) and
// Owner.Recover reopens it.
func TestIndeterminateResolutionThatCannotDrainStaysLatched(t *testing.T) {
	f := newWatchFixture(t)
	holds := holdResolutions(f)
	f.owner.ordinary.budget = time.Second
	reader, writer := f.token(watchUser), f.token(watchAgent)
	const key = "11aa22bb33cc44dd55ee66ff77008899"
	request, response, _, _ := dispatcherIndeterminate(t, key)
	mark := f.recorder.Mark()
	pending := f.startRelease(writer, request, response)
	held := holds.wait(t, "the undrainable resolution")
	releaseHead := f.holdHead()
	held.open()
	got := awaitRelease(t, pending, "the undrainable resolution")
	indeterminateAnswer(t, got.bufferedRelease, response, key)
	resolved := resolvedFor(t, f.recorder, mark, got.stream)
	if resolved.Error != OrdinaryUnresolved || !strings.HasPrefix(resolved.Detail, "drain: ") || !strings.Contains(resolved.Detail, context.DeadlineExceeded.Error()) {
		t.Fatalf("indeterminate_resolved %+v; want unresolved by the drain's deadline", resolved)
	}
	if recovered := fenceEvents(f.recorder, mark, publication.EventLatchRecovered); len(recovered) != 0 || !f.owner.Fence().Status().Latched {
		t.Fatalf("an undrained commit reopened admission: %+v (status %+v)", recovered, f.owner.Fence().Status())
	}
	latchedRefusal(t, "event.list after the failed drain", f.call(reader, EventListMethod, listParams(), ""))
	releaseHead()
	if report := f.health(); !report.Latched || report.Serving {
		t.Fatalf("health after the other writer ended = %+v; want still latched until Recover", report)
	}
	if err := f.owner.Recover(f.ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if !f.owner.Fence().Serving() {
		t.Fatalf("after Recover: %+v", f.owner.Fence().Status())
	}
	f.list(reader, map[string]any{})
}

// TestIndeterminateResolutionLeavesALatchOfAnotherCause: an ordinary
// commit's resolution never clears a latch it did not raise. A latch raised
// before the commit's latch stays without a drain (nothing could reopen
// it), and one raised while the resolution is held stays after the drain:
// the resolution traces unresolved, the caller gets the latched hint, and
// only Owner.Recover reopens admission.
func TestIndeterminateResolutionLeavesALatchOfAnotherCause(t *testing.T) {
	f := newWatchFixture(t)
	holds := holdResolutions(f)
	reader, writer := f.token(watchUser), f.token(watchAgent)
	for _, tc := range []struct {
		name, key, prefix, detail string
		before, during            bool
	}{
		{name: "an earlier latch", key: "aa11bb22cc33dd44ee55ff6600778899", prefix: "not drained: ", detail: "already latched by another cause", before: true},
		{name: "a later latch", key: "99887766554433221100ffeeddccbbaa", prefix: "drained; ", detail: "has another cause", during: true},
	} {
		mark := f.recorder.Mark()
		if tc.before {
			f.owner.Fence().Latch(tc.name + " of another cause")
		}
		request, response, _, _ := dispatcherIndeterminate(t, tc.key)
		pending := f.startRelease(writer, request, response)
		held := holds.wait(t, tc.name)
		if tc.during {
			f.owner.Fence().Latch(tc.name + " of another cause")
		}
		held.open()
		got := awaitRelease(t, pending, tc.name)
		indeterminateAnswer(t, got.bufferedRelease, response, tc.key)
		resolved := resolvedFor(t, f.recorder, mark, got.stream)
		if resolved.Error != OrdinaryUnresolved || !strings.HasPrefix(resolved.Detail, tc.prefix) || !strings.Contains(resolved.Detail, tc.detail) {
			t.Fatalf("%s: indeterminate_resolved %+v; want unresolved (%s%s)", tc.name, resolved, tc.prefix, tc.detail)
		}
		if recovered := fenceEvents(f.recorder, mark, publication.EventLatchRecovered); len(recovered) != 0 || !f.owner.Fence().Status().Latched {
			t.Fatalf("%s: the resolution reopened a latch of another cause: %+v", tc.name, recovered)
		}
		// Only the latch that raised admission's latch reports it.
		want := "ordinary commit outcome unknown: bead.create"
		if tc.before {
			want = tc.name + " of another cause"
		}
		if latched := fenceEvents(f.recorder, mark, publication.EventLatched); len(latched) != 1 || latched[0].Error != want {
			t.Fatalf("%s: latched events %+v; want one, %q", tc.name, latched, want)
		}
		latchedRefusal(t, tc.name+": event.list", f.call(reader, EventListMethod, listParams(), ""))
		if err := f.owner.Recover(f.ctx); err != nil || !f.owner.Fence().Serving() {
			t.Fatalf("%s: Recover: %v (status %+v)", tc.name, err, f.owner.Fence().Status())
		}
	}
}

// TestConcurrentIndeterminateResultsReopenOnce: two unresolved ordinary
// commits latch while both resolutions are held. The first one released
// drains after both latches, so its drain covers both: it reopens admission
// once, at the second latch's epoch. The second finds admission reopened.
// Both callers get the retry hint, and the fence reports one latch and one
// recovery.
func TestConcurrentIndeterminateResultsReopenOnce(t *testing.T) {
	f := newWatchFixture(t)
	holds := holdResolutions(f)
	writer, other := f.token(watchAgent), f.token(watchAgent)
	const firstKey, secondKey = "0101010101010101aaaaaaaaaaaaaaaa", "0202020202020202bbbbbbbbbbbbbbbb"
	firstRequest, firstResponse, _, _ := dispatcherIndeterminate(t, firstKey)
	secondRequest, secondResponse, _, _ := dispatcherIndeterminate(t, secondKey)
	mark := f.recorder.Mark()
	first := f.startRelease(writer, firstRequest, firstResponse)
	firstHeld := holds.wait(t, "the first resolution")
	second := f.startRelease(other, secondRequest, secondResponse)
	secondHeld := holds.wait(t, "the second resolution")
	if f.owner.Fence().LatchEpoch() < 2 || !f.owner.Fence().Status().Latched {
		t.Fatalf("after two latches: epoch %d status %+v", f.owner.Fence().LatchEpoch(), f.owner.Fence().Status())
	}

	firstHeld.open()
	firstGot := awaitRelease(t, first, "the first resolution")
	indeterminateAnswerHint(t, firstGot.bufferedRelease, firstResponse, firstKey, indeterminateRetryHint)
	if !f.owner.Fence().Serving() {
		t.Fatalf("the first resolution did not reopen admission: %+v", f.owner.Fence().Status())
	}
	secondHeld.open()
	secondGot := awaitRelease(t, second, "the second resolution")
	indeterminateAnswerHint(t, secondGot.bufferedRelease, secondResponse, secondKey, indeterminateRetryHint)

	firstResolved, secondResolved := resolvedFor(t, f.recorder, mark, firstGot.stream), resolvedFor(t, f.recorder, mark, secondGot.stream)
	if firstResolved.Error != OrdinaryResolved || !strings.HasPrefix(firstResolved.Detail, "drained; admission reopened at latch epoch") {
		t.Fatalf("first indeterminate_resolved %+v", firstResolved)
	}
	if secondResolved.Error != OrdinaryResolved || !strings.HasPrefix(secondResolved.Detail, "drained; admission was reopened after latch epoch") {
		t.Fatalf("second indeterminate_resolved %+v", secondResolved)
	}
	latched := fenceEvents(f.recorder, mark, publication.EventLatched)
	recovered := fenceEvents(f.recorder, mark, publication.EventLatchRecovered)
	marked := ownerEvents(f.recorder, mark, EventIndeterminateLatched)
	if len(latched) != 1 || len(recovered) != 1 || len(marked) != 2 || !(recovered[0].Seq < firstResolved.Seq && firstResolved.Seq < secondResolved.Seq) {
		t.Fatalf("trace latched=%+v recovered=%+v indeterminate_latched=%+v resolved=%+v,%+v", latched, recovered, marked, firstResolved, secondResolved)
	}
}

// TestIndeterminateResolutionDefersToAnUndrainedCommit: the first
// resolution's drain begins (blocked by another writer's Head) before a
// second unresolved commit latches, so it cannot cover the second commit.
// It traces deferred and its caller gets the latched hint; the second
// resolution, whose drain covers both, reopens admission once.
func TestIndeterminateResolutionDefersToAnUndrainedCommit(t *testing.T) {
	f := newWatchFixture(t)
	holds := holdResolutions(f)
	// A generous budget: the first drain waits for the other writer.
	f.owner.ordinary.budget = time.Minute
	writes := make(chan struct{}, 1)
	f.owner.store = &writeSignal{Store: f.owner.store, writes: writes}
	writer, other := f.token(watchAgent), f.token(watchAgent)
	const firstKey, secondKey = "0303030303030303cccccccccccccccc", "0404040404040404dddddddddddddddd"
	firstRequest, firstResponse, _, _ := dispatcherIndeterminate(t, firstKey)
	secondRequest, secondResponse, _, _ := dispatcherIndeterminate(t, secondKey)
	mark := f.recorder.Mark()
	first := f.startRelease(writer, firstRequest, firstResponse)
	firstHeld := holds.wait(t, "the first resolution")
	releaseHead := f.holdHead()
	firstHeld.open()
	select {
	case <-writes:
	case <-time.After(30 * time.Second):
		t.Fatal("the first resolution never opened its drain")
	}
	second := f.startRelease(other, secondRequest, secondResponse)
	secondHeld := holds.wait(t, "the second resolution")
	releaseHead()
	firstGot := awaitRelease(t, first, "the first resolution")
	indeterminateAnswer(t, firstGot.bufferedRelease, firstResponse, firstKey)
	firstResolved := resolvedFor(t, f.recorder, mark, firstGot.stream)
	if firstResolved.Error != OrdinaryDeferred || !strings.Contains(firstResolved.Detail, "1 other ordinary commits of this latch are not drained yet") {
		t.Fatalf("first indeterminate_resolved %+v; want deferred to the second commit", firstResolved)
	}
	if recovered := fenceEvents(f.recorder, mark, publication.EventLatchRecovered); len(recovered) != 0 || !f.owner.Fence().Status().Latched {
		t.Fatalf("admission reopened before the second commit was drained: %+v", recovered)
	}
	secondHeld.open()
	secondGot := awaitRelease(t, second, "the second resolution")
	indeterminateAnswerHint(t, secondGot.bufferedRelease, secondResponse, secondKey, indeterminateRetryHint)
	secondResolved := resolvedFor(t, f.recorder, mark, secondGot.stream)
	if secondResolved.Error != OrdinaryResolved || !strings.HasPrefix(secondResolved.Detail, "drained; admission reopened at latch epoch") {
		t.Fatalf("second indeterminate_resolved %+v", secondResolved)
	}
	if recovered := fenceEvents(f.recorder, mark, publication.EventLatchRecovered); len(recovered) != 1 || !f.owner.Fence().Serving() {
		t.Fatalf("after the second resolution: recovered %+v status %+v", recovered, f.owner.Fence().Status())
	}
}

// TestALaterDrainSettlesAnEarlierUndrainedCommit: a first resolution
// cannot drain and leaves admission latched. A later unresolved commit
// joins the same latch; its drain begins after the first commit had
// reported its outcome, so it proves that commit's transaction ended too,
// and it reopens admission without Owner.Recover.
func TestALaterDrainSettlesAnEarlierUndrainedCommit(t *testing.T) {
	f := newWatchFixture(t)
	holds := holdResolutions(f)
	f.owner.ordinary.budget = time.Second
	writer := f.token(watchAgent)
	const firstKey, secondKey = "0505050505050505eeeeeeeeeeeeeeee", "0606060606060606ffffffffffffffff"
	firstRequest, firstResponse, _, _ := dispatcherIndeterminate(t, firstKey)
	secondRequest, secondResponse, _, _ := dispatcherIndeterminate(t, secondKey)
	mark := f.recorder.Mark()
	first := f.startRelease(writer, firstRequest, firstResponse)
	firstHeld := holds.wait(t, "the first resolution")
	releaseHead := f.holdHead()
	firstHeld.open()
	firstGot := awaitRelease(t, first, "the first resolution")
	indeterminateAnswer(t, firstGot.bufferedRelease, firstResponse, firstKey)
	if resolved := resolvedFor(t, f.recorder, mark, firstGot.stream); resolved.Error != OrdinaryUnresolved || !strings.HasPrefix(resolved.Detail, "drain: ") {
		t.Fatalf("first indeterminate_resolved %+v; want unresolved by the drain", resolved)
	}
	releaseHead()
	// The release server closed before the first answer was delivered, so
	// no resolution reads the budget while it changes.
	f.owner.ordinary.budget = 0
	if !f.owner.Fence().Status().Latched {
		t.Fatal("a failed drain reopened admission")
	}
	second := f.startRelease(writer, secondRequest, secondResponse)
	holds.wait(t, "the second resolution").open()
	secondGot := awaitRelease(t, second, "the second resolution")
	indeterminateAnswerHint(t, secondGot.bufferedRelease, secondResponse, secondKey, indeterminateRetryHint)
	if resolved := resolvedFor(t, f.recorder, mark, secondGot.stream); resolved.Error != OrdinaryResolved || !strings.HasPrefix(resolved.Detail, "drained; admission reopened at latch epoch") {
		t.Fatalf("second indeterminate_resolved %+v", resolved)
	}
	if recovered := fenceEvents(f.recorder, mark, publication.EventLatchRecovered); len(recovered) != 1 || !f.owner.Fence().Serving() {
		t.Fatalf("recovered %+v status %+v", recovered, f.owner.Fence().Status())
	}
}

// TestIndeterminateResolutionRunsForAGoneClient: the caller of an
// unresolved commit goes away while the owner holds the latch. The
// resolution runs on the owner's own context anyway and reopens admission,
// and not one byte is written to the gone client.
func TestIndeterminateResolutionRunsForAGoneClient(t *testing.T) {
	f := newWatchFixture(t)
	holds := holdResolutions(f)
	writer := f.token(watchAgent)
	key := publication.CredentialKey(writer)
	const idempotency = "0707070707070707abababababababab"
	request, response, _, _ := dispatcherIndeterminate(t, idempotency)
	connection, stream := publication.NewNonce(), publication.NewNonce()
	contexts := make(chan context.Context, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reading the whole body lets the server watch the connection, so
		// it cancels the request when the client goes away.
		_, _ = io.Copy(io.Discard, r.Body)
		contexts <- r.Context()
		ctx := publication.WithKeys(publication.WithRequest(publication.WithConnection(r.Context(), connection), stream), key)
		calls, batch := requestCalls(request)
		buffer := newResponseBuffer(w)
		buffer.Header().Set("Content-Type", "application/json")
		buffer.WriteHeader(http.StatusOK)
		_, _ = buffer.Write(response)
		f.owner.release(ctx, w, buffer, &rpcRequest{calls: calls, methods: callMethods(calls), batch: batch},
			publication.Frame{Route: RouteRPC, Connection: connection, Stream: stream, Sequence: 1, Keys: []publication.Key{key}})
	}))
	defer server.Close()
	mark := f.recorder.Mark()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	head := "POST " + httpjson.Path + " HTTP/1.1\r\nHost: " + server.Listener.Addr().String() + "\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(request)) + "\r\n\r\n"
	if _, err := conn.Write(append([]byte(head), request...)); err != nil {
		t.Fatal(err)
	}
	held := holds.wait(t, "the gone client's resolution")
	requestCtx := <-contexts
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-requestCtx.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("the server did not cancel the gone client's request")
	}
	if !f.owner.Fence().Status().Latched {
		t.Fatal("admission reopened before the resolution ran")
	}
	held.open()
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	rest, err := io.ReadAll(bufio.NewReader(conn))
	if len(rest) != 0 {
		t.Fatalf("the gone client received %d bytes: %q", len(rest), rest)
	}
	var netErr net.Error
	if err != nil && errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("the server kept the gone client's connection open")
	}
	waitFor(t, "the gone client's resolution", func() bool { return len(ownerEvents(f.recorder, mark, EventIndeterminateResolved)) != 0 })
	resolved := resolvedFor(t, f.recorder, mark, stream)
	if resolved.Error != OrdinaryResolved || held.request != stream || !f.owner.Fence().Serving() {
		t.Fatalf("indeterminate_resolved %+v (held %+v); status %+v; want admission reopened for the gone client", resolved, held, f.owner.Fence().Status())
	}
}

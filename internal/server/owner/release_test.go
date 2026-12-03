package owner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// latchedHint is the hint of the typed latched refusal.
const latchedHint = "owner admission is latched pending reconciliation"

// dispatcherIndeterminate returns the exact bytes the JSON-RPC dispatcher
// answers an indeterminate bead.create with (driver.ErrIndeterminate from
// the handler), for a single call with id 7 and for a batch whose second
// call has id "write", and the request bodies of both.
func dispatcherIndeterminate(t *testing.T, key string) (singleRequest, single, batchRequest, batch []byte) {
	t.Helper()
	registry, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("bead.create", func(context.Context, rpc.Call) (any, error) {
		return nil, driver.ErrIndeterminate{IdempotencyKey: key}
	}); err != nil {
		t.Fatal(err)
	}
	server, err := rpc.New(registry, rpc.Config{Incarnation: "owner-release-test"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(id string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"bead.create","params":{"type":"task","fields":{},"_meta":{"idempotencyKey":"` + key + `"}}}`
	}
	singleRequest = []byte(create("7"))
	batchRequest = []byte(`[{"jsonrpc":"2.0","id":"other","method":"no.such.method","params":{}},` + create(`"write"`) + `]`)
	single = server.Dispatch(context.Background(), singleRequest)
	batch = server.Dispatch(context.Background(), batchRequest)
	return singleRequest, single, batchRequest, batch
}

func TestIndeterminateCommitClassifier(t *testing.T) {
	const key = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
	_, single, _, batch := dispatcherIndeterminate(t, key)
	errorBody := func(id, code, dataCode, details string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"error":{"code":` + code + `,"message":"server or driver busy","data":{"code":"` + dataCode + `","retryable":true,"details":` + details + `}}}`
	}
	unresolved := func(id, details string) string { return errorBody(id, "-32016", "busy", details) }
	success := `{"jsonrpc":"2.0","id":1,"result":{"count":3}}`
	cases := []struct {
		name  string
		body  string
		match bool
		id    string
		key   string
	}{
		{name: "dispatcher single", body: string(single), match: true, id: "7", key: key},
		{name: "dispatcher batch", body: string(batch), match: true, id: `"write"`, key: key},
		{name: "single", body: unresolved("1", `{"outcome":"unknown","idempotencyKey":"k-1"}`), match: true, id: "1", key: "k-1"},
		{name: "single without a key", body: unresolved(`"s"`, `{"outcome":"unknown"}`), match: true, id: `"s"`},
		{name: "single with a non-string key", body: unresolved("2", `{"outcome":"unknown","idempotencyKey":12}`), match: true, id: "2"},
		{name: "null determinate members carry nothing", body: unresolved("3", `{"outcome":"unknown","idempotencyKey":"k-3","committedRevision":null,"responsePending":null}`), match: true, id: "3", key: "k-3"},
		{name: "batch after a result", body: "[" + success + "," + unresolved(`"b"`, `{"outcome":"unknown","idempotencyKey":"k-4"}`) + "]", match: true, id: `"b"`, key: "k-4"},
		{name: "batch reports the first unresolved element", body: "[" + unresolved("5", `{"outcome":"unknown","idempotencyKey":"k-5"}`) + "," + unresolved("6", `{"outcome":"unknown","idempotencyKey":"k-6"}`) + "]", match: true, id: "5", key: "k-5"},
		{name: "batch with malformed elements", body: `[1,"x",null,` + unresolved("7", `{"outcome":"unknown","idempotencyKey":"k-7"}`) + "]", match: true, id: "7", key: "k-7"},

		{name: "determinate busy with committedRevision", body: unresolved("10", `{"committedRevision":"12","idempotencyKey":"k","responsePending":true}`)},
		{name: "unknown outcome with committedRevision", body: unresolved("11", `{"outcome":"unknown","committedRevision":"12","idempotencyKey":"k"}`)},
		{name: "unknown outcome with responsePending", body: unresolved("12", `{"outcome":"unknown","responsePending":true}`)},
		{name: "unknown outcome with responsePending false", body: unresolved("13", `{"outcome":"unknown","responsePending":false}`)},
		{name: "batch of determinate busy errors", body: "[" + unresolved("14", `{"outcome":"unknown","committedRevision":"3"}`) + "," + success + "]"},
		{name: "busy without an outcome", body: errorBody("20", "-32016", "busy", `{"queue":"full"}`)},
		{name: "busy without details", body: `{"jsonrpc":"2.0","id":21,"error":{"code":-32016,"message":"server or driver busy","data":{"code":"busy","retryable":true,"hint":"graph write queue is full"}}}`},
		{name: "busy with another outcome", body: unresolved("22", `{"outcome":"committed"}`)},
		{name: "another error with the unknown outcome", body: errorBody("23", "-32055", "stale_snapshot", `{"outcome":"unknown","idempotencyKey":"k"}`)},
		{name: "lease_not_held", body: errorBody("24", "-32021", "lease_not_held", `{"outcome":"unknown"}`)},
		{name: "busy code with another data code", body: errorBody("25", "-32016", "rate_limited", `{"outcome":"unknown"}`)},
		{name: "code as a string", body: errorBody("26", `"-32016"`, "busy", `{"outcome":"unknown"}`)},
		{name: "member names differ in case", body: `{"jsonrpc":"2.0","id":27,"ERROR":{"code":-32016,"data":{"code":"busy","details":{"outcome":"unknown"}}}}`},
		{name: "success", body: success},
		{name: "success that carries the error shape", body: `{"jsonrpc":"2.0","id":28,"result":{"error":{"code":-32016,"data":{"code":"busy","details":{"outcome":"unknown"}}}}}`},
		{name: "batch of results", body: "[" + success + "," + success + "]"},
		{name: "malformed object", body: `{"jsonrpc":"2.0","id":29,"error":{"code":-32016,"data":{"code":"busy","details":{"outcome":"unknown"`},
		{name: "malformed batch", body: "[" + unresolved("30", `{"outcome":"unknown"}`)},
		{name: "not an object", body: `"-32016"`},
		{name: "empty", body: ""},
	}
	for _, tc := range cases {
		got, ok := indeterminateCommit([]byte(tc.body))
		if ok != tc.match {
			t.Errorf("%s: indeterminate = %v, want %v (%s)", tc.name, ok, tc.match, tc.body)
			continue
		}
		if ok && (string(got.id) != tc.id || got.idempotencyKey != tc.key) {
			t.Errorf("%s: got id %s key %q, want id %s key %q", tc.name, got.id, got.idempotencyKey, tc.id, tc.key)
		}
	}
}

func TestRequestCallMethodNamesTheAnsweredCall(t *testing.T) {
	cell := func(body string) *rpcRequest {
		calls, batch := requestCalls([]byte(body))
		return &rpcRequest{calls: calls, methods: callMethods(calls), batch: batch}
	}
	single := cell(`{"jsonrpc":"2.0","id":4,"method":"bead.update"}`)
	batch := cell(` [{"jsonrpc":"2.0","id":1,"method":"bead.get"},{"jsonrpc":"2.0","id":"w","method":"bead.create"},{"jsonrpc":"2.0","method":"bead.ready"}]`)
	for _, tc := range []struct {
		cell *rpcRequest
		id   string
		want string
	}{
		{single, "4", "bead.update"},
		{single, "", "bead.update"},
		{batch, `"w"`, "bead.create"},
		{batch, "1", "bead.get"},
		{batch, "2", "bead.get,bead.create,bead.ready"},
		{batch, "", "bead.get,bead.create,bead.ready"},
		{cell(`[{"id":1,"method":`), "1", ""},
		{nil, "1", ""},
	} {
		if got := tc.cell.method(json.RawMessage(tc.id)); got != tc.want {
			t.Errorf("method(%s) = %q, want %q", tc.id, got, tc.want)
		}
	}
	if calls, batch := requestCalls([]byte(`{"jsonrpc":"2.0","method":7}`)); calls != nil || batch {
		t.Fatalf("a malformed call parsed as %+v batch=%v", calls, batch)
	}
}

// bufferedRelease serves one buffered dispatch through the owner's release
// path on its own loopback server and returns the socket-observed response.
// request is the JSON-RPC request body the buffered response answers; the
// buffer holds response with an extra header that must never be released
// for a refused or replaced result.
type bufferedRelease struct {
	status     int
	header     http.Header
	body       []byte
	connection string
	stream     string
}

func (f *watchFixture) release(token string, request, response []byte) bufferedRelease {
	f.t.Helper()
	got := <-f.startRelease(token, request, response)
	if got.err != nil {
		f.t.Fatal(got.err)
	}
	return got.bufferedRelease
}

// releaseResult is the outcome of an asynchronous buffered release.
type releaseResult struct {
	bufferedRelease
	err error
}

// startRelease runs release on its own goroutine (it never calls a testing.T
// failure method there) and delivers its socket-observed response, so a
// test can act while the owner holds the release (for example in
// Hooks.Resolving). The request's connection and stream nonces are fixed
// before the call: the stream is the request identity the resolution
// reports.
func (f *watchFixture) startRelease(token string, request, response []byte) <-chan releaseResult {
	connection, stream := publication.NewNonce(), publication.NewNonce()
	key := publication.CredentialKey(token)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := publication.WithKeys(publication.WithRequest(publication.WithConnection(r.Context(), connection), stream), key)
		calls, batch := requestCalls(request)
		buffer := newResponseBuffer(w)
		buffer.Header().Set("Content-Type", "application/json")
		buffer.Header().Set("X-Buffered-Result", "must-not-leak")
		buffer.WriteHeader(http.StatusOK)
		_, _ = buffer.Write(response)
		f.owner.release(ctx, w, buffer, &rpcRequest{calls: calls, methods: callMethods(calls), batch: batch},
			publication.Frame{Route: RouteRPC, Connection: connection, Stream: stream, Sequence: 1, Keys: []publication.Key{key}})
	}))
	done := make(chan releaseResult, 1)
	go func() {
		result := releaseResult{bufferedRelease: bufferedRelease{connection: connection, stream: stream}}
		reply, err := server.Client().Post(server.URL+httpjson.Path, "application/json", bytes.NewReader(request))
		if err == nil {
			var body []byte
			body, err = io.ReadAll(reply.Body)
			_ = reply.Body.Close()
			result.status, result.header, result.body = reply.StatusCode, reply.Header, body
		}
		result.err = err
		// Close waits for the handler, so everything the owner did for this
		// release happens before the test receives its result.
		server.Close()
		done <- result
	}()
	return done
}

// indeterminateAnswer checks the typed control response that replaces an
// indeterminate result while owner admission is still latched.
func indeterminateAnswer(t *testing.T, got bufferedRelease, buffered []byte, key string) {
	t.Helper()
	indeterminateAnswerHint(t, got, buffered, key, indeterminateHint)
}

// indeterminateAnswerHint checks the typed control response that replaces
// an indeterminate result, with exactly hint.
func indeterminateAnswerHint(t *testing.T, got bufferedRelease, buffered []byte, key, hint string) {
	t.Helper()
	if got.status != http.StatusServiceUnavailable || got.header.Get("Content-Type") != "application/json" || got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("indeterminate answer: HTTP %d %v %s", got.status, got.header, got.body)
	}
	if got.header.Get("X-Buffered-Result") != "" || bytes.Contains(got.body, buffered) || bytes.Contains(got.body, []byte("Retry the same request and idempotency key.")) {
		t.Fatalf("buffered result bytes or headers reached the socket: %v %s", got.header, got.body)
	}
	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				Code      string         `json:"code"`
				Retryable bool           `json:"retryable"`
				Hint      string         `json:"hint"`
				Details   map[string]any `json:"details"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(got.body, &envelope); err != nil {
		t.Fatalf("indeterminate answer %s: %v", got.body, err)
	}
	e := envelope.Error
	if envelope.JSONRPC != "2.0" || string(envelope.ID) != "null" || envelope.Result != nil || e == nil || e.Code != -32016 || e.Message != "server or driver busy" ||
		e.Data.Code != "busy" || !e.Data.Retryable || e.Data.Hint != hint ||
		len(e.Data.Details) != 2 || e.Data.Details["outcome"] != "unknown" || e.Data.Details["idempotencyKey"] != key {
		t.Fatalf("indeterminate answer %s; want hint %q", got.body, hint)
	}
}

type healthReport struct {
	Status  string `json:"status"`
	Serving bool   `json:"serving"`
	Latched bool   `json:"latched"`
	Phase   string `json:"phase"`
	Term    uint64 `json:"term"`
}

func (f *watchFixture) health() healthReport {
	f.t.Helper()
	reply, err := f.server.Client().Get(f.server.URL + HealthPath)
	if err != nil {
		f.t.Fatal(err)
	}
	defer reply.Body.Close()
	var report healthReport
	if err := json.NewDecoder(reply.Body).Decode(&report); err != nil || reply.StatusCode != http.StatusOK {
		f.t.Fatalf("health: HTTP %d %v", reply.StatusCode, err)
	}
	return report
}

// latchedRefusal checks the typed latched refusal of a new request.
func latchedRefusal(t *testing.T, what string, reply rpcReply) {
	t.Helper()
	if reply.status != http.StatusServiceUnavailable || reply.header.Get("Content-Type") != "application/json" || reply.Error == nil || len(reply.Result) != 0 ||
		reply.Error.Code != -32021 || reply.Error.Data.Code != "lease_not_held" || reply.Error.Data.Hint != latchedHint || !reply.Error.Data.Retryable {
		t.Fatalf("%s while latched: HTTP %d %s; want the typed latched refusal", what, reply.status, reply.raw)
	}
}

func eventsAfter(events []publication.Event, mark uint64, match func(publication.Event) bool) []publication.Event {
	var out []publication.Event
	for _, event := range events {
		if event.Seq > mark && match(event) {
			out = append(out, event)
		}
	}
	return out
}

func refusedNew(route string) func(publication.Event) bool {
	return func(event publication.Event) bool {
		return event.Source == SourceOwner && event.Kind == EventRefusedNew && event.Route == route
	}
}

func fenceKind(kind string) func(publication.Event) bool {
	return func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Kind == kind
	}
}

// TestLatchedOwnerRefusesNewRequestsAndStreams latches the fence and checks
// that new /rpc/v1 requests and /watch/v1 streams get the typed latched
// refusal (not the generic not-serving one), that health reports the latch,
// and that Recover reopens admission, all visible in trace order.
func TestLatchedOwnerRefusesNewRequestsAndStreams(t *testing.T) {
	f := newWatchFixture(t)
	reader := f.token(watchUser)
	opened := f.openWatch(reader)
	if report := f.health(); !report.Serving || report.Latched || report.Phase != string(publication.PhaseOpen) {
		t.Fatalf("health before the latch = %+v", report)
	}
	mark := f.recorder.Mark()
	f.owner.Fence().Latch("test fault")
	latchedRefusal(t, "event.list", f.call(reader, EventListMethod, map[string]any{"filter": map[string]any{}, "limit": 10}, ""))
	if stream := f.refused(reader, opened.SubscriptionID, http.StatusServiceUnavailable, "lease_not_held"); stream.Error.Data.Hint != latchedHint || stream.Error.Code != -32021 {
		t.Fatalf("stream attach while latched: %s", stream.raw)
	}
	if report := f.health(); report.Serving || !report.Latched || report.Phase != string(publication.PhaseOpen) || report.Term != f.term.Term {
		t.Fatalf("health while latched = %+v", report)
	}
	if err := f.owner.Recover(f.ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if report := f.health(); !report.Serving || report.Latched {
		t.Fatalf("health after Recover = %+v", report)
	}
	f.list(reader, map[string]any{})

	events := f.recorder.Events()
	latched := eventsAfter(events, mark, fenceKind(publication.EventLatched))
	rpcRefusals, watchRefusals := eventsAfter(events, mark, refusedNew(RouteRPC)), eventsAfter(events, mark, refusedNew(RouteWatch))
	recovered := eventsAfter(events, mark, fenceKind(publication.EventLatchRecovered))
	if len(latched) != 1 || latched[0].Error != "test fault" || len(rpcRefusals) != 1 || len(watchRefusals) != 1 || len(recovered) != 1 {
		t.Fatalf("trace latched=%+v rpc=%+v watch=%+v recovered=%+v", latched, rpcRefusals, watchRefusals, recovered)
	}
	for _, refusal := range []publication.Event{rpcRefusals[0], watchRefusals[0]} {
		if refusal.Error != "latched" || refusal.Connection == "" || !(latched[0].Seq < refusal.Seq && refusal.Seq < recovered[0].Seq) {
			t.Fatalf("refusal %+v must be a latched refusal between the latch (%d) and the recovery (%d)", refusal, latched[0].Seq, recovered[0].Seq)
		}
	}
	if after := eventsAfter(events, recovered[0].Seq, refusedNew(RouteRPC)); len(after) != 0 {
		t.Fatalf("requests were refused after the recovery: %+v", after)
	}
}

// TestIndeterminateResultLatchesAndIsNeverReleased releases the dispatcher's
// own indeterminate bead.create results through the owner's release path
// and holds each resolution in the TEST-ONLY Hooks.Resolving. While it is
// held the owner has latched admission and traced the latch, new requests
// are refused as latched and health reports the latch. Released, the
// resolution drains the store's Head and reopens admission without
// Owner.Recover, and the caller receives the typed control response with
// the retry hint instead of any buffered byte. A reopened owner latches
// again on the next indeterminate result. A determinate busy result and a
// success are released through the fence unchanged and do not latch.
func TestIndeterminateResultLatchesAndIsNeverReleased(t *testing.T) {
	f := newWatchFixture(t)
	holds := holdResolutions(f)
	reader, writer := f.token(watchUser), f.token(watchAgent)
	const key = "8a7b6c5d4e3f20112233445566778899"
	singleRequest, single, batchRequest, batch := dispatcherIndeterminate(t, key)
	readRequest := []byte(`{"jsonrpc":"2.0","id":9,"method":"bead.ready","params":{}}`)

	// Controls: a success and a determinate busy result are released.
	for _, response := range [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":9,"result":{"items":[]}}`),
		[]byte(`{"jsonrpc":"2.0","id":9,"error":{"code":-32016,"message":"server or driver busy","data":{"code":"busy","retryable":true,"details":{"committedRevision":"4","idempotencyKey":"` + key + `","responsePending":true}}}}`),
	} {
		got := f.release(reader, readRequest, response)
		if got.status != http.StatusOK || !bytes.Equal(got.body, response) {
			t.Fatalf("determinate result: HTTP %d %s; want it released unchanged", got.status, got.body)
		}
		var released []string
		for _, event := range f.recorder.Events() {
			if event.Source == publication.SourceFence && event.Stream == got.stream {
				released = append(released, event.Kind)
			}
		}
		if strings.Join(released, ",") != "stage,admit,write_begin,write_end" {
			t.Fatalf("determinate result trace %v; want stage, admit, write", released)
		}
	}
	if f.owner.Fence().Status().Latched {
		t.Fatal("a determinate result latched admission")
	}

	for round, tc := range []struct {
		request, response []byte
	}{{singleRequest, single}, {batchRequest, batch}} {
		what := fmt.Sprintf("round %d", round)
		mark := f.recorder.Mark()
		pending := f.startRelease(writer, tc.request, tc.response)
		held := holds.wait(t, what)
		// The latched window: the resolution is held after the latch.
		if status := f.owner.Fence().Status(); !status.Latched || status.Stats.OutstandingFrames != 0 {
			t.Fatalf("%s: fence while the resolution is held = %+v", what, status)
		}
		latchedRefusal(t, "event.list", f.call(reader, EventListMethod, map[string]any{"filter": map[string]any{}, "limit": 10}, ""))
		if report := f.health(); !report.Latched || report.Serving {
			t.Fatalf("%s: health = %+v", what, report)
		}
		if resolved := ownerEvents(f.recorder, mark, EventIndeterminateResolved); len(resolved) != 0 {
			t.Fatalf("%s: resolved while the resolution was held: %+v", what, resolved)
		}
		held.open()
		got := awaitRelease(t, pending, what)
		indeterminateAnswerHint(t, got.bufferedRelease, tc.response, key, indeterminateRetryHint)
		if status := f.owner.Fence().Status(); status.Latched || !f.owner.Fence().Serving() || status.Stats.OutstandingFrames != 0 {
			t.Fatalf("%s: fence after the resolution = %+v; want admission reopened without Recover", what, status)
		}
		f.list(reader, map[string]any{})

		events := f.recorder.Events()
		latched := eventsAfter(events, mark, fenceKind(publication.EventLatched))
		marked := eventsAfter(events, mark, func(event publication.Event) bool {
			return event.Source == SourceOwner && event.Kind == EventIndeterminateLatched
		})
		refusals := eventsAfter(events, mark, refusedNew(RouteRPC))
		recovered := eventsAfter(events, mark, fenceKind(publication.EventLatchRecovered))
		resolved := ownerEvents(f.recorder, mark, EventIndeterminateResolved)
		if len(latched) != 1 || len(marked) != 1 || len(refusals) != 1 || len(recovered) != 1 || len(resolved) != 1 {
			t.Fatalf("%s: trace latched=%+v indeterminate=%+v refusals=%+v recovered=%+v resolved=%+v", what, latched, marked, refusals, recovered, resolved)
		}
		m, r := marked[0], resolved[0]
		if latched[0].Error != "ordinary commit outcome unknown: bead.create" || m.Route != RouteRPC || m.Connection != got.connection ||
			m.Stream != got.stream || m.Method != "bead.create" || m.Detail != key || held.request != got.stream || held.connection != got.connection {
			t.Fatalf("%s: latch %+v, indeterminate_latched %+v, held resolution %+v", what, latched[0], m, held)
		}
		if r.Error != OrdinaryResolved || r.Route != RouteRPC || r.Connection != got.connection || r.Stream != got.stream || r.Method != "bead.create" ||
			!strings.HasPrefix(r.Detail, "drained; admission reopened at latch epoch") {
			t.Fatalf("%s: indeterminate_resolved %+v; want resolved after the drain", what, r)
		}
		if !(latched[0].Seq < m.Seq && m.Seq < refusals[0].Seq && refusals[0].Error == "latched" && refusals[0].Seq < recovered[0].Seq && recovered[0].Seq < r.Seq) {
			t.Fatalf("%s: trace order latch=%d indeterminate=%d refusal=%d (%s) recovered=%d resolved=%d", what, latched[0].Seq, m.Seq, refusals[0].Seq, refusals[0].Error, recovered[0].Seq, r.Seq)
		}
		for _, event := range events {
			if event.Seq > mark && event.Source == publication.SourceFence && event.Stream == got.stream {
				t.Fatalf("%s: the indeterminate result reached the fence's release path: %+v", what, event)
			}
		}
	}
}

// pauseRPC returns a staged-frame hook that, for the first RPC frame of
// key, reports its binding and then holds it until the request's context
// ends (the client went away), so the frame's admission runs for a gone
// client.
func pauseRPC(key publication.Key, reached chan<- publication.FrameInfo) *frameHook {
	var once sync.Once
	hook := frameHook(func(ctx context.Context, info publication.FrameInfo) {
		if info.Route != RouteRPC || len(info.Keys) != 1 || info.Keys[0] != key {
			return
		}
		first := false
		once.Do(func() { first = true })
		if !first {
			return
		}
		reached <- info
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
		}
	})
	return &hook
}

// TestCancelledRPCReceivesNothing sends a request on a raw connection and
// half-closes it while its response frame waits for admission: the server
// cancels the request, the admission is refused as cancelled and not one
// byte (no 503 refusal, no status line) is written to the connection.
func TestCancelledRPCReceivesNothing(t *testing.T) {
	f := newWatchFixture(t)
	reader := f.token(watchUser)
	key := publication.CredentialKey(reader)
	reached := make(chan publication.FrameInfo, 1)
	f.staged.Store(pauseRPC(key, reached))
	defer f.staged.Store(nil)

	conn, err := net.Dial("tcp", f.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"event.list","params":{"filter":{},"limit":10,"_meta":{"project":"` + watchProject + `"}}}`)
	request := "POST " + httpjson.Path + " HTTP/1.1\r\nHost: " + f.server.Listener.Addr().String() + "\r\nPlug-RPC: 1\r\nContent-Type: application/json\r\nAuthorization: Bearer " + reader +
		"\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	if _, err := conn.Write(append([]byte(request), body...)); err != nil {
		t.Fatal(err)
	}
	info := waitInfo(t, reached)
	mark := f.recorder.Mark()
	// The client goes away: it stops sending, and the server cancels the
	// request when it reads the end of the connection.
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	rest, err := io.ReadAll(bufio.NewReader(conn))
	if len(rest) != 0 {
		t.Fatalf("the cancelled request received %d bytes: %q", len(rest), rest)
	}
	var netErr net.Error
	if err != nil && errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("the server kept the cancelled request's connection open")
	}
	waitFor(t, "the cancelled admission", func() bool {
		for _, event := range f.recorder.Since(mark) {
			if event.Kind == publication.EventAdmitRefused && event.Stream == info.Stream {
				return true
			}
		}
		return false
	})
	var seen []string
	for _, event := range f.recorder.Since(mark) {
		if event.Source == publication.SourceFence && event.Stream == info.Stream {
			seen = append(seen, event.Kind+"/"+event.Error)
		}
	}
	if strings.Join(seen, ",") != "admit_refused/cancelled" {
		t.Fatalf("frame trace after the client left: %v; want only a cancelled admission refusal", seen)
	}
	if stats := f.owner.Fence().Stats(); stats.OutstandingFrames != 0 {
		t.Fatalf("the cancelled frame kept its reservation: %+v", stats)
	}
}

// TestWatchEndsCancelledWhenTheClientLeaves closes a watch stream's client
// twice: once while the stream waits for its next frame, and once while a
// staged frame waits for admission. Both streams end with watch_end
// "cancelled", and the staged frame is refused as cancelled with zero bytes.
func TestWatchEndsCancelledWhenTheClientLeaves(t *testing.T) {
	f := newWatchFixture(t)
	reader, writer := f.token(watchUser), f.token(watchAgent)

	idle := f.openWatch(reader)
	stream := f.stream(reader, idle.SubscriptionID)
	stream.line(t)
	f.written(idle.SubscriptionID, 1)
	stream.close()
	waitFor(t, "the idle stream's end", func() bool { return len(ownerTrace(f.recorder.Events(), EventWatchEnd, idle.SubscriptionID)) != 0 })
	if end := ownerTrace(f.recorder.Events(), EventWatchEnd, idle.SubscriptionID); len(end) != 1 || end[0].Error != "cancelled" || end[0].Sequence != 1 {
		t.Fatalf("idle stream end %+v; want one cancelled end after frame 1", end)
	}

	staged := f.openWatch(reader)
	stream = f.stream(reader, staged.SubscriptionID)
	stream.line(t)
	reached := make(chan publication.FrameInfo, 1)
	var once sync.Once
	var fired atomic.Bool
	hook := frameHook(func(ctx context.Context, info publication.FrameInfo) {
		if info.Route != RouteWatch || info.Stream != staged.SubscriptionID || info.Sequence != 2 {
			return
		}
		first := false
		once.Do(func() { first = true })
		if !first {
			return
		}
		fired.Store(true)
		reached <- info
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
		}
	})
	f.staged.Store(&hook)
	defer f.staged.Store(nil)
	mark := f.recorder.Mark()
	f.create(writer, "staged for a client that leaves")
	info := waitInfo(t, reached)
	stream.close()
	waitFor(t, "the staged stream's end", func() bool { return len(ownerTrace(f.recorder.Events(), EventWatchEnd, staged.SubscriptionID)) != 0 })
	events := f.recorder.Since(mark)
	trace := frameTrace(events, staged.SubscriptionID, 2)
	if got := kinds(trace); strings.Join(got, ",") != "stage,admit_refused" || trace[1].Error != "cancelled" || trace[0].Digest != info.Digest {
		t.Fatalf("staged frame trace %+v; want stage then a cancelled admission refusal", trace)
	}
	if end := ownerTrace(events, EventWatchEnd, staged.SubscriptionID); len(end) != 1 || end[0].Error != "cancelled" || end[0].Sequence != 2 {
		t.Fatalf("staged stream end %+v; want one cancelled end at frame 2", end)
	}
	if !fired.Load() {
		t.Fatal("the staged frame hook never ran")
	}
	if stats := f.owner.Fence().Stats(); stats.OutstandingFrames != 0 {
		t.Fatalf("the cancelled frame kept its reservation: %+v", stats)
	}
}

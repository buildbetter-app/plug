package v1vertical_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/owner"
)

// vcSuite is the evidence suite of the integrated V1 cross-leaf cells
// (brief 80): $TEST_UNDECLARED_OUTPUTS_DIR/v1-vertical-cells/<engine>/.
// Suite v1-vertical belongs to TestHarness's recorder, and the v1host
// recorder keeps one recorder per suite and engine with flat evidence
// files, so the brief's v1-vertical/<engine>/<cell>/ layout is recorded
// here as one suite whose evidence lines carry the cell.
const vcSuite = "v1-vertical-cells"

// vcRoute is the public route of every full-host cell (cells.json route).
const vcRoute = "POST /rpc/v1 and POST /watch/v1 over loopback httptest into the v1compose Profile I owner host " +
	"(the owner's release fence; principalauthn issuers people_idp and build_issuer; floor registry process)"

// vcCell is one brief 80 cell: its id, whether it needs the gate.attest
// route, and its body.
type vcCell struct {
	id     string
	attest bool
	run    cellBody
}

// vcCells are the brief 80 public-wire cells, the V cells of matrix
// revision 2, all on the full Profile I host with the real attest adapters.
// V-AUDIT-static makes no public exchange and is TestVAuditStatic.
func vcCells() []vcCell {
	return []vcCell{
		{id: "V-ATTEST-decision", attest: true, run: vcRunAttestDecision},
		{id: "V-ATTEST-replay-cold", attest: true, run: vcRunAttestReplayCold},
		{id: "V-REFUSE-attest", attest: true, run: vcRunRefuseAttest},
		{id: "V-ATTEST-deploy", attest: true, run: vcRunAttestDeploy},
		{id: "V-ATTEST-veto", attest: true, run: vcRunAttestVeto},
		{id: "V-STOP-orderings-protected", attest: true, run: vcRunStopOrderingsProtected},
		{id: "V-REL-q4-q5-q6", attest: true, run: vcRunRelQ4Q5Q6},
	}
}

// TestVerticalCells runs the brief 80 cells on sqlite and then postgres,
// each on a fresh store location with its own full host. A cell that needs
// gate.attest stays NOT_RUN with vcAttestMissing until the attest adapters
// merge (vcAttestComposer); no cell can pass without a public exchange.
func TestVerticalCells(t *testing.T) {
	v1host.Engines(t, func(t *testing.T, e v1host.Engine) {
		cells := vcCells()
		ids := make([]string, 0, len(cells))
		for _, vc := range cells {
			ids = append(ids, vc.id)
		}
		rec := v1host.NewRecorder(t, vcSuite, e, ids...)
		for _, vc := range cells {
			switch {
			case vc.attest && vcAttestComposer == nil:
				rec.NotRun(vc.id, vcAttestMissing)
			case vc.run == nil:
				rec.NotRun(vc.id, "not executed: the cell body has not landed")
			default:
				rec.Cell(vc.id, vcRoute, func(t *testing.T, c *v1host.Cell) {
					vc.run(t, c, rec, e.Fresh(t))
				})
			}
		}
		for _, vc := range cells {
			status, reason, _ := rec.Status(vc.id)
			t.Logf("%s %s: %s %s", rec.Engine(), vc.id, status, reason)
		}
	})
}

// vcSHA256 is the lowercase hex SHA-256 of b.
func vcSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// vcTransient reports a retryable unavailability: an authn_unavailable
// (HTTP 503, refused at admission before any handler), an authz_unavailable
// (HTTP 200: the authorization chain could not decide in time, typically its
// evaluation budget on this loaded host; the code is a catch-all, so a
// persistent cause still fails after the bounded retries), or a busy (HTTP
// 503: on the owner host, the release fence refused to admit the response,
// for example its admission budget elapsed). A busy can follow a committed
// write: vcRetry's zero-write proof then fails the cell rather than retry.
// A busy whose details report an unknown commit outcome is never transient
// (the owner latches pending reconciliation).
func vcTransient(x v1host.Exchange) bool {
	if x.Error == nil || !x.Error.Data.Retryable {
		return false
	}
	if outcome, _ := x.Error.Data.Details["outcome"].(string); outcome == "unknown" {
		return false
	}
	return (x.HTTPStatus == http.StatusServiceUnavailable && (x.ErrorCode == "authn_unavailable" || x.ErrorCode == "busy")) ||
		(x.HTTPStatus == http.StatusOK && x.ErrorCode == "authz_unavailable")
}

// vcRetry runs one public call (attempt 1 under label, later attempts under
// label/retry-<n>) and retries a transient unavailability at most four
// times. Each transient attempt must leave the store digest unchanged; it
// is recorded as a note. Every other outcome is returned unchanged for
// exact assertion.
func vcRetry(t *testing.T, s session, label string, call func(step string) v1host.Exchange) v1host.Exchange {
	t.Helper()
	for attempt := 1; ; attempt++ {
		step := label
		if attempt > 1 {
			step = fmt.Sprintf("%s/retry-%d", label, attempt)
		}
		before := s.digest(t, step, "transient-before")
		x := call(step)
		if !vcTransient(x) || attempt == 5 {
			return x
		}
		v1host.RequireZeroWrite(t, step, before, s.digest(t, step, "transient-after"))
		s.c.Note("transient-unavailable", map[string]any{"step": step, "attempt": attempt, "code": x.ErrorCode, "httpStatus": x.HTTPStatus,
			"hint": x.Error.Data.Hint, "traceId": x.Error.Data.TraceID})
		time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
	}
}

// vcWindow is one released frame's trace window: the fence events of the
// frame from stage to write_end, in report order.
type vcWindow struct {
	Step       string              `json:"step"`
	Case       string              `json:"case"`
	Route      string              `json:"route"`
	Stream     string              `json:"stream"`
	Sequence   uint64              `json:"sequence"`
	Digest     string              `json:"digest"`
	WireSeq    int                 `json:"wireSeq,omitempty"`
	AdmitWait  int64               `json:"admitWaitNanos"`
	Order      []string            `json:"order"`
	StoreWrite int                 `json:"storeWrites"`
	FloorCalls int                 `json:"floorCalls"`
	Request    []string            `json:"requestStoreKinds,omitempty"`
	Events     []publication.Event `json:"events"`
}

// vcTraceWindowsFile is the trace window evidence of the suite.
const vcTraceWindowsFile = "trace-windows.jsonl"

// waitWriteEnd waits until the fence reports the write_end of the frame
// with route and digest after mark (a client can read a frame before the
// server records its write_end) and returns the trace since mark.
func (fx *vcFullHost) waitWriteEnd(t *testing.T, mark uint64, route, digest string) []publication.Event {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		events := fx.trace.Since(mark)
		for _, event := range events {
			if event.Source == publication.SourceFence && event.Kind == publication.EventWriteEnd && event.Route == route && event.Digest == digest {
				return events
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s write_end with digest %s after trace mark %d", route, digest, mark)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// releaseWindow finds the frame of route with digest after mark, requires
// stage, admit, write_begin and write_end in order with no store write and
// no floor call inside the window, records the window and returns it.
func (fx *vcFullHost) releaseWindow(t *testing.T, rec *v1host.Recorder, c *v1host.Cell, step, kind string, mark uint64, route, digest string, wireSeq int) vcWindow {
	t.Helper()
	fx.requireCountStore(t, step)
	events := fx.waitWriteEnd(t, mark, route, digest)
	w := vcWindow{Step: step, Case: kind, Route: route, Digest: digest, WireSeq: wireSeq}
	start, end := -1, -1
	for i, event := range events {
		if event.Source != publication.SourceFence || event.Route != route || event.Digest != digest {
			continue
		}
		switch event.Kind {
		case publication.EventStage:
			if start < 0 {
				start, w.Stream, w.Sequence = i, event.Stream, event.Sequence
			}
		case publication.EventWriteEnd:
			end = i
		}
	}
	if start < 0 || end < start {
		t.Fatalf("%s: the release window of %s frame %s was not found (stage %d, write_end %d)", step, route, digest, start, end)
	}
	w.Events = append([]publication.Event(nil), events[start:end+1]...)
	for _, event := range w.Events {
		switch {
		case event.Source == publication.SourceFence && event.Route == route && event.Stream == w.Stream && event.Sequence == w.Sequence:
			w.Order = append(w.Order, event.Kind)
			if event.Kind == publication.EventAdmit {
				w.AdmitWait = event.WaitNanos
			}
		case event.Source == publication.SourceStore && vcWriteKinds[event.Kind]:
			w.StoreWrite++
		case event.Source == publication.SourceFloor:
			w.FloorCalls++
		}
	}
	if route == owner.RouteRPC {
		for _, event := range events {
			if event.Source == publication.SourceStore && event.Stream == w.Stream {
				w.Request = append(w.Request, event.Kind)
			}
		}
	}
	rec.Append(vcTraceWindowsFile, map[string]any{"cell": c.ID(), "window": w})
	if !subsequenceOf(w.Order, publication.EventStage, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd) {
		t.Fatalf("%s: %s frame %s was not released through the owner fence: %s", step, route, digest, strings.Join(w.Order, ","))
	}
	if w.StoreWrite != 0 || w.FloorCalls != 0 {
		t.Fatalf("%s: the release window of %s frame %s holds %d store writes and %d floor calls", step, route, digest, w.StoreWrite, w.FloorCalls)
	}
	return w
}

// releasedExchange checks that the response of x (HTTP 200 with a body)
// was released through the owner fence: the stage digest is the SHA-256 of
// the exact response bytes.
func (fx *vcFullHost) releasedExchange(t *testing.T, rec *v1host.Recorder, c *v1host.Cell, step string, mark uint64, x v1host.Exchange) vcWindow {
	t.Helper()
	if x.HTTPStatus != http.StatusOK || len(x.Response) == 0 {
		t.Fatalf("%s: %s HTTP %d carries no dispatch result to release", step, x.Method, x.HTTPStatus)
	}
	return fx.releaseWindow(t, rec, c, step, x.Method, mark, owner.RouteRPC, vcSHA256(x.Response), x.Seq)
}

// releasedFrame checks that one watch frame (one NDJSON line; the fence
// digest covers the line with its newline) was released through the owner
// fence.
func (fx *vcFullHost) releasedFrame(t *testing.T, rec *v1host.Recorder, c *v1host.Cell, step string, mark uint64, frame v1host.WatchFrame) vcWindow {
	t.Helper()
	return fx.releaseWindow(t, rec, c, step, "watch-frame", mark, owner.RouteWatch, vcSHA256(append(append([]byte(nil), frame.Bytes...), '\n')), 0)
}

// requireCountStore fails a release-window or dispatch check on a fixture
// without the counting store: without it the trace holds no store events and
// "no store write" would hold for any behavior.
func (fx *vcFullHost) requireCountStore(t *testing.T, step string) {
	t.Helper()
	if !fx.opts.CountStore {
		t.Fatalf("%s: release-window checks need vcOptions.CountStore (the store instrument)", step)
	}
}

// requireReadOnly requires that the request stream of w made store calls
// and that they are reads only (read_open, checkpoint_load). An empty
// stream fails: the request's store calls must be attributed to prove it.
func requireReadOnly(t *testing.T, step string, w vcWindow) {
	t.Helper()
	if len(w.Request) == 0 {
		t.Fatalf("%s: the read request %s made no attributed store call, so its reads cannot be shown", step, w.Stream)
	}
	for _, kind := range w.Request {
		if vcWriteKinds[kind] {
			t.Fatalf("%s: the read request %s made a store write %q", step, w.Stream, kind)
		}
	}
}

// allReleased requires that every RPC request the owner dispatched after
// mark was released through the fence, and that the dispatches are exactly
// this cell's public exchanges with HTTP 200 and a body since wireFrom
// (wire.jsonl sequence).
func (fx *vcFullHost) allReleased(t *testing.T, rec *v1host.Recorder, c *v1host.Cell, step string, mark uint64, wireFrom int) int {
	t.Helper()
	return fx.allReleasedWindows(t, rec, c, step, mark, wireFrom, false)
}

// allReleasedWindows is allReleased that, with windows set, also records the
// release window of every dispatch (trace-windows.jsonl) and requires each
// to hold no store write and no floor call. Use it only in a cell whose
// requests run one at a time: a concurrent write would fall inside another
// request's window.
func (fx *vcFullHost) allReleasedWindows(t *testing.T, rec *v1host.Recorder, c *v1host.Cell, step string, mark uint64, wireFrom int, windows bool) int {
	t.Helper()
	fx.requireCountStore(t, step)
	events := fx.trace.Since(mark)
	var requests, methods []string
	for _, event := range events {
		if event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch && event.Route == owner.RouteRPC {
			requests, methods = append(requests, event.Stream), append(methods, event.Method)
		}
	}
	want := 0
	for _, l := range readJSONL[wireRecord](t, rec, v1host.WireFile) {
		if l.Cell == c.ID() && l.Seq > wireFrom && l.HTTPStatus == http.StatusOK && len(l.ResponseBytes) > 0 {
			want++
		}
	}
	if len(requests) != want || want == 0 {
		t.Fatalf("%s: %d owner dispatches after trace mark %d, want the %d dispatch results the cell received", step, len(requests), mark, want)
	}
	for i, request := range requests {
		var order []string
		for _, event := range events {
			if event.Source == publication.SourceFence && event.Route == owner.RouteRPC && event.Stream == request {
				order = append(order, event.Kind)
			}
		}
		if !subsequenceOf(order, publication.EventStage, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd) {
			t.Fatalf("%s: dispatch %d (%s) was not released through the owner fence: %s", step, i+1, methods[i], strings.Join(order, ","))
		}
		if windows {
			fx.dispatchWindow(t, rec, c, fmt.Sprintf("%s/%d", step, i+1), methods[i], events, request)
		}
	}
	c.Note("all-dispatches-released", map[string]any{"step": step, "dispatches": len(requests), "methods": methods, "windows": windows})
	return len(requests)
}

// dispatchWindow records the release window of one dispatched request (its
// rpc frame, stage to write_end) and requires no store write and no floor
// call inside it.
func (fx *vcFullHost) dispatchWindow(t *testing.T, rec *v1host.Recorder, c *v1host.Cell, step, method string, events []publication.Event, request string) {
	t.Helper()
	w := vcWindow{Step: step, Case: method, Route: owner.RouteRPC, Stream: request}
	start, end := -1, -1
	for i, event := range events {
		if event.Source != publication.SourceFence || event.Route != owner.RouteRPC || event.Stream != request {
			continue
		}
		switch event.Kind {
		case publication.EventStage:
			if start < 0 {
				start, w.Sequence, w.Digest = i, event.Sequence, event.Digest
			}
		case publication.EventWriteEnd:
			end = i
		}
	}
	if start < 0 || end < start {
		t.Fatalf("%s: no release window for dispatch %s (%s)", step, request, method)
	}
	w.Events = append([]publication.Event(nil), events[start:end+1]...)
	for _, event := range w.Events {
		switch {
		case event.Source == publication.SourceFence && event.Route == owner.RouteRPC && event.Stream == request:
			w.Order = append(w.Order, event.Kind)
			if event.Kind == publication.EventAdmit {
				w.AdmitWait = event.WaitNanos
			}
		case event.Source == publication.SourceStore && vcWriteKinds[event.Kind]:
			w.StoreWrite++
		case event.Source == publication.SourceFloor:
			w.FloorCalls++
		}
	}
	for _, event := range events {
		if event.Source == publication.SourceStore && event.Stream == request {
			w.Request = append(w.Request, event.Kind)
		}
	}
	rec.Append(vcTraceWindowsFile, map[string]any{"cell": c.ID(), "window": w})
	if w.StoreWrite != 0 || w.FloorCalls != 0 {
		t.Fatalf("%s: the release window of %s (%s) holds %d store writes and %d floor calls", step, request, method, w.StoreWrite, w.FloorCalls)
	}
}

// subsequenceOf reports whether want appears in got in order.
func subsequenceOf(got []string, want ...string) bool {
	i := 0
	for _, kind := range got {
		if i < len(want) && kind == want[i] {
			i++
		}
	}
	return i == len(want)
}

// wireSeqNow is the highest wire.jsonl sequence of the recorder so far.
func wireSeqNow(t *testing.T, rec *v1host.Recorder) int {
	t.Helper()
	last := 0
	for _, l := range readJSONL[wireRecord](t, rec, v1host.WireFile) {
		if l.Seq > last {
			last = l.Seq
		}
	}
	return last
}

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

// vcSend sends one public call under label. A transient time-limit refusal
// is resent by the host client itself, under the v1host rules
// (ClassifyTransient: classified, proven zero-write by a readback digest and
// the lease, and counted as transient-refusal notes in the cell's
// transient_refusals); the cells add no resend policy of their own, and an
// unknown commit outcome is never resent.
func vcSend(t *testing.T, s session, label string, call func(step string) v1host.Exchange) v1host.Exchange {
	t.Helper()
	return call(label)
}

// vcClientTransientKind is the notes.jsonl kind of a transient time-limit
// refusal on a client without the host's resend policy (vcClassified).
const vcClientTransientKind = "cell-client-transient-refusal"

// vcTransientCause is the recorded cause of such a refusal, as the host
// client records it: the wire carries no server-side cause.
const vcTransientCause = "unconfirmed: the wire carries no server-side cause (every authz_unavailable source answers the same shape); " +
	"an authorization or authentication time limit expiring on a loaded host is suspected"

// vcClassifiedNote is one vcClientTransientKind note: the host client's
// v1host.TransientNote fields, plus the client the attempt was sent on.
type vcClassifiedNote struct {
	v1host.TransientNote
	Client string `json:"client"`
}

// vcClassified applies the host client's transient rule (v1host
// transient.go) to a call on a client that has no resend policy (a cell's
// own connection, v1host.NewClient), with the same bounds and the same
// proofs. send performs one attempt under step; prev is nil for the first
// attempt and the refused exchange otherwise, so a later attempt resends
// prev's exact request bytes. An attempt answered with a refusal that
// v1host.ClassifyTransient marks retryable is followed by another only when a
// readback digest before and after it proves it changed nothing and the
// storage lease is still held, after the host client's backoff (50 ms times
// the refused attempt), and at most v1host.DefaultTransientAttempts attempts
// are sent in all. Every refusal with a transient code is a
// vcClientTransientKind note. A non-transient outcome, a refusal outside the
// transient shape, a refused attempt that changed the store or lost the
// lease, and the last allowed attempt are returned unchanged, so the
// caller's assertion fails with the code named. Use it only for reads and
// refusals; a write is never resent here.
func vcClassified(t *testing.T, s session, label, client string, send func(step string, prev *v1host.Exchange) v1host.Exchange) v1host.Exchange {
	t.Helper()
	var prev *v1host.Exchange
	for attempt := 1; ; attempt++ {
		step := label
		if attempt > 1 {
			step = fmt.Sprintf("%s/resend-%d", label, attempt)
		}
		phase := fmt.Sprintf("attempt-%d", attempt)
		before := s.digest(t, step, phase+"-before")
		x := send(step, prev)
		class := v1host.ClassifyTransient(x)
		if class.Code == "" {
			return x
		}
		n := vcClassifiedNote{Client: client, TransientNote: v1host.TransientNote{
			Step: step, Seq: x.Seq, Method: x.Method, Attempt: attempt, MaxAttempts: v1host.DefaultTransientAttempts,
			HTTPStatus: x.HTTPStatus, Code: x.ErrorCode, TraceID: x.TraceID, ElapsedMS: float64(x.Elapsed.Microseconds()) / 1000,
			Window:    fmt.Sprintf("%s <= elapsed < %s", v1host.TransientMinElapsed, v1host.TransientMaxElapsed),
			Transient: class.Retryable, Cause: vcTransientCause,
		}}
		if !class.Retryable {
			n.Decision = "not retried: " + class.Reason
			s.c.Note(vcClientTransientKind, n)
			return x
		}
		after := s.digest(t, step, phase+"-after")
		problems := v1host.ZeroWriteProblems(before, after)
		zero := len(problems) == 0
		lease := s.h.LeaseStatus()
		n.ZeroWrite, n.Lease = &zero, &lease
		n.Before = &v1host.DigestMark{Head: before.Head, Digest: before.Digest}
		n.After = &v1host.DigestMark{Head: after.Head, Digest: after.Digest}
		var stop []string
		if !zero {
			stop = append(stop, "the refused attempt changed the store: "+strings.Join(problems, "; "))
		}
		if lease.Lost {
			stop = append(stop, "the storage lease is lost, so a lease loss, not a time limit, may explain the refusal")
		}
		switch {
		case len(stop) != 0:
			n.Decision = "stopped: " + strings.Join(stop, "; ")
		case attempt >= v1host.DefaultTransientAttempts:
			n.Decision = fmt.Sprintf("exhausted: %d of %d attempts refused", attempt, v1host.DefaultTransientAttempts)
		default:
			n.Decision = v1host.TransientRetried
		}
		s.c.Note(vcClientTransientKind, n)
		if n.Decision != v1host.TransientRetried {
			return x
		}
		time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		refused := x
		prev = &refused
	}
}

// vcSendClassified sends call on client, a cell's own connection, under
// vcClassified: a refused attempt is resent as its exact request bytes on
// the same client with cred, the credential call sent.
func vcSendClassified(t *testing.T, s session, label string, client *v1host.Client, cred *v1host.Credential, call func(step string) v1host.Exchange) v1host.Exchange {
	t.Helper()
	return vcClassified(t, s, label, "the cell's own connection client", func(step string, prev *v1host.Exchange) v1host.Exchange {
		if prev == nil {
			return call(step)
		}
		return client.Resend(s.ctx, s.c, step, cred, *prev)
	})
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

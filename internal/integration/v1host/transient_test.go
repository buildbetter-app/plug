package v1host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
)

// Unit tests of the transient resend. The scripted stub and the injecting
// handler below answer synthetic time-limit refusals so the client's
// classification, proof and evidence can be exercised deterministically.
// They are harness tests, not acceptance cells: no cell ever runs against
// them.

// scriptedAnswer is one scripted answer of the transient stub. An empty code
// answers {"ok":true}.
type scriptedAnswer struct {
	delay     time.Duration
	status    int
	code      string
	retryable bool
	hint      string
}

func refusal(code string, delay time.Duration) scriptedAnswer {
	status := http.StatusOK
	if code == "authn_unavailable" {
		status = http.StatusServiceUnavailable
	}
	return scriptedAnswer{delay: delay, status: status, code: code, retryable: true}
}

// transientStub answers its script in order, then {"ok":true}.
type transientStub struct {
	*httptest.Server
	mu     sync.Mutex
	script []scriptedAnswer
	bodies [][]byte
	n      int
}

func newTransientStub(t *testing.T, script ...scriptedAnswer) *transientStub {
	t.Helper()
	s := &transientStub{script: script}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// refusalBody frames a refusal like internal/server/rpc errorResponse: an
// authn refusal has id null (it is answered before the request is admitted).
func refusalBody(id json.RawMessage, a scriptedAnswer, n int) []byte {
	if a.code == "authn_unavailable" {
		id = nil
	}
	data := map[string]any{"code": a.code, "retryable": a.retryable, "traceId": fmt.Sprintf("%032x", 0xa000+n)}
	if a.hint != "" {
		data["hint"] = a.hint
	}
	// The catalog's JSON-RPC codes and messages of the scripted codes.
	rpc := map[string]struct {
		code    int
		message string
	}{
		"authz_unavailable": {-32005, "authorization unavailable"},
		"authn_unavailable": {-32003, "authentication unavailable"},
		"forbidden":         {-32003, "forbidden"},
	}[a.code]
	e, _ := json.Marshal(map[string]any{"code": rpc.code, "message": rpc.message, "data": data})
	return stubResponse(id, "error", e, false)
}

func (s *transientStub) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies = append(s.bodies, body)
	s.n++
	n := s.n
	next := scriptedAnswer{status: http.StatusOK}
	if len(s.script) != 0 {
		next, s.script = s.script[0], s.script[1:]
	}
	s.mu.Unlock()
	var req struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal(body, &req)
	time.Sleep(next.delay)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(next.status)
	if next.code == "" {
		_, _ = w.Write(stubResponse(req.ID, "result", []byte(`{"ok":true}`), false))
		return
	}
	_, _ = w.Write(refusalBody(req.ID, next, n))
}

func (s *transientStub) requests() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.bodies...)
}

// fakeGuard answers digests in order (the last repeats) and a fixed lease.
type fakeGuard struct {
	mu      sync.Mutex
	digests []StoreDigest
	calls   int
	err     error
	lease   LeaseStatus
}

func (g *fakeGuard) refusalDigest(context.Context) (StoreDigest, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	if g.err != nil {
		return StoreDigest{}, g.err
	}
	i := min(g.calls, len(g.digests)) - 1
	return g.digests[i], nil
}

func (g *fakeGuard) refusalLease() LeaseStatus { return g.lease }

func unitDigest(head uint64, digest string) StoreDigest {
	return StoreDigest{
		Engine: EngineSQLite, StoreID: "unit-store", Incarnation: "unit-incarnation", Head: head, Changesets: int(head), Digest: digest,
		Tables: []TableDigest{{Name: "meta", Rows: 1, SHA256: digest}},
	}
}

// retryingClient is a stub client with a retry policy: the window
// [lo, hi), attempts sends and a 1 ms backoff unless given.
func retryingClient(t *testing.T, rec *Recorder, url string, attempts int, lo, hi time.Duration, g retryGuard, backoff func(int) time.Duration) *Client {
	t.Helper()
	c := mustClient(t, rec, url)
	if backoff == nil {
		backoff = func(int) time.Duration { return time.Millisecond }
	}
	c.retry = &retryPolicy{attempts: attempts, lo: lo, hi: hi, backoff: backoff, guard: g}
	return c
}

func noteLines(t *testing.T, rec *Recorder, cell string) []TransientNote {
	t.Helper()
	var out []TransientNote
	for _, l := range readJSONLines(t, filepath.Join(rec.Dir(), NotesFile)) {
		if l["kind"] != TransientNoteKind || l["cell"] != cell {
			continue
		}
		raw, err := json.Marshal(l["value"])
		if err != nil {
			t.Fatal(err)
		}
		var n TransientNote
		if err := json.Unmarshal(raw, &n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func TestClassifyTransient(t *testing.T) {
	refused := func(status int, code string, retryable bool, hint string, elapsed time.Duration) Exchange {
		return Exchange{HTTPStatus: status, ErrorCode: code, Elapsed: elapsed, Error: &wire.Error{Code: -32005, Message: "m", Data: wire.ErrorData{Code: code, Retryable: retryable, Hint: hint}}}
	}
	ms := time.Millisecond
	for _, c := range []struct {
		name      string
		x         Exchange
		code      string
		retryable bool
		reason    string
	}{
		{"result", Exchange{HTTPStatus: 200, Result: json.RawMessage(`{}`), Elapsed: 80 * ms}, "", false, ""},
		{"other refusal", refused(200, "forbidden", false, "", 80*ms), "", false, ""},
		{"busy", refused(200, "busy", true, "", 80*ms), "", false, ""},
		{"authz in window", refused(200, "authz_unavailable", true, "", 80*ms), "authz_unavailable", true, ""},
		{"authz at the lower bound", refused(200, "authz_unavailable", true, "", TransientMinElapsed), "authz_unavailable", true, ""},
		{"authn in window", refused(503, "authn_unavailable", true, "", 120*ms), "authn_unavailable", true, ""},
		{"authz too fast", refused(200, "authz_unavailable", true, "", 12*ms), "authz_unavailable", false, "sooner than the 50ms time limit"},
		{"authz at the upper bound", refused(200, "authz_unavailable", true, "", TransientMaxElapsed), "authz_unavailable", false, "a stall, not a budget expiry"},
		{"authz after 30 s", refused(200, "authz_unavailable", true, "", 30*time.Second), "authz_unavailable", false, "a stall"},
		{"authz with a hint", refused(200, "authz_unavailable", true, "facts", 80*ms), "authz_unavailable", false, "hint or details"},
		{"authz not retryable", refused(200, "authz_unavailable", false, "", 80*ms), "authz_unavailable", false, "not marked retryable"},
		{"authz on 503", refused(503, "authz_unavailable", true, "", 80*ms), "authz_unavailable", false, "HTTP status 503"},
		{"authn on 200", refused(200, "authn_unavailable", true, "", 80*ms), "authn_unavailable", false, "HTTP status 200"},
		{"transport failure", Exchange{TransportError: "closed", ErrorCode: "authz_unavailable"}, "", false, ""},
	} {
		got := ClassifyTransient(c.x)
		if got.Code != c.code || got.Retryable != c.retryable || !strings.Contains(got.Reason, c.reason) || (c.reason == "" && got.Reason != "") {
			t.Errorf("%s: %+v; want code %q retryable %t reason %q", c.name, got, c.code, c.retryable, c.reason)
		}
	}
	if !IsTransientCode("authz_unavailable") || !IsTransientCode("authn_unavailable") || IsTransientCode("busy") {
		t.Fatal("IsTransientCode")
	}
}

// TestTransientResend drives the resend loop against the scripted stub,
// one step per case, and checks the exchanges, wire.jsonl, notes.jsonl,
// digests.jsonl and cells.json.
func TestTransientResend(t *testing.T) {
	rec := newTestRecorder(t, "T1-transient")
	owner := mustCredential(t, "owner", user("v1-owner"), fakeToken(21))
	ctx := context.Background()
	ms := time.Millisecond
	zero := func() *fakeGuard { return &fakeGuard{digests: []StoreDigest{unitDigest(3, "d3")}} }
	keyed := Meta{Project: "unit", IdempotencyKey: Key("T1/write")}
	var resent Exchange
	var resentStub *transientStub
	passed := rec.Cell("T1-transient", "unit stub: POST /rpc/v1", func(t *testing.T, c *Cell) {
		c.Declare("resent", "exhausted", "store-changed", "lease-lost", "renew-error", "no-digest", "too-fast", "too-slow", "hinted",
			"authn", "disabled", "context-ends", "other-refusal")
		c.Step("resent", func(t *testing.T) {
			resentStub = newTransientStub(t, refusal("authz_unavailable", 25*ms), refusal("authz_unavailable", 25*ms))
			client := retryingClient(t, rec, resentStub.URL, 5, 20*ms, 2*time.Second, zero(), nil)
			resent = client.Call(ctx, c, "resent", owner, "stub.write", map[string]any{"title": "t"}, keyed)
			RequireOK(t, resent)
			if resent.Attempt != 3 || len(resent.Refused) != 2 || resent.Retry != "" || resent.Replayed {
				t.Fatalf("resent: %v", resent)
			}
			for i, r := range resent.Refused {
				if r.Attempt != i+1 || r.ErrorCode != "authz_unavailable" || r.TraceID == "" || len(r.Refused) != 0 || !bytes.Equal(r.Request, resent.Request) || r.Seq >= resent.Seq {
					t.Fatalf("refused attempt %d: %v", i+1, r)
				}
			}
			bodies := resentStub.requests()
			if len(bodies) != 3 || !bytes.Equal(bodies[0], resent.Request) || !bytes.Equal(bodies[1], bodies[0]) || !bytes.Equal(bodies[2], bodies[0]) {
				t.Fatalf("the stub saw %d requests; resends must be the exact bytes", len(bodies))
			}
		})
		c.Step("exhausted", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authz_unavailable", 25*ms), refusal("authz_unavailable", 25*ms), refusal("authz_unavailable", 25*ms))
			x := retryingClient(t, rec, stub.URL, 3, 20*ms, 2*time.Second, zero(), nil).Call(ctx, c, "exhausted", owner, "stub.write", nil, keyed)
			if x.Attempt != 3 || len(x.Refused) != 2 || x.Retry != "exhausted: 3 of 3 attempts refused" || len(stub.requests()) != 3 {
				t.Fatalf("exhausted: %v", x)
			}
			requireOneFatal(t, "RequireOK exhausted", capture(t, func(tb testing.TB) { RequireOK(tb, x) }),
				"error authz_unavailable (authorization unavailable), want a result", "retryable true", "traceId "+x.TraceID,
				"attempt 3 after 2 transient refusals", "transient retry exhausted: 3 of 3 attempts refused")
			requireOneFatal(t, "RequireErrorCode on a resent call", capture(t, func(tb testing.TB) { RequireErrorCode(tb, x, http.StatusOK, "authz_unavailable") }),
				"expects authz_unavailable but the client resent it (attempt 3)", "WithoutTransientRetry")
		})
		c.Step("store-changed", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authz_unavailable", 25*ms))
			g := &fakeGuard{digests: []StoreDigest{unitDigest(3, "d3"), unitDigest(4, "d4")}}
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, g, nil).Call(ctx, c, "store-changed", owner, "stub.write", nil, keyed)
			if x.Attempt != 1 || len(stub.requests()) != 1 || !strings.HasPrefix(x.Retry, "stopped: the refused attempt changed the store: head moved 3 -> 4") {
				t.Fatalf("store-changed: %v", x)
			}
		})
		c.Step("lease-lost", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authz_unavailable", 25*ms))
			g := zero()
			g.lease = LeaseStatus{Epoch: 2, Lost: true}
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, g, nil).Call(ctx, c, "lease-lost", owner, "stub.write", nil, keyed)
			if len(stub.requests()) != 1 || !strings.Contains(x.Retry, "stopped: the storage lease is lost") {
				t.Fatalf("lease-lost: %v", x)
			}
		})
		c.Step("renew-error", func(t *testing.T) {
			// A past renewal error with the lease held is recorded, not a stop.
			stub := newTransientStub(t, refusal("authz_unavailable", 25*ms))
			g := zero()
			g.lease = LeaseStatus{Epoch: 2, Renewals: 4, RenewError: "renew: deadline exceeded"}
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, g, nil).Call(ctx, c, "renew-error", owner, "stub.write", nil, keyed)
			RequireOK(t, x)
			if x.Attempt != 2 || len(stub.requests()) != 2 {
				t.Fatalf("renew-error: %v", x)
			}
		})
		c.Step("no-digest", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authz_unavailable", 25*ms))
			g := &fakeGuard{err: fmt.Errorf("readback unavailable")}
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, g, nil).Call(ctx, c, "no-digest", owner, "stub.write", nil, keyed)
			if len(stub.requests()) != 1 || !strings.Contains(x.Retry, "stopped: no readback digest before the attempt: readback unavailable") {
				t.Fatalf("no-digest: %v", x)
			}
		})
		c.Step("too-fast", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authz_unavailable", 0))
			x := retryingClient(t, rec, stub.URL, 5, 500*ms, 2*time.Second, zero(), nil).Call(ctx, c, "too-fast", owner, "stub.write", nil, keyed)
			if len(stub.requests()) != 1 || !strings.HasPrefix(x.Retry, "not retried: answered in ") || !strings.Contains(x.Retry, "sooner than the 500ms time limit") {
				t.Fatalf("too-fast: %v", x)
			}
		})
		c.Step("too-slow", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authz_unavailable", 60*ms))
			x := retryingClient(t, rec, stub.URL, 5, 1*ms, 30*ms, zero(), nil).Call(ctx, c, "too-slow", owner, "stub.write", nil, keyed)
			if len(stub.requests()) != 1 || !strings.Contains(x.Retry, "a stall, not a budget expiry") {
				t.Fatalf("too-slow: %v", x)
			}
		})
		c.Step("hinted", func(t *testing.T) {
			hinted := refusal("authz_unavailable", 25*ms)
			hinted.hint = "facts unavailable"
			stub := newTransientStub(t, hinted)
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, zero(), nil).Call(ctx, c, "hinted", owner, "stub.write", nil, keyed)
			if len(stub.requests()) != 1 || !strings.Contains(x.Retry, "hint or details") {
				t.Fatalf("hinted: %v", x)
			}
		})
		c.Step("authn", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authn_unavailable", 25*ms))
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, zero(), nil).Call(ctx, c, "authn", owner, "stub.write", nil, keyed)
			RequireOK(t, x)
			if x.Attempt != 2 || len(x.Refused) != 1 || x.Refused[0].HTTPStatus != http.StatusServiceUnavailable || x.Refused[0].ID != x.ID {
				t.Fatalf("authn: %v", x)
			}
		})
		c.Step("disabled", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authz_unavailable", 25*ms))
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, zero(), nil).Call(WithoutTransientRetry(ctx), c, "disabled", owner, "stub.write", nil, keyed)
			RequireErrorCode(t, x, http.StatusOK, "authz_unavailable")
			if x.Attempt != 1 || len(x.Refused) != 0 || x.Retry != "" || len(stub.requests()) != 1 {
				t.Fatalf("disabled: %v", x)
			}
		})
		c.Step("context-ends", func(t *testing.T) {
			stub := newTransientStub(t, refusal("authz_unavailable", 25*ms))
			short, cancel := context.WithTimeout(ctx, 150*ms)
			defer cancel()
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, zero(), func(int) time.Duration { return time.Minute }).
				Call(short, c, "context-ends", owner, "stub.write", nil, keyed)
			if len(stub.requests()) != 1 || x.Retry != "stopped: the call's context ended before the next attempt" {
				t.Fatalf("context-ends: %v", x)
			}
		})
		c.Step("other-refusal", func(t *testing.T) {
			stub := newTransientStub(t, scriptedAnswer{delay: 25 * ms, status: http.StatusOK, code: "forbidden"})
			x := retryingClient(t, rec, stub.URL, 5, 20*ms, 2*time.Second, zero(), nil).Call(ctx, c, "other-refusal", owner, "stub.write", nil, keyed)
			RequireErrorCode(t, x, http.StatusOK, "forbidden")
			if x.Attempt != 1 || x.Retry != "" || len(stub.requests()) != 1 {
				t.Fatalf("other-refusal: %v", x)
			}
		})
	})
	if !passed {
		t.Fatal("the transient cell did not pass")
	}

	// wire.jsonl: every send is a line; the resent call's three lines carry
	// the same request bytes, attempts 1-3 and the refusals' trace IDs.
	var steps []map[string]any
	for _, l := range readJSONLines(t, filepath.Join(rec.Dir(), WireFile)) {
		if l["step"] == "resent" {
			steps = append(steps, l)
		}
	}
	if len(steps) != 3 {
		t.Fatalf("wire.jsonl holds %d lines of the resent call, want 3", len(steps))
	}
	for i, l := range steps {
		if l["attempt"] != float64(i+1) || l["request_sha256"] != sha256Hex(resent.Request) || l["rpc_id"] != resent.ID {
			t.Fatalf("resent wire line %d: %v", i+1, l)
		}
		refusedLine := i < 2
		if (l["error_code"] == "authz_unavailable") != refusedLine || (l["trace_id"] != nil) != refusedLine {
			t.Fatalf("resent wire line %d: error %v trace %v", i+1, l["error_code"], l["trace_id"])
		}
	}

	// notes.jsonl: one entry per refusal with the client's decision; the
	// transient ones are counted, the unclassified ones are not.
	decisions := map[string][]string{}
	transient := 0
	for _, n := range noteLines(t, rec, "T1-transient") {
		decisions[n.Step] = append(decisions[n.Step], n.Decision)
		if n.Transient {
			transient++
			if n.Window == "" || n.Cause == "" || n.Lease == nil {
				t.Fatalf("transient note without window, cause or lease: %+v", n)
			}
		}
		if !strings.HasPrefix(n.Cause, "unconfirmed") {
			t.Fatalf("a note claims a cause: %+v", n)
		}
	}
	want := map[string][]string{
		"resent":        {TransientRetried, TransientRetried},
		"exhausted":     {TransientRetried, TransientRetried, "exhausted: 3 of 3 attempts refused"},
		"store-changed": {"stopped: the refused attempt changed the store: head moved 3 -> 4"},
		"too-fast":      nil, "too-slow": nil, "hinted": nil, "lease-lost": nil, "no-digest": nil,
		"authn":        {TransientRetried},
		"renew-error":  {TransientRetried},
		"context-ends": {"stopped: the call's context ended before the next attempt"},
	}
	for step, w := range want {
		got := decisions[step]
		if w == nil {
			if len(got) != 1 || !strings.HasPrefix(got[0], "not retried: ") && !strings.HasPrefix(got[0], "stopped: ") {
				t.Fatalf("%s decisions %v", step, got)
			}
			continue
		}
		if len(got) != len(w) || (step != "store-changed" && strings.Join(got, "|") != strings.Join(w, "|")) || !strings.HasPrefix(got[0], strings.SplitN(w[0], ";", 2)[0]) {
			t.Fatalf("%s decisions %v, want %v", step, got, w)
		}
	}
	if len(decisions["disabled"]) != 0 || len(decisions["other-refusal"]) != 0 {
		t.Fatalf("a call without a time-limit refusal or with resends disabled was noted: %v", decisions)
	}
	// Counted: resent 2, exhausted 3, store-changed 1, lease-lost 1,
	// renew-error 1, no-digest 1, authn 1, context-ends 1 (the refusals
	// outside the shape, too-fast, too-slow and hinted, are not).
	if transient != 11 {
		t.Fatalf("%d transient notes, want 11", transient)
	}

	// digests.jsonl: a proven refusal records its before and after digests.
	phases := map[string]int{}
	for _, l := range readJSONLines(t, filepath.Join(rec.Dir(), DigestsFile)) {
		if l["step"] == "resent" {
			phases[fmt.Sprint(l["phase"])]++
		}
	}
	if len(phases) != 4 || phases["attempt-1-before"] != 1 || phases["attempt-1-after"] != 1 || phases["attempt-2-before"] != 1 || phases["attempt-2-after"] != 1 {
		t.Fatalf("digests of the resent call: %v", phases)
	}

	// cells.json counts the transient refusals of the cell and its steps.
	var doc struct {
		Cells map[string]struct {
			Transients *int `json:"transient_refusals"`
			Steps      []struct {
				Name       string `json:"name"`
				Transients int    `json:"transient_refusals"`
			} `json:"steps"`
		} `json:"cells"`
	}
	data, err := readFileJSON(filepath.Join(rec.Dir(), CellsFile), &doc)
	if err != nil {
		t.Fatalf("%v: %s", err, data)
	}
	cell := doc.Cells["T1-transient"]
	if cell.Transients == nil || *cell.Transients != 11 {
		t.Fatalf("cells.json transient_refusals %v, want 11", cell.Transients)
	}
	perStep := map[string]int{}
	for _, s := range cell.Steps {
		perStep[s.Name] = s.Transients
	}
	if perStep["resent"] != 2 || perStep["exhausted"] != 3 || perStep["too-fast"] != 0 || perStep["disabled"] != 0 {
		t.Fatalf("per-step transient_refusals %v", perStep)
	}
}

func readFileJSON(path string, v any) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return data, json.Unmarshal(data, v)
}

// TestOutcomeNamesTheError checks that an unexpected refusal is named with
// its code, retryable flag and trace ID.
func TestOutcomeNamesTheError(t *testing.T) {
	x := Exchange{Method: "bead.create", Step: "create.gamma", HTTPStatus: 200, ErrorCode: "authz_unavailable", TraceID: "05dd2143c3a0560f17be0d5e09c368cd", Elapsed: 129600 * time.Microsecond, Attempt: 1,
		Error: &wire.Error{Code: -32005, Message: "authorization unavailable", Data: wire.ErrorData{Code: "authz_unavailable", Retryable: true, TraceID: "05dd2143c3a0560f17be0d5e09c368cd"}}}
	p := strings.Join(OutcomeProblems(x, http.StatusOK, ""), "; ")
	for _, want := range []string{"error authz_unavailable (authorization unavailable), want a result", "retryable true", "traceId 05dd2143c3a0560f17be0d5e09c368cd", "129.6ms"} {
		if !strings.Contains(p, want) {
			t.Fatalf("problems %q lack %q", p, want)
		}
	}
	p = strings.Join(OutcomeProblems(x, http.StatusOK, "forbidden"), "; ")
	if !strings.Contains(p, "error authz_unavailable, want forbidden; the error: authz_unavailable") {
		t.Fatalf("problems %q", p)
	}
	x.Attempt = 1
	if p := OutcomeProblems(x, http.StatusOK, "authz_unavailable"); len(p) != 0 {
		t.Fatalf("an expected refusal sent once: %v", p)
	}
}

// injector wraps a host handler. It answers the next refuse bead.create
// requests with a synthetic authz_unavailable after 60 ms, without passing
// them on. With lie set it passes a bead.create on and, when the host
// answered a result (it committed), still answers the synthetic refusal: a
// refusal that changed the store. A real refusal of the host (on a loaded
// host the stock composition itself may answer authz_unavailable) is passed
// through unchanged, and lied records the attempt (1-based, counting every
// bead.create it saw) whose commit it hid.
type injector struct {
	mu      sync.Mutex
	refuse  int
	lie     bool
	seen    [][]byte
	creates int
	lied    int
}

// syntheticTrace is the trace ID prefix of the injector's and the stub's
// synthetic refusals; a real trace ID is 32 random hex digits.
const syntheticTrace = "000000000000000000000000000"

func (in *injector) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &req)
		in.mu.Lock()
		in.seen = append(in.seen, body)
		if req.Method == "bead.create" {
			in.creates++
		}
		create, n := in.creates, len(in.seen)
		refuse := req.Method == "bead.create" && in.refuse > 0
		if refuse {
			in.refuse--
		}
		lie := req.Method == "bead.create" && in.lie
		in.mu.Unlock()
		if lie {
			real := httptest.NewRecorder()
			next.ServeHTTP(real, r)
			var answer struct {
				Result json.RawMessage `json:"result"`
			}
			if json.Unmarshal(real.Body.Bytes(), &answer) != nil || len(answer.Result) == 0 {
				// The host refused it itself: pass its answer through.
				for k, v := range real.Header() {
					w.Header()[k] = v
				}
				w.WriteHeader(real.Code)
				_, _ = w.Write(real.Body.Bytes())
				return
			}
			in.mu.Lock()
			in.lied = create
			in.mu.Unlock()
			refuse = true
		}
		if !refuse {
			next.ServeHTTP(w, r)
			return
		}
		time.Sleep(60 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(refusalBody(req.ID, refusal("authz_unavailable", 0), n))
	})
}

func (in *injector) set(refuse int, lie bool) {
	in.mu.Lock()
	in.refuse, in.lie, in.creates, in.lied = refuse, lie, 0, 0
	in.mu.Unlock()
}

func (in *injector) requests() [][]byte {
	in.mu.Lock()
	defer in.mu.Unlock()
	return append([][]byte(nil), in.seen...)
}

func (in *injector) liedAt() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.lied
}

// TestTransientResendOnSQLiteHost runs the host client's resend on a real
// SQLite host, with the injector in front of the stock handler: two
// injected refusals of a keyed bead.create are proven zero writes by real
// readback digests and the third send commits exactly once; a refusal that
// changed the store stops the resend; and a host with TransientAttempts 1
// sends once.
func TestTransientResendOnSQLiteHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "T2-host", "T3-single")
	in := &injector{}
	passed := rec.Cell("T2-host", "POST /rpc/v1 stock fixed host (loopback) behind a refusal injector", func(t *testing.T, c *Cell) {
		// The most sends a host allows: two are the injected refusals, and on
		// a loaded host (attempt 134, -race) the stock composition answered
		// three real transient refusals of its own after them.
		h := OpenHost(t, newSQLiteEngine(t), rec, c, HostConfig{WrapHandler: in.wrap, TransientAttempts: MaxTransientAttempts})
		worker := h.Credential(RoleWorker)
		create := func(label string) Exchange {
			return h.Client().Call(ctx, c, label, worker, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": label}},
				Meta{Project: h.Project(), IdempotencyKey: Key("T2/" + label), Return: "full"})
		}
		c.Declare("resend", "lie")
		c.Step("resend", func(t *testing.T) {
			in.set(2, false)
			before := h.Digest(t, "resend", "before")
			x := create("resend")
			RequireOK(t, x)
			RequireWrite(t, "resend", before, h.Digest(t, "resend", "after"), WriteDelta{Head: 1, Receipts: 1, Records: 1})
			// The two injected refusals come first. On a loaded host the stock
			// composition may add real transient refusals of its own; the
			// client resends those too, and the write stays exactly one.
			if x.Attempt < 3 || len(x.Refused) != x.Attempt-1 || x.Replayed {
				t.Fatalf("resend: %v", x)
			}
			for i, r := range x.Refused {
				if synthetic := strings.HasPrefix(r.TraceID, syntheticTrace); synthetic != (i < 2) || r.ErrorCode != "authz_unavailable" || !bytes.Equal(r.Request, x.Request) {
					t.Fatalf("resend refusal %d: %v (trace %s)", i+1, r, r.TraceID)
				}
			}
		})
		c.Step("lie", func(t *testing.T) {
			in.set(0, true)
			before := h.Digest(t, "lie", "before")
			x := create("lie")
			after := h.Digest(t, "lie", "after")
			RequireWrite(t, "lie", before, after, WriteDelta{Head: 1, Receipts: 1, Records: 1})
			// The client stops at the send whose refusal hid the commit; any
			// earlier send was a real transient refusal of the host, proven
			// a zero write.
			if lied := in.liedAt(); lied == 0 || x.Attempt != lied || !strings.HasPrefix(x.TraceID, syntheticTrace) ||
				!strings.HasPrefix(x.Retry, "stopped: the refused attempt changed the store: head moved") {
				t.Fatalf("lie: %v (the injector hid the commit of send %d)", x, lied)
			}
			for _, r := range x.Refused {
				if strings.HasPrefix(r.TraceID, syntheticTrace) || r.ErrorCode != "authz_unavailable" {
					t.Fatalf("lie: an earlier send is not a real transient refusal: %v", r)
				}
			}
			requireOneFatal(t, "RequireOK on a refusal that wrote", capture(t, func(tb testing.TB) { RequireOK(tb, x) }),
				"error authz_unavailable", "transient retry stopped: the refused attempt changed the store")
		})
	})
	if !passed {
		t.Fatal("the host transient cell did not pass")
	}
	// Every refusal before the last is a retried, proven zero write with
	// the lease held; the last is the refusal that wrote.
	notes := noteLines(t, rec, "T2-host")
	if len(notes) < 3 {
		t.Fatalf("host notes: %+v", notes)
	}
	last := notes[len(notes)-1]
	for _, n := range notes[:len(notes)-1] {
		if n.Decision != TransientRetried || n.ZeroWrite == nil || !*n.ZeroWrite || n.Before == nil || n.After == nil || *n.Before != *n.After || n.Lease == nil || n.Lease.Lost {
			t.Fatalf("a retried refusal is not a proven zero write with the lease held: %+v", n)
		}
	}
	if !strings.HasPrefix(last.Decision, "stopped: ") || last.Step != "lie" || last.ZeroWrite == nil || *last.ZeroWrite || last.After.Head != last.Before.Head+1 {
		t.Fatalf("the refusal that wrote: %+v", last)
	}

	single := rec.Cell("T3-single", "POST /rpc/v1 stock fixed host (loopback) behind a refusal injector", func(t *testing.T, c *Cell) {
		in2 := &injector{}
		h := OpenHost(t, newSQLiteEngine(t), rec, c, HostConfig{WrapHandler: in2.wrap, TransientAttempts: 1})
		c.Declare("once")
		c.Step("once", func(t *testing.T) {
			in2.set(1, false)
			x := h.Client().Call(ctx, c, "once", h.Credential(RoleWorker), "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "once"}},
				Meta{Project: h.Project(), IdempotencyKey: Key("T3/once")})
			RequireErrorCode(t, x, http.StatusOK, "authz_unavailable")
			if x.Attempt != 1 || x.Retry != "" || !strings.HasPrefix(x.TraceID, syntheticTrace) || len(in2.requests()) != 1 {
				t.Fatalf("once: %v", x)
			}
		})
	})
	if !single {
		t.Fatal("the single-send cell did not pass")
	}
	if notes := noteLines(t, rec, "T3-single"); len(notes) != 0 {
		t.Fatalf("a host that sends once noted %d refusals", len(notes))
	}
}

func TestNormalizeTransientAttempts(t *testing.T) {
	cfg, err := normalize(HostConfig{})
	if err != nil || cfg.TransientAttempts != DefaultTransientAttempts {
		t.Fatalf("default: %d %v", cfg.TransientAttempts, err)
	}
	if cfg, err := normalize(HostConfig{TransientAttempts: 1}); err != nil || cfg.TransientAttempts != 1 {
		t.Fatalf("one: %d %v", cfg.TransientAttempts, err)
	}
	for _, bad := range []int{-1, MaxTransientAttempts + 1} {
		if _, err := normalize(HostConfig{TransientAttempts: bad}); err == nil {
			t.Fatalf("TransientAttempts %d accepted", bad)
		}
	}
}

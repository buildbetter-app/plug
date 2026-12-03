package v1fence_test

import (
	"fmt"
	"math"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// TEST-ONLY classified resend of cell setup calls.
//
// Under heavy host load the stock composition answers some requests with a
// retryable refusal whose cause the wire does not carry: authz_unavailable
// (HTTP 200) when an authorization chain component or the Writer's authorize
// stage runs out of its fixed time limit, and authn_unavailable (HTTP 503)
// when the authentication provider runs out of authn.Admit's 50 ms limit. A
// cell's setup step (creating the beads a release case then reads, for
// example) is not the behaviour under test, so setupCall resends it under the
// same rules as the integration host client (internal/integration/v1host
// ClassifyTransient on the integration branch):
//
//   - only a complete exchange with authz_unavailable and HTTP 200, or
//     authn_unavailable and HTTP 503, error.data.retryable true, no hint, no
//     details, no result and no replay marker, answered within
//     [transientMinElapsed, transientMaxElapsed);
//   - only when the refused attempt provably changed nothing: the store head
//     and the engine write probe (SQLite data_version and file sizes,
//     PostgreSQL next transaction id) are the same before and after it;
//   - the exact request bytes again (same JSON-RPC id and idempotency key),
//     at most transientAttempts sends, 50 ms times the attempt between them;
//   - every refusal it sees is recorded (transientNote) and written with the
//     cell's evidence as transient-refusals.json; a refusal outside the shape,
//     a refused attempt that changed the store, and the last allowed attempt
//     are returned unchanged, so the cell's own check fails with the code.
//
// It never resends a cell's asserted requests: only callers that create
// setup state use it.
const (
	transientAttempts   = 6
	transientMinElapsed = 50 * time.Millisecond
	transientMaxElapsed = 5 * time.Second
	transientCause      = "unconfirmed: the wire carries no server-side cause; an authorization or authentication time limit expiring on a loaded host is suspected"
)

// transientCodes are the transient refusal codes and their HTTP status.
var transientCodes = map[string]int{"authz_unavailable": http.StatusOK, "authn_unavailable": http.StatusServiceUnavailable}

// transientNote records one refusal setupCall saw: what the client
// observed and what it did, never a server-side cause.
type transientNote struct {
	Step        string  `json:"step"`
	Method      string  `json:"method"`
	Attempt     int     `json:"attempt"`
	MaxAttempts int     `json:"max_attempts"`
	HTTPStatus  int     `json:"http_status"`
	Code        string  `json:"error_code"`
	TraceID     string  `json:"trace_id,omitempty"`
	ElapsedMS   float64 `json:"elapsed_ms"`
	Window      string  `json:"window"`
	Transient   bool    `json:"transient"`
	ZeroWrite   *bool   `json:"zero_write,omitempty"`
	HeadBefore  string  `json:"head_before,omitempty"`
	HeadAfter   string  `json:"head_after,omitempty"`
	EngineDiff  string  `json:"engine_diff,omitempty"`
	Decision    string  `json:"decision"`
	Cause       string  `json:"cause"`
}

// transientLogs holds each test's notes, keyed by its *testing.T, so the
// cell's evidence writes them at finish.
var transientLogs sync.Map

type transientLog struct {
	mu    sync.Mutex
	notes []transientNote
}

func transientLogFor(t *testing.T) *transientLog {
	log, _ := transientLogs.LoadOrStore(t, &transientLog{})
	return log.(*transientLog)
}

func (l *transientLog) add(note transientNote) {
	l.mu.Lock()
	l.notes = append(l.notes, note)
	l.mu.Unlock()
}

func (l *transientLog) all() []transientNote {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]transientNote(nil), l.notes...)
}

// classifyTransient classifies one setup exchange. code is "" when the
// exchange is not an authz_unavailable or authn_unavailable refusal.
func classifyTransient(call wireCall) (code string, retryable bool, reason string) {
	if call.Reply.Error == nil {
		return "", false, ""
	}
	code = string(call.Reply.Error.Data.Code)
	status, ok := transientCodes[code]
	if !ok {
		return "", false, ""
	}
	data := call.Reply.Error.Data
	elapsed := call.Finished.Sub(call.Started)
	switch {
	case call.Status != status:
		return code, false, fmt.Sprintf("HTTP status %d; %s is answered with %d", call.Status, code, status)
	case !data.Retryable:
		return code, false, "the refusal is not marked retryable"
	case data.Hint != "" || len(data.Details) != 0:
		return code, false, "the refusal carries a hint or details, so it names a cause other than a bare time limit"
	case len(call.Reply.Result) != 0 || call.Reply.Meta.Replayed:
		return code, false, "the response also carries a result or the replay marker"
	case elapsed < transientMinElapsed:
		return code, false, fmt.Sprintf("answered in %s, sooner than the %s time limit could expire", elapsed, transientMinElapsed)
	case elapsed >= transientMaxElapsed:
		return code, false, fmt.Sprintf("answered after %s, at or beyond %s: a stall, not a budget expiry", elapsed, transientMaxElapsed)
	}
	return code, true, ""
}

// writeMark is the zero-write proof of one refused attempt.
type writeMark struct {
	head   string
	engine engineSample
}

func (h *host) writeMark(t *testing.T) writeMark {
	t.Helper()
	return writeMark{head: h.meta().Head.String(), engine: h.probe.sample(t)}
}

// setupCall sends one setup request and resends its exact bytes after a
// transient refusal that provably changed nothing (see the rules above).
func setupCall(t *testing.T, h *host, c *conn, token, label, method string, params, meta map[string]any) wireCall {
	t.Helper()
	log := transientLogFor(t)
	before := h.writeMark(t)
	call := c.call(token, label, method, params, meta)
	for attempt := 1; ; attempt++ {
		code, retryable, reason := classifyTransient(call)
		if code == "" {
			return call
		}
		after := h.writeMark(t)
		note := transientNote{
			Step: label, Method: method, Attempt: attempt, MaxAttempts: transientAttempts, HTTPStatus: call.Status, Code: code,
			TraceID: call.Reply.Error.Data.TraceID, ElapsedMS: math.Round(float64(call.Finished.Sub(call.Started).Microseconds())) / 1000,
			Window:    fmt.Sprintf("%s <= elapsed < %s", transientMinElapsed, transientMaxElapsed),
			Transient: retryable, HeadBefore: before.head, HeadAfter: after.head, Cause: transientCause,
		}
		if !retryable {
			note.Decision = "not retried: " + reason
			log.add(note)
			return call
		}
		same, diff := h.probe.sameWrites(before.engine, after.engine)
		zero := same && before.head == after.head
		note.ZeroWrite, note.EngineDiff = &zero, diff
		switch {
		case !zero:
			note.Decision = "not retried: the refused attempt changed the store"
			log.add(note)
			return call
		case attempt >= transientAttempts:
			note.Decision = "not retried: attempt limit reached"
			log.add(note)
			return call
		}
		note.Decision = "retried"
		log.add(note)
		time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		before = h.writeMark(t)
		call = c.resend(token, label, call)
	}
}

// resend posts the exact request bytes of an earlier call again.
func (c *conn) resend(token, label string, prev wireCall) wireCall {
	c.t.Helper()
	return c.post(token, label, prev.Method, httpjson.Path, prev.raw)
}

// TestClassifyTransient pins the resend rules: only the bare retryable
// time-limit refusal shape inside the window is resent.
func TestClassifyTransient(t *testing.T) {
	start := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	refusal := func(status int, code string, elapsed time.Duration, edit func(*wireCall)) wireCall {
		var call wireCall
		call.Status, call.Started, call.Finished = status, start, start.Add(elapsed)
		call.Reply.Error = &struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    model.ErrorData `json:"data"`
		}{Code: -32005, Message: "authorization unavailable", Data: model.ErrorData{Code: model.ErrorCode(code), Retryable: true, TraceID: "trace"}}
		if edit != nil {
			edit(&call)
		}
		return call
	}
	for _, tc := range []struct {
		name      string
		call      wireCall
		code      string
		retryable bool
	}{
		{"authz in window", refusal(http.StatusOK, "authz_unavailable", 60*time.Millisecond, nil), "authz_unavailable", true},
		{"authn in window", refusal(http.StatusServiceUnavailable, "authn_unavailable", 60*time.Millisecond, nil), "authn_unavailable", true},
		{"authz with wrong status", refusal(http.StatusServiceUnavailable, "authz_unavailable", 60*time.Millisecond, nil), "authz_unavailable", false},
		{"not retryable", refusal(http.StatusOK, "authz_unavailable", 60*time.Millisecond, func(c *wireCall) { c.Reply.Error.Data.Retryable = false }), "authz_unavailable", false},
		{"with hint", refusal(http.StatusOK, "authz_unavailable", 60*time.Millisecond, func(c *wireCall) { c.Reply.Error.Data.Hint = "named cause" }), "authz_unavailable", false},
		{"with details", refusal(http.StatusOK, "authz_unavailable", 60*time.Millisecond, func(c *wireCall) { c.Reply.Error.Data.Details = map[string]any{"x": 1} }), "authz_unavailable", false},
		{"with result", refusal(http.StatusOK, "authz_unavailable", 60*time.Millisecond, func(c *wireCall) { c.Reply.Result = []byte(`{}`) }), "authz_unavailable", false},
		{"replayed", refusal(http.StatusOK, "authz_unavailable", 60*time.Millisecond, func(c *wireCall) { c.Reply.Meta.Replayed = true }), "authz_unavailable", false},
		{"too fast", refusal(http.StatusOK, "authz_unavailable", 49*time.Millisecond, nil), "authz_unavailable", false},
		{"at the stall bound", refusal(http.StatusOK, "authz_unavailable", transientMaxElapsed, nil), "authz_unavailable", false},
		{"other code", refusal(http.StatusOK, "busy", 60*time.Millisecond, nil), "", false},
	} {
		code, retryable, reason := classifyTransient(tc.call)
		if code != tc.code || retryable != tc.retryable {
			t.Errorf("%s: classifyTransient = %q %v (%s); want %q %v", tc.name, code, retryable, reason, tc.code, tc.retryable)
		}
		if tc.code != "" && !retryable && reason == "" {
			t.Errorf("%s: a refusal that is not resent must name its reason", tc.name)
		}
	}
	if code, _, _ := classifyTransient(wireCall{}); code != "" {
		t.Errorf("a success classified as %q", code)
	}
}

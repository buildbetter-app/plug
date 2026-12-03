package v1host

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"
)

// Transient time-limit refusals.
//
// Under heavy host load the stock composition answers some requests with a
// retryable refusal. Per-request diagnostics of instrumented builds (the V1
// owner's and the review's, 2026-12-03) traced every refusal they
// instrumented to a fixed time limit expiring before the request reached a
// decision:
//
//   - authz_unavailable, HTTP 200: an authorization chain component ran out
//     of its budget (internal/core/authz Chain.budget, 50 ms by default), or
//     the Writer's authorize stage ran out of its fixed 100 ms
//     (internal/core/pipeline Writer.authorize);
//   - authn_unavailable, HTTP 503: the authentication provider ran out of the
//     50 ms limit of authn.Authenticator.Admit, before any handler.
//
// The catalog marks both retryable. The wire carries no server-side cause:
// every authz_unavailable source answers the same closed shape (the message
// is replaced, no hint, no details), so a client cannot confirm one. The host
// client therefore classifies only what it observes (ClassifyTransient),
// proves each refused attempt changed nothing (a readback digest before and
// after it, and the storage lease not lost), resends the exact request
// bytes (same JSON-RPC id, same idempotency key) a bounded number of times,
// and records every attempt: each is its own wire.jsonl line, and each
// refusal it classified is a notes.jsonl entry of kind TransientNoteKind
// counted in the cell's transient_refusals. A refusal it does not classify
// as transient, a refused attempt that changed the store, and the last
// allowed attempt are returned unchanged, so the cell's own assertion fails
// with the code named. A call whose context carries WithoutTransientRetry is
// never retried.

const (
	// DefaultTransientAttempts is the attempt limit of one call on a host
	// client when HostConfig.TransientAttempts is zero: the first send and
	// five resends. Five sends were nearly used up on this host: a call was
	// answered after three consecutive real transient refusals (attempt 155,
	// PostgreSQL H2 claim-forbidden.outsider).
	DefaultTransientAttempts = 6
	// MaxTransientAttempts bounds HostConfig.TransientAttempts.
	MaxTransientAttempts = 10
	// TransientMinElapsed is the smallest time limit in the stock
	// composition (the authorization chain's per-component budget and the
	// authentication provider limit). A refusal answered sooner cannot be the
	// expiry of such a limit, so it is not retried.
	TransientMinElapsed = 50 * time.Millisecond
	// TransientMaxElapsed bounds the classified window from above, well
	// below the 30 s request deadline of the HTTP transport. A refusal that
	// took longer is a stall (for example one that ran to the request
	// deadline), not a budget expiry, and must surface rather than be
	// retried.
	TransientMaxElapsed = 5 * time.Second
	// TransientNoteKind is the notes.jsonl kind of a transient refusal
	// record (TransientNote).
	TransientNoteKind = "transient-refusal"
)

// transientCause is the recorded cause of every time-limit refusal: the
// client never sees the server-side cause.
const transientCause = "unconfirmed: the wire carries no server-side cause (every authz_unavailable source answers the same shape); " +
	"an authorization or authentication time limit expiring on a loaded host is suspected"

// Transient codes and their HTTP status.
var transientCodes = map[string]int{
	"authz_unavailable": http.StatusOK,
	"authn_unavailable": http.StatusServiceUnavailable,
}

// IsTransientCode reports whether code is a time-limit refusal code the host
// client may retry: authz_unavailable or authn_unavailable.
func IsTransientCode(code string) bool {
	_, ok := transientCodes[code]
	return ok
}

// TransientClass is the classification of one exchange against the
// transient time-limit refusal shape.
type TransientClass struct {
	// Code is the exchange's error.data.code when it is authz_unavailable or
	// authn_unavailable, and "" for any other outcome.
	Code string
	// Retryable reports a transient time-limit refusal the host client may
	// resend.
	Retryable bool
	// Reason explains why a refusal with Code is not Retryable.
	Reason string
}

// ClassifyTransient classifies x with the default window
// [TransientMinElapsed, TransientMaxElapsed). A refusal is Retryable when it
// is a complete exchange with:
//
//   - error.data.code authz_unavailable and HTTP 200, or authn_unavailable
//     and HTTP 503;
//   - error.data.retryable true, no hint and no details (a refusal with a
//     hint or details names a classified cause and is not a bare time-limit
//     expiry);
//   - no result member and no replay marker;
//   - an elapsed time inside the window.
//
// Retryable is what the client can observe, not a confirmed cause.
func ClassifyTransient(x Exchange) TransientClass {
	return classifyTransient(x, TransientMinElapsed, TransientMaxElapsed)
}

func classifyTransient(x Exchange, lo, hi time.Duration) TransientClass {
	if x.Error == nil || x.TransportError != "" || x.DecodeError != "" || !IsTransientCode(x.ErrorCode) {
		return TransientClass{}
	}
	c := TransientClass{Code: x.ErrorCode}
	d := x.Error.Data
	switch {
	case x.HTTPStatus != transientCodes[x.ErrorCode]:
		c.Reason = fmt.Sprintf("HTTP status %d; %s is answered with %d", x.HTTPStatus, x.ErrorCode, transientCodes[x.ErrorCode])
	case !d.Retryable:
		c.Reason = "the refusal is not marked retryable"
	case d.Hint != "" || len(d.Details) != 0:
		c.Reason = "the refusal carries a hint or details, so it names a cause other than a bare time limit"
	case len(x.Result) != 0 || x.Replayed:
		c.Reason = "the response also carries a result or the replay marker"
	case x.Elapsed < lo:
		c.Reason = fmt.Sprintf("answered in %s, sooner than the %s time limit could expire", x.Elapsed, lo)
	case x.Elapsed >= hi:
		c.Reason = fmt.Sprintf("answered after %s, at or beyond %s: a stall, not a budget expiry", x.Elapsed, hi)
	default:
		c.Retryable = true
	}
	return c
}

// noTransientRetry is the context key of WithoutTransientRetry.
type noTransientRetry struct{}

// WithoutTransientRetry returns a context whose calls the host client sends
// once, never retrying a transient refusal. Use it for a call that expects
// authz_unavailable or authn_unavailable; OutcomeProblems refuses such an
// expectation on an exchange the client retried.
func WithoutTransientRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, noTransientRetry{}, true)
}

func transientRetryDisabled(ctx context.Context) bool {
	off, _ := ctx.Value(noTransientRetry{}).(bool)
	return off
}

// retryGuard proves that a refused attempt changed nothing: a readback
// digest of the store through a separate read-only connection, and the
// storage lease. The host implements it.
type retryGuard interface {
	refusalDigest(ctx context.Context) (StoreDigest, error)
	refusalLease() LeaseStatus
}

// retryPolicy is a client's bounded resend of transient refusals.
type retryPolicy struct {
	attempts int
	lo, hi   time.Duration
	backoff  func(attempt int) time.Duration
	guard    retryGuard
}

// transientBackoff waits 50 ms times the number of the refused attempt.
func transientBackoff(attempt int) time.Duration {
	return time.Duration(attempt) * 50 * time.Millisecond
}

// DigestMark is the head and durable digest of one readback digest.
type DigestMark struct {
	Head   uint64 `json:"head"`
	Digest string `json:"digest"`
}

// TransientNote is the notes.jsonl record (kind TransientNoteKind) of one
// time-limit refusal the host client saw: what the client observed and what
// it did, never a server-side cause. Transient refusals (Transient true) are
// counted in the cell's and step's transient_refusals; a refusal outside the
// transient shape is recorded with Transient false and the reason it was not
// retried.
type TransientNote struct {
	Step        string       `json:"step"`
	Seq         int          `json:"seq"`
	Method      string       `json:"method"`
	Attempt     int          `json:"attempt"`
	MaxAttempts int          `json:"max_attempts"`
	HTTPStatus  int          `json:"http_status"`
	Code        string       `json:"error_code"`
	TraceID     string       `json:"trace_id,omitempty"`
	ElapsedMS   float64      `json:"elapsed_ms"`
	Window      string       `json:"window"`
	Transient   bool         `json:"transient"`
	ZeroWrite   *bool        `json:"zero_write,omitempty"`
	Before      *DigestMark  `json:"before,omitempty"`
	After       *DigestMark  `json:"after,omitempty"`
	Lease       *LeaseStatus `json:"lease,omitempty"`
	Decision    string       `json:"decision"`
	Cause       string       `json:"cause"`
}

// TransientRetried is the Decision of a refusal that the client resent.
const TransientRetried = "retried"

// elapsedMS is d in milliseconds, rounded to the microsecond.
func elapsedMS(d time.Duration) float64 { return math.Round(float64(d.Microseconds())) / 1000 }

func (p *retryPolicy) window() string { return fmt.Sprintf("%s <= elapsed < %s", p.lo, p.hi) }

// sendWithRetry sends raw, resending the exact bytes after each transient
// refusal that the guard proves changed nothing, up to p.attempts sends. It
// returns the last exchange with the earlier refusals in Refused.
func (c *Client) sendWithRetry(ctx context.Context, p *retryPolicy, cell *Cell, step string, cred *Credential, raw []byte) Exchange {
	var refused []Exchange
	for attempt := 1; ; attempt++ {
		before, beforeErr := p.guard.refusalDigest(ctx)
		x := c.sendOnce(ctx, cell, step, cred, raw, attempt)
		x.Refused = append([]Exchange(nil), refused...)
		class := classifyTransient(x, p.lo, p.hi)
		if class.Code == "" {
			return x
		}
		note := TransientNote{
			Step: step, Seq: x.Seq, Method: x.Method, Attempt: attempt, MaxAttempts: p.attempts,
			HTTPStatus: x.HTTPStatus, Code: x.ErrorCode, TraceID: x.TraceID, ElapsedMS: elapsedMS(x.Elapsed),
			Window: p.window(), Transient: class.Retryable, Cause: transientCause,
		}
		if !class.Retryable {
			note.Decision = "not retried: " + class.Reason
			x.Retry = note.Decision
			c.rec.recordTransient(cell, note)
			return x
		}
		// The refusal has the transient shape. Retry only if it provably
		// changed nothing and the lease that serves the store is held.
		var stop []string
		after, afterErr := p.guard.refusalDigest(ctx)
		switch {
		case beforeErr != nil:
			stop = append(stop, "no readback digest before the attempt: "+beforeErr.Error())
		case afterErr != nil:
			stop = append(stop, "no readback digest after the attempt: "+afterErr.Error())
		default:
			phase := fmt.Sprintf("attempt-%d", attempt)
			c.rec.RecordDigest(cell, step, phase+"-before", before)
			c.rec.RecordDigest(cell, step, phase+"-after", after)
			note.Before = &DigestMark{Head: before.Head, Digest: before.Digest}
			note.After = &DigestMark{Head: after.Head, Digest: after.Digest}
			problems := ZeroWriteProblems(before, after)
			zero := len(problems) == 0
			note.ZeroWrite = &zero
			if !zero {
				stop = append(stop, "the refused attempt changed the store: "+strings.Join(problems, "; "))
			}
		}
		// A lost lease, not a time limit, may explain the refusal. A past
		// renewal error with the lease still held does not, so it is only
		// recorded (LeaseStatus.RenewError).
		lease := p.guard.refusalLease()
		note.Lease = &lease
		if lease.Lost {
			stop = append(stop, "the storage lease is lost, so a lease loss, not a time limit, may explain the refusal")
		}
		wait := p.backoff(attempt)
		switch {
		case len(stop) != 0:
			note.Decision = "stopped: " + strings.Join(stop, "; ")
		case attempt >= p.attempts:
			note.Decision = fmt.Sprintf("exhausted: %d of %d attempts refused", attempt, p.attempts)
		default:
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				note.Decision = "stopped: the call's context ended before the next attempt"
			case <-timer.C:
				note.Decision = TransientRetried
			}
		}
		c.rec.recordTransient(cell, note)
		if note.Decision != TransientRetried {
			x.Retry = note.Decision
			return x
		}
		stripped := x
		stripped.Refused = nil
		refused = append(refused, stripped)
	}
}

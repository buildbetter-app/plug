package owner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// These tests hold one RPC request inside the transport's authentication
// admission of its bearer while the credential's watch session reaches its
// idle deadline (R-6) or ends for another cause, and check the answer of the
// watch open that follows the admission.

// admissionGate is a TEST-ONLY provider wrapper around the bare API-key
// ring. Armed for one bearer, it runs hold inside that bearer's next
// authentication admission, before the ring answers: the request's
// admission is in flight while hold runs. The authenticator's 50 ms
// admission budget bounds every hold. It never logs or retains a bearer
// beyond the armed comparison.
type admissionGate struct {
	inner authn.Provider

	mu     sync.Mutex
	target string
	hold   func()
}

func (g *admissionGate) arm(token string, hold func()) {
	g.mu.Lock()
	g.target, g.hold = token, hold
	g.mu.Unlock()
}

func (g *admissionGate) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	g.mu.Lock()
	var hold func()
	if g.target != "" && token == g.target {
		hold, g.target, g.hold = g.hold, "", nil
	}
	g.mu.Unlock()
	if hold != nil {
		hold()
	}
	return g.inner.Authenticate(ctx, token)
}

// gatedFixture is newLifetimeFixture over the bare ring wrapped by an
// admissionGate, with the watch session TTL ttl (zero: the default).
func gatedFixture(t *testing.T, ttl time.Duration) (*watchFixture, *admissionGate) {
	t.Helper()
	gate := &admissionGate{}
	f, _ := newLifetimeFixture(t, lifetimeOptions{sessionTTL: ttl, provider: func(ring *authnapikey.Provider) authn.Provider {
		gate.inner = ring
		return gate
	}})
	return f, gate
}

// liveSession returns the live watch session of key, or nil.
func liveSession(w *Watch, key publication.Key) *credentialSession {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	return w.sessions[key]
}

// admissionUnavailable reports the transport's typed refusal of an
// admission whose 50 ms budget ran out (a loaded host): nothing was
// dispatched.
func admissionUnavailable(reply rpcReply) bool {
	return reply.status == http.StatusServiceUnavailable && reply.Error != nil && reply.Error.Data.Code == "authn_unavailable"
}

// TestIdleDeadlineWaitsForAnAdmissionInFlight (R-6): an event.subscribe
// creates its credential's watch session and is held inside its own
// authentication admission until the session's idle deadline has passed;
// the session timer's callback then runs (TEST-ONLY: called at once, as the
// timer does at the deadline, so the test does not depend on when the timer
// goroutine is scheduled). The session must not end while the request holds
// it: the admission then refreshes the idle TTL and the watch opens. Before
// the fix the idle end cancelled the session under the admitted request and
// the open answered internal_error (retryable false).
func TestIdleDeadlineWaitsForAnAdmissionInFlight(t *testing.T) {
	const ttl = 25 * time.Millisecond
	f, gate := gatedFixture(t, ttl)
	params := map[string]any{"filter": map[string]any{}}
	for attempt := 1; ; attempt++ {
		reader := f.token(watchUser)
		key := publication.CredentialKey(reader)
		mark := f.recorder.Mark()
		var (
			heldMu         sync.Mutex
			held           bool
			pastIdle       bool
			liveAfterTimer bool
		)
		gate.arm(reader, func() {
			s := liveSession(f.watch, key)
			if s == nil {
				return
			}
			// Hold until the idle deadline the request's session was
			// created with has passed (at most the TTL), then run the
			// session timer's callback.
			f.watch.sessionMu.Lock()
			idle := s.idle
			f.watch.sessionMu.Unlock()
			time.Sleep(time.Until(idle) + time.Millisecond)
			s.expire()
			heldMu.Lock()
			held, pastIdle, liveAfterTimer = true, !time.Now().Before(idle), s.ctx.Err() == nil
			heldMu.Unlock()
		})
		reply := f.call(reader, "event.subscribe", params, "")
		if admissionUnavailable(reply) && attempt < 5 {
			// The held admission outlasted the authenticator's 50 ms budget
			// on a loaded host: nothing was dispatched. Retry with a fresh
			// credential and session.
			t.Logf("attempt %d: the held admission was refused as unavailable (load): HTTP %d %s", attempt, reply.status, reply.raw)
			continue
		}
		heldMu.Lock()
		gotHeld, gotPast, gotLive := held, pastIdle, liveAfterTimer
		heldMu.Unlock()
		if !gotHeld || !gotPast {
			t.Fatalf("the admission was not held across the idle deadline (held %v, past the deadline %v)", gotHeld, gotPast)
		}
		if !gotLive {
			t.Fatal("the session timer ended the session at its idle deadline while the request held it in admission")
		}
		var opened openedWatch
		if reply.status != http.StatusOK || reply.Error != nil || json.Unmarshal(reply.Result, &opened) != nil || opened.SubscriptionID == "" || opened.Cursor == "" {
			t.Fatalf("event.subscribe held in admission across the idle deadline: HTTP %d %s; want the opened watch", reply.status, reply.raw)
		}
		// The admitted request refreshed the idle TTL; the session ends as
		// idle only after it, once, with the watch it opened.
		waitFor(t, "the idle session's watch to close", func() bool { return f.watch.WatchCount(key) == 0 })
		if ends := sessionEnds(f.recorder.Events(), mark, key); len(ends) != 1 || ends[0].Error != "session_idle" {
			t.Fatalf("session ends %+v; want one session_idle end after the open", ends)
		}
		return
	}
}

// TestIdleEndOfAHeldSessionWaitsForTheLastRequest: while two RPC requests
// hold a credential's session past its idle deadline without a successful
// admission, the session lives; the first release leaves it, and the last
// release ends it as idle, once.
func TestIdleEndOfAHeldSessionWaitsForTheLastRequest(t *testing.T) {
	const ttl = 20 * time.Millisecond
	f, _ := newLifetimeFixture(t, lifetimeOptions{sessionTTL: ttl})
	reader := f.token(watchUser)
	key := publication.CredentialKey(reader)
	mark := f.recorder.Mark()
	first := f.owner.bearerCredential(key, reader)
	second := f.owner.bearerCredential(key, reader)
	s := first.session
	if s == nil || second.session != s {
		t.Fatal("the two requests do not hold the same live session")
	}
	time.Sleep(3 * ttl)
	s.expire()
	if s.ctx.Err() != nil {
		t.Fatal("the idle deadline ended a session that two requests hold")
	}
	first.release()
	if s.ctx.Err() != nil {
		t.Fatal("the idle deadline ended the session at the first of two releases")
	}
	second.release()
	if s.ctx.Err() == nil || s.err() != errSessionIdle {
		t.Fatalf("after the last release the session's end is %v; want session_idle", s.err())
	}
	if ends := sessionEnds(f.recorder.Events(), mark, key); len(ends) != 1 || ends[0].Error != "session_idle" {
		t.Fatalf("session ends %+v; want one session_idle end", ends)
	}
	if live := liveSession(f.watch, key); live != nil {
		t.Fatal("the ended session is still the credential's live session")
	}
}

// TestExpiryEndsAHeldSession: a reported expiry stays absolute; it ends the
// session at once even while an RPC request holds it. The request binds its
// bearer as serveRPC does, and a real re-admission through the owner's
// provider chain reports the ring key's expiry to the session.
func TestExpiryEndsAHeldSession(t *testing.T) {
	f, ring := newLifetimeFixture(t, lifetimeOptions{credentials: true})
	expires := time.Now().Add(time.Second)
	reader := ring.issue(t, watchUser, expires)
	key := publication.CredentialKey(reader)
	mark := f.recorder.Mark()
	held := f.owner.bearerCredential(key, reader)
	defer held.release()
	var notAfter time.Time
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		if notAfter, err = held.readmit(f.ctx); !errors.Is(err, authn.ErrUnavailable) {
			break
		}
		t.Logf("attempt %d: the re-admission was unavailable (load): %v", attempt, err)
	}
	if err != nil || !notAfter.Equal(expires) {
		t.Fatalf("re-admission = %v, %v; want the ring key's expiry %v", notAfter, err, expires)
	}
	waitFor(t, "the held session to end at the reported expiry", func() bool { return held.session.ctx.Err() != nil })
	if time.Now().Before(expires) {
		t.Fatalf("the session ended before the reported expiry %v", expires)
	}
	if ends := sessionEnds(f.recorder.Events(), mark, key); len(ends) != 1 || ends[0].Error != "token_expired" || ends[0].At.Before(expires) {
		t.Fatalf("session ends %+v; want one token_expired end at or after %v while the request held the session", ends, expires)
	}
}

// TestOpenOnAnEndedSessionIsTyped: the credential's session ends while an
// event.subscribe is in its authentication admission (TEST-ONLY: the owner's
// own session end, Watch.endSession, called at that point as a concurrent
// end elsewhere would); the open that follows answers the session's typed end
// reason, or a typed retryable busy for an untyped one, never internal_error,
// and opens no watch.
func TestOpenOnAnEndedSessionIsTyped(t *testing.T) {
	f, gate := gatedFixture(t, 0)
	params := map[string]any{"filter": map[string]any{}}
	for _, tc := range []struct {
		name      string
		cause     error
		code      model.ErrorCode
		retryable bool
	}{
		{name: "idle", cause: errSessionIdle, code: "busy", retryable: true},
		{name: "token expired", cause: authn.ErrTokenExpired, code: "token_expired"},
		{name: "unauthenticated", cause: authn.ErrUnauthenticated, code: "unauthenticated"},
	} {
		for attempt := 1; ; attempt++ {
			reader := f.token(watchUser)
			key := publication.CredentialKey(reader)
			var ended atomic.Bool
			gate.arm(reader, func() {
				if liveSession(f.watch, key) != nil {
					f.watch.endSession(key, tc.cause)
					ended.Store(true)
				}
			})
			reply := f.call(reader, "event.subscribe", params, "")
			if admissionUnavailable(reply) && attempt < 5 {
				t.Logf("%s: attempt %d: the admission was refused as unavailable (load): HTTP %d %s", tc.name, attempt, reply.status, reply.raw)
				continue
			}
			if !ended.Load() {
				t.Fatalf("%s: the session was not ended inside the admission", tc.name)
			}
			if reply.status != http.StatusOK || reply.Error == nil || len(reply.Result) != 0 || reply.Error.Data.Code != tc.code || reply.Error.Data.Retryable != tc.retryable {
				t.Fatalf("%s: event.subscribe on an ended session: HTTP %d %s; want %s (retryable %v)", tc.name, reply.status, reply.raw, tc.code, tc.retryable)
			}
			if count := f.watch.WatchCount(key); count != 0 {
				t.Fatalf("%s: %d watches opened on an ended session", tc.name, count)
			}
			break
		}
	}
}

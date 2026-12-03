package owner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// Credential lifetime of the owner's watch sessions and released frames.
//
// Every watch is opened under the trusted session of one bearer credential
// (its stop key). The session's context is the lifetime of every watch the
// credential opens over RPC, attached to a stream or not, halted or not, so
// ending the session closes them all. A session ends at the earliest of:
//   - the credential's expiry, when its provider reports one
//     (authn.Credential.ExpiresAt; reason "token_expired"). The expiry is
//     absolute: nothing defers it;
//   - WatchConfig.SessionTTL without an admission of the credential, whether
//     or not an expiry is reported (reason "session_idle"). While an RPC
//     request holds the session its admission is in flight, so the idle end
//     waits for it: the request's admission refreshes the idle TTL or ends
//     the session definitively, and the last such request's release ends a
//     session whose idle deadline passed without an admission. A stream's
//     hold defers nothing: an attached stream with no admission for the TTL
//     ends as idle;
//   - the first definitive refusal of an admission of the credential:
//     expired, revoked or unknown at its provider, or stopped. That covers a
//     re-admission (readmit), the transport's own authentication admission
//     of a request presenting the credential (transportRefused) and a
//     refused stream attach (serveWatch);
//   - a stop of the credential's key, once its deny is installed
//     (Owner.Stop; reason "stopped");
//   - the watch transport's close.
//
// Every release re-admits the request's own bearer through the provider
// chain and the stop guards immediately before its frame is staged, and binds
// the frame to the credential's reported expiry (publication.Frame.NotAfter),
// so no frame is admitted or written at or after it.

// DefaultSessionTTL bounds the watch session of a credential whose provider
// reports no expiry. It equals the stock collaboration session idle TTL that
// bounded watch streams before the owner.
const DefaultSessionTTL = 5 * time.Minute

// Owner trace kinds of the credential lifetime.
const (
	// EventSessionEnd reports the end of a credential's watch session: Keys
	// names the credential key and Error the reason ("token_expired",
	// "session_idle", "unauthenticated", "stopped"). Every watch opened under
	// the session closes, attached or not.
	EventSessionEnd = "watch_session_end"
	// EventCredentialRefused reports a frame that was never staged because
	// the re-admission of its request's bearer failed: Route, Connection,
	// Stream and Sequence name the frame, Keys its credential key and Error
	// the reason.
	EventCredentialRefused = "credential_refused"
)

var (
	// errSessionIdle ends a session whose idle TTL passed without an
	// admission of its credential.
	errSessionIdle = errors.New("owner: the watch session ended after its idle TTL")
	// errSessionReleased discards a session that no request and no watch uses.
	errSessionReleased = errors.New("owner: the watch session was released unused")
)

// credentialSession is the trusted watch session lifetime of one credential
// key. It never holds the bearer.
type credentialSession struct {
	w      *Watch
	key    publication.Key
	ctx    context.Context
	cancel context.CancelCauseFunc

	// Guarded by w.sessionMu.
	timer *time.Timer
	// expires is the credential's reported expiry; zero while none was
	// reported. Once known, the session ends at the earlier of it and idle.
	expires time.Time
	// idle is the idle deadline: SessionTTL after the latest admission.
	idle time.Time
	// refs counts the requests and streams holding the session, and requests
	// the RPC requests among them; gen counts acquisitions, so a release
	// never discards a session acquired since.
	refs     int
	requests int
	gen      uint64
	ended    bool
}

// session returns the live session of key, held for one stream until
// release(false). A new session ends after the idle TTL unless an admission
// of the credential refreshes it or reports the credential's expiry.
func (w *Watch) session(key publication.Key) *credentialSession { return w.hold(key, false) }

// requestSession returns the live session of key, held for one RPC request
// until release(true). While an RPC request holds the session, its idle
// deadline does not end it (expire): the request's own admission refreshes
// the idle TTL or ends the session, and the last request's release ends a
// session whose idle deadline passed meanwhile. The reported expiry still
// ends it at once.
func (w *Watch) requestSession(key publication.Key) *credentialSession { return w.hold(key, true) }

func (w *Watch) hold(key publication.Key, request bool) *credentialSession {
	now := time.Now()
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if w.sessions == nil {
		w.sessions = map[publication.Key]*credentialSession{}
	}
	s := w.sessions[key]
	if s == nil {
		ctx, cancel := context.WithCancelCause(w.lifetime)
		s = &credentialSession{w: w, key: key, ctx: ctx, cancel: cancel, idle: now.Add(w.config.SessionTTL)}
		w.sessions[key] = s
		s.armLocked(now)
	}
	s.refs++
	if request {
		s.requests++
	}
	s.gen++
	return s
}

// endCredentialSession ends the watch session of key, if any, with cause,
// closing every watch the credential opened.
func (o *Owner) endCredentialSession(key publication.Key, cause error) {
	if w := o.watchTransport(); w != nil {
		w.endSession(key, cause)
	}
}

// transportRefused ends the watch session of the request's own bearer when
// the transport's authentication admission definitively refused it: the
// composition answered the request with that admission's HTTP 401 (the
// credential is unknown, revoked or expired at its provider, or its key is
// stopped). The refusal's typed code names the reason (token_expired or
// unauthenticated), and a denied key is reported as stopped. Any other
// answer, including the 503 of an unavailable provider, ends nothing.
func (o *Owner) transportRefused(ctx context.Context, status int, body []byte) {
	credential := bearerCredentialFrom(ctx)
	if status != http.StatusUnauthorized || credential == nil {
		return
	}
	cause := error(authn.ErrUnauthenticated)
	var refusal struct {
		Error struct {
			Data struct {
				Code string `json:"code"`
			} `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &refusal) == nil && refusal.Error.Data.Code == string(authn.ErrTokenExpired) {
		cause = authn.ErrTokenExpired
	}
	if record, stopped := o.fence.Denied(credential.key); stopped {
		cause = &publication.StoppedError{Record: record}
	}
	// The credential's live session, whichever request or stream acquired it.
	o.endCredentialSession(credential.key, cause)
}

// endSession ends the live session of key, if any, with cause.
func (w *Watch) endSession(key publication.Key, cause error) {
	w.sessionMu.Lock()
	s := w.sessions[key]
	w.sessionMu.Unlock()
	if s != nil {
		s.end(cause)
	}
}

// closeSessions stops every session timer and forgets the sessions; Close
// then cancels their contexts with the transport lifetime.
func (w *Watch) closeSessions() {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	for _, s := range w.sessions {
		s.endLocked()
	}
}

// deadlineLocked returns the session's next deadline at now and whether it
// has one: the earlier of the idle deadline and the reported expiry, so a
// reported expiry never lets a credential's session outlive its idle TTL.
// An idle deadline that has passed while an RPC request holds the session
// is left to that request's release (release), so then only the reported
// expiry, which is absolute, remains.
func (s *credentialSession) deadlineLocked(now time.Time) (time.Time, bool) {
	idleCounts := s.requests == 0 || now.Before(s.idle)
	switch {
	case !s.expires.IsZero() && (!idleCounts || s.expires.Before(s.idle)):
		return s.expires, true
	case idleCounts:
		return s.idle, true
	default:
		return time.Time{}, false
	}
}

// armLocked arms the session timer at its next deadline, or stops it when
// there is none.
func (s *credentialSession) armLocked(now time.Time) {
	deadline, ok := s.deadlineLocked(now)
	if !ok {
		if s.timer != nil {
			s.timer.Stop()
		}
		return
	}
	wait := deadline.Sub(now)
	if s.timer == nil {
		s.timer = time.AfterFunc(wait, s.expire)
		return
	}
	s.timer.Reset(wait)
}

// endCauseLocked returns why the session ends at now, or nil while it
// lives: at or after the reported expiry (token_expired) always, and at or
// after the idle deadline (session_idle) only while no RPC request holds it.
func (s *credentialSession) endCauseLocked(now time.Time) error {
	if !s.expires.IsZero() && !now.Before(s.expires) {
		return authn.ErrTokenExpired
	}
	if s.requests == 0 && !now.Before(s.idle) {
		return errSessionIdle
	}
	return nil
}

// expire ends the session at its deadline (equality included): with the
// reason token_expired when the reported expiry was reached, otherwise
// session_idle. A timer that fires before a deadline that moved, or at an
// idle deadline while an RPC request holds the session, re-arms instead.
func (s *credentialSession) expire() {
	now := time.Now()
	s.w.sessionMu.Lock()
	if s.ended {
		s.w.sessionMu.Unlock()
		return
	}
	cause := s.endCauseLocked(now)
	if cause == nil {
		s.armLocked(now)
		s.w.sessionMu.Unlock()
		return
	}
	s.endLocked()
	s.w.sessionMu.Unlock()
	s.finish(cause)
}

// endLocked marks the session ended and forgets it. It reports whether this
// call ended it.
func (s *credentialSession) endLocked() bool {
	if s.ended {
		return false
	}
	s.ended = true
	if s.timer != nil {
		s.timer.Stop()
	}
	if s.w.sessions[s.key] == s {
		delete(s.w.sessions, s.key)
	}
	return true
}

// end ends the session with cause, closing every watch opened under it.
func (s *credentialSession) end(cause error) {
	s.w.sessionMu.Lock()
	first := s.endLocked()
	s.w.sessionMu.Unlock()
	if first {
		s.finish(cause)
	}
}

// finish cancels the session context outside the session lock and traces
// the end.
func (s *credentialSession) finish(cause error) {
	s.cancel(cause)
	if o := s.w.owner.Load(); o != nil {
		o.trace(publication.Event{Kind: EventSessionEnd, Keys: []publication.Key{s.key}, Error: endReason(cause)})
	}
}

// admitted records a successful admission of the session's credential: it
// refreshes the idle TTL and adopts a reported expiry, which then bounds the
// session together with the idle TTL.
func (s *credentialSession) admitted(expires time.Time) {
	now := time.Now()
	s.w.sessionMu.Lock()
	defer s.w.sessionMu.Unlock()
	if s.ended {
		return
	}
	s.idle = now.Add(s.w.config.SessionTTL)
	if !expires.IsZero() {
		s.expires = expires
	}
	s.armLocked(now)
}

// err returns why the session ended, or nil while it lives. A session that
// ended because the transport closed reports the owner as not serving.
func (s *credentialSession) err() error {
	if s.ctx.Err() == nil {
		return nil
	}
	cause := context.Cause(s.ctx)
	if errors.Is(cause, context.Canceled) {
		return publication.ErrNotServing
	}
	return cause
}

// release ends one stream's or, with request, one RPC request's hold. The
// last RPC request to release a session whose idle deadline passed while
// requests held it, without an admission refreshing it since, ends the
// session as idle (session_idle), closing every watch opened under it. The
// last holder of a session that no watch uses discards it, so a request that
// opened no watch leaves no session behind. A session with open watches
// lives until it ends.
func (s *credentialSession) release(request bool) {
	w := s.w
	now := time.Now()
	w.sessionMu.Lock()
	s.refs--
	if request {
		s.requests--
	}
	if s.ended {
		w.sessionMu.Unlock()
		return
	}
	if request && s.requests == 0 {
		if cause := s.endCauseLocked(now); cause != nil {
			s.endLocked()
			w.sessionMu.Unlock()
			s.finish(cause)
			return
		}
		// The idle deadline the request deferred is the timer's again.
		s.armLocked(now)
	}
	if s.refs > 0 {
		w.sessionMu.Unlock()
		return
	}
	gen := s.gen
	w.sessionMu.Unlock()
	if w.WatchCount(s.key) != 0 {
		return
	}
	w.sessionMu.Lock()
	drop := s.refs == 0 && s.gen == gen && s.endLocked()
	w.sessionMu.Unlock()
	if drop {
		s.cancel(errSessionReleased)
	}
}

// bearerCredential is the presented bearer of one request or stream, bound
// to its credential's watch session. It re-admits the bearer through the
// owner's provider chain and stop guards (Watch.admission), the same chain as
// the composition's transport admission. It holds the bearer only for the
// request that presented it and never logs, traces or returns it.
type bearerCredential struct {
	o         *Owner
	key       publication.Key
	token     string
	admission *authn.Authenticator
	// session is the credential's watch session; nil without a transport.
	session *credentialSession
	// request reports an RPC request's hold of the session (requestSession);
	// false for a stream's hold (Watch.session).
	request bool

	mu sync.Mutex
	// principal is the canonical encoding of the principal the bearer was
	// first admitted as; a re-admission as another principal is refused.
	principal []byte
}

type bearerCredentialKey struct{}

// bearerCredential binds the bearer of one RPC request to its credential's
// watch session, held for the request (requestSession), so the session's idle
// deadline cannot end it while the request's admission is in flight. The
// caller must release it.
func (o *Owner) bearerCredential(key publication.Key, token string) *bearerCredential {
	c := &bearerCredential{o: o, key: key, token: token, request: true}
	if w := o.watchTransport(); w != nil {
		w.mu.Lock()
		c.admission = w.admission
		w.mu.Unlock()
		c.session = w.requestSession(key)
	}
	return c
}

func withBearerCredential(ctx context.Context, c *bearerCredential) context.Context {
	return context.WithValue(ctx, bearerCredentialKey{}, c)
}

func bearerCredentialFrom(ctx context.Context) *bearerCredential {
	c, _ := ctx.Value(bearerCredentialKey{}).(*bearerCredential)
	return c
}

func (c *bearerCredential) release() {
	if c != nil && c.session != nil {
		c.session.release(c.request)
	}
}

// admitted records an admission of the bearer as principal with credential
// (nil when the provider reports none): the first principal is kept, and the
// session adopts the credential's expiry and refreshes its idle TTL.
func (c *bearerCredential) admitted(principal model.PrincipalRef, credential *authn.Credential) {
	if encoded, err := json.Marshal(principal); err == nil {
		c.mu.Lock()
		if c.principal == nil {
			c.principal = encoded
		}
		c.mu.Unlock()
	}
	if c.session != nil {
		c.session.admitted(credentialExpiry(credential))
	}
}

func (c *bearerCredential) samePrincipal(principal model.PrincipalRef) bool {
	encoded, err := json.Marshal(principal)
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.principal == nil || bytes.Equal(c.principal, encoded)
}

func credentialExpiry(credential *authn.Credential) time.Time {
	if credential == nil {
		return time.Time{}
	}
	return credential.ExpiresAt
}

// readmitAttempts bounds the admissions of one re-admission while the
// provider chain answers unavailable (for example when its 50 ms admission
// budget runs out on a loaded host). A definitive refusal is never retried,
// and no frame is released without a successful admission.
const readmitAttempts = 3

// readmit re-admits the bearer and returns the end of its frames' authority:
// the credential's reported expiry, or zero when none is reported. A refusal
// of a stopped key is the stop; an expired credential, a revoked or unknown
// bearer, another principal or a stop is definitive and ends the credential's
// watch session, so its unattached watches close too. A credential whose
// reported expiry is not after the clock is refused as expired. An
// unavailable provider is asked again, readmitAttempts times in all, before
// the frame is refused as authn_unavailable (the session lives on).
func (c *bearerCredential) readmit(ctx context.Context) (time.Time, error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		// The caller is gone: it receives nothing.
		return time.Time{}, publication.ErrCancelled
	}
	if c.admission == nil {
		// Unreachable for an owner that New built: its watch transport
		// always mounts with the admission chain. Fail closed.
		return time.Time{}, authn.ErrUnavailable
	}
	var identity authn.Identity
	var err error
	for attempt := 0; attempt < readmitAttempts; attempt++ {
		identity, err = c.admission.Admit(ctx, c.token)
		if !errors.Is(err, authn.ErrUnavailable) || ctx.Err() != nil {
			break
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return time.Time{}, publication.ErrCancelled
	}
	if err == nil && !c.samePrincipal(identity.Principal()) {
		err = authn.ErrUnauthenticated
	}
	var expires time.Time
	if err == nil {
		if credential, ok := identity.Credential(); ok {
			expires = credential.ExpiresAt
		}
		if !expires.IsZero() && !c.o.clock().Before(expires) {
			err = authn.ErrTokenExpired
		}
	}
	if err != nil {
		if record, stopped := c.o.fence.Denied(c.key); stopped {
			err = &publication.StoppedError{Record: record}
		}
		if definitive(err) && c.session != nil {
			c.session.end(err)
		}
		return time.Time{}, err
	}
	if c.session != nil {
		c.session.admitted(expires)
	}
	return expires, nil
}

// definitive reports whether a refused admission proves the credential
// unusable (as opposed to a provider that is unavailable).
func definitive(err error) bool {
	return errors.Is(err, authn.ErrTokenExpired) || errors.Is(err, authn.ErrUnauthenticated) || errors.Is(err, publication.ErrStopped)
}

// observeAdmission is called by the owner's stop guards after the provider
// chain admitted token's key as principal: when the request bound its bearer
// for the same key (bearerCredential), the bearer records the admission, so
// its watch session learns the credential's reported expiry at the request's
// transport admission, before dispatch opens any watch.
func observeAdmission(ctx context.Context, key publication.Key, principal model.PrincipalRef, credential *authn.Credential) {
	if c := bearerCredentialFrom(ctx); c != nil && c.key == key {
		c.admitted(principal, credential)
	}
}

// clock reads the fence's frame-lifetime clock.
func (o *Owner) clock() time.Time { return o.fence.Config().Clock() }

func containsKey(keys []publication.Key, key publication.Key) bool {
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

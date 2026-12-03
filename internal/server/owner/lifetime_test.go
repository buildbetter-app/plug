package owner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// These tests bind watch sessions and released frames to the admitted
// credential's lifetime (P-1), give stop, term and latch refusals precedence
// over size and capacity refusals (P-7), and type the ordinary pre-COMMIT
// callback's refusals (P-9). They use the same production composition as
// watch_test.go over loopback HTTP on a real SQLite store.

// expiringRing is a TEST-ONLY credential view of an authnapikey ring: the
// ring itself authenticates every bearer, and the credential it reports is
// the ring key's public ID and the exact expiry the key was issued with,
// which is what the integrated principalauthn provider reports for a ring
// key. A bearer the ring admits but this view did not issue is refused.
type expiringRing struct {
	ring *authnapikey.Provider
	mu   sync.Mutex
	keys map[[sha256.Size]byte]authnapikey.IssuedKey
}

func newExpiringRing(ring *authnapikey.Provider) *expiringRing {
	return &expiringRing{ring: ring, keys: map[[sha256.Size]byte]authnapikey.IssuedKey{}}
}

func (r *expiringRing) issue(t *testing.T, by model.PrincipalRef, expires time.Time) string {
	t.Helper()
	issued, err := r.ring.Issue(by, expires)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.keys[sha256.Sum256([]byte(issued.Token))] = issued
	r.mu.Unlock()
	return issued.Token
}

func (r *expiringRing) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	principal, _, err := r.AuthenticateCredential(ctx, token)
	return principal, err
}

func (r *expiringRing) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, authn.Credential, error) {
	principal, err := r.ring.Authenticate(ctx, token)
	if err != nil {
		return model.PrincipalRef{}, authn.Credential{}, err
	}
	r.mu.Lock()
	issued, ok := r.keys[sha256.Sum256([]byte(token))]
	r.mu.Unlock()
	if !ok {
		return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnauthenticated
	}
	return principal, authn.Credential{
		Issuer: "owner-test-ring", Subject: strings.TrimPrefix(principal.ID, principal.Kind+":"), Kind: principal.Kind,
		ID: issued.ID, ExpiresAt: issued.ExpiresAt,
	}, nil
}

// lifetimeOptions parameterize newLifetimeFixture.
type lifetimeOptions struct {
	// credentials reports each key's expiry through an expiringRing; false
	// authenticates with the bare ring, which reports none.
	credentials bool
	// provider, when set, wraps the bare ring instead (credentials unset).
	provider   func(*authnapikey.Provider) authn.Provider
	sessionTTL time.Duration
	fence      func(*publication.Config)
}

// newLifetimeFixture is newWatchFixture with a configurable provider, watch
// session TTL and fence bounds. It returns the fixture and, with
// credentials, the ring view that issues its keys.
func newLifetimeFixture(t *testing.T, opts lifetimeOptions) (*watchFixture, *expiringRing) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &watchFixture{t: t, ctx: ctx, recorder: &publication.Recorder{}}
	var err error
	f.store, err = (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "owner-lifetime.db")})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	f.lease, err = f.store.Lease(ctx, "owner-lifetime", driver.LeaseTTL)
	if err != nil {
		_ = f.store.Close()
		cancel()
		t.Fatal(err)
	}
	renewer := make(chan struct{})
	go func() {
		defer close(renewer)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = f.lease.Renew(ctx)
			}
		}
	}()
	t.Cleanup(func() {
		f.closeStreams()
		if f.watch != nil {
			if err := f.watch.Close(); err != nil {
				t.Error(err)
			}
		}
		if f.server != nil {
			f.server.CloseClientConnections()
			f.server.Close()
		}
		cancel()
		<-renewer
		if err := f.lease.Release(context.Background()); err != nil {
			t.Error(err)
		}
		if err := f.store.Close(); err != nil {
			t.Error(err)
		}
	})
	body, err := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, f.store, f.lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "owner-lifetime-ontology-fixture"}},
		[]conformance.FixtureChange{{Ref: watchSource, Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		t.Fatal(err)
	}
	meta := f.meta()
	project := model.RefByID(watchProject, model.Natural64(0))
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}
	facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{Namespace: ns,
		Projects: []authzfixed.Project{{Ref: project, Name: watchProject, InstallationID: "fixed", Active: true}},
		Grants:   []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: watchUser.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: project}, Role: "involved"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.keys = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	var ring *expiringRing
	var provider authn.Provider = f.keys
	if opts.credentials {
		ring = newExpiringRing(f.keys)
		provider = ring
	} else if opts.provider != nil {
		provider = opts.provider(f.keys)
	}
	registry, verifier := newMemoryRegistry(t)
	cursorKey := sha256.Sum256([]byte("owner-lifetime-test-cursor-key"))
	fence := publication.Config{
		AdmissionBudget: 5 * time.Second, FrameLifetime: 30 * time.Second,
		Hooks: publication.Hooks{Staged: f.onStaged, Admitted: f.onAdmitted},
	}
	if opts.fence != nil {
		opts.fence(&fence)
	}
	config := Config{
		Host: authzrpc.Config{
			Store: f.store, Lease: f.lease, Provider: provider, Facts: facts, Namespace: ns,
			DefaultProject: watchProject, Hierarchy: true, CursorKey: cursorKey[:],
			Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(watchSource)),
		},
		Registry: registry, Verifier: verifier,
		Binding: Binding{Installation: "inst-owner-lifetime", Owner: "owner-lifetime-a"},
		Fence:   fence, Tracer: f.recorder,
	}
	f.watch, err = NewWatch(HostWatchConfig(config.Host, WatchConfig{MaxLag: time.Minute, Coalesce: 10 * time.Millisecond, SessionTTL: opts.sessionTTL}))
	if err != nil {
		t.Fatal(err)
	}
	config.Host.Extensions = []authzrpc.HostExtension{f.watch}
	if f.owner, err = New(ctx, config); err != nil {
		t.Fatalf("owner.New: %v", err)
	}
	if f.term, err = f.owner.Start(ctx); err != nil {
		t.Fatalf("owner start: %v", err)
	}
	f.server = httptest.NewUnstartedServer(f.owner.Handler())
	f.server.Config.ConnContext = f.owner.ConnContext
	f.server.Start()
	return f, ring
}

// ownerEvents returns the owner events of kind recorded after mark.
func ownerEventsIn(events []publication.Event, mark uint64, kind string) []publication.Event {
	return eventsAfter(events, mark, func(event publication.Event) bool {
		return event.Source == SourceOwner && event.Kind == kind
	})
}

// sessionEnds returns the session ends of key recorded after mark.
func sessionEnds(events []publication.Event, mark uint64, key publication.Key) []publication.Event {
	var out []publication.Event
	for _, event := range ownerEventsIn(events, mark, EventSessionEnd) {
		if len(event.Keys) == 1 && event.Keys[0] == key {
			out = append(out, event)
		}
	}
	return out
}

// noWriteAtOrAfter fails when a fence write of a frame of key began at or
// after boundary.
func noWriteAtOrAfter(t *testing.T, events []publication.Event, key publication.Key, boundary time.Time) {
	t.Helper()
	streams := map[string]bool{}
	for _, event := range events {
		if event.Source == publication.SourceFence && (event.Kind == publication.EventStage || event.Kind == publication.EventAdmit) && containsKey(event.Keys, key) {
			streams[event.Stream] = true
		}
	}
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Kind == publication.EventWriteBegin && streams[event.Stream] && !event.At.Before(boundary) {
			t.Fatalf("a frame of the credential began its write at %v, at or after its expiry %v: %+v", event.At, boundary, event)
		}
	}
}

// TestWatchSessionEndsAtCredentialExpiry: a reader whose provider reports a
// key expiry opens a stream and two unattached watches and receives frames
// until the key expires. At the expiry its session ends: the stream is
// aborted with the reason token_expired, the unattached watches close too,
// no frame of the key begins its write at or after the expiry, and the
// expired key can neither attach nor open.
func TestWatchSessionEndsAtCredentialExpiry(t *testing.T) {
	f, ring := newLifetimeFixture(t, lifetimeOptions{credentials: true})
	writer := ring.issue(t, watchAgent, time.Now().Add(time.Hour))
	expires := time.Now().Add(6 * time.Second).Truncate(time.Millisecond)
	reader := ring.issue(t, watchUser, expires)
	key := publication.CredentialKey(reader)

	opened := f.openWatch(reader)
	idle := []openedWatch{f.subscribe(reader, "event.subscribe", map[string]any{"filter": map[string]any{}}), f.subscribe(reader, "event.subscribe", map[string]any{"filter": map[string]any{}})}
	var deadlines sync.Map
	hook := frameHook(func(_ context.Context, info publication.FrameInfo) {
		if info.Route == RouteWatch && info.Stream == opened.SubscriptionID {
			deadlines.Store(info.Sequence, info.Deadline)
		}
	})
	f.staged.Store(&hook)
	defer f.staged.Store(nil)
	mark := f.recorder.Mark()
	stream := f.stream(reader, opened.SubscriptionID)
	stream.line(t)
	f.create(writer, "delivered before the expiry")
	if delta := decodeFrame(t, stream.line(t)); len(delta.Events) != 1 || delta.Events[0].Type != "watch.delta" {
		t.Fatalf("delta before the expiry: %+v", delta)
	}
	if time.Now().After(expires) {
		t.Fatalf("the fixture did not deliver the delta before the credential's expiry %v", expires)
	}
	if count := f.watch.WatchCount(key); count != 3 {
		t.Fatalf("open watches before the expiry = %d, want 3", count)
	}
	// Every staged frame of the stream is bound to the credential's expiry,
	// not to the 30 s lane lifetime.
	for _, sequence := range []uint64{1, 2} {
		deadline, ok := deadlines.Load(sequence)
		if !ok || !deadline.(time.Time).Equal(expires) {
			t.Fatalf("frame %d deadline %v; want the credential's expiry %v", sequence, deadline, expires)
		}
	}

	aborted(t, stream)
	ended := time.Now()
	if ended.Before(expires) {
		t.Fatalf("the stream ended at %v, before the credential's expiry %v", ended, expires)
	}
	if ended.After(expires.Add(5 * time.Second)) {
		t.Fatalf("the stream outlived the credential's expiry %v until %v", expires, ended)
	}
	waitFor(t, "the expired credential's watches to close", func() bool { return f.watch.WatchCount(key) == 0 })

	events := f.recorder.Events()
	if end := ownerTrace(events, EventWatchEnd, opened.SubscriptionID); len(end) != 1 || end[0].Error != "token_expired" {
		t.Fatalf("stream end %+v; want one token_expired end", end)
	}
	if ends := sessionEnds(events, mark, key); len(ends) != 1 || ends[0].Error != "token_expired" || ends[0].At.Before(expires) {
		t.Fatalf("session end %+v; want one token_expired end at or after %v", ends, expires)
	}
	noWriteAtOrAfter(t, events, key, expires)

	// The expired key is refused everywhere with the typed expiry.
	for _, watch := range append(idle, opened) {
		f.refused(reader, watch.SubscriptionID, http.StatusUnauthorized, "token_expired")
	}
	if reply := f.call(reader, "event.subscribe", map[string]any{"filter": map[string]any{}}, ""); reply.status != http.StatusUnauthorized || reply.Error == nil || reply.Error.Data.Code != "token_expired" {
		t.Fatalf("event.subscribe after the expiry: HTTP %d %s", reply.status, reply.raw)
	}
}

// TestReleaseRefusedAtCredentialExpiry pauses a bead.ready response at its
// staged point past the credential's reported expiry: the frame's deadline
// is the expiry, its admission is refused as expired, and the caller gets
// the typed token_expired refusal with zero result bytes.
func TestReleaseRefusedAtCredentialExpiry(t *testing.T) {
	f, ring := newLifetimeFixture(t, lifetimeOptions{credentials: true})
	writer := ring.issue(t, watchAgent, time.Now().Add(time.Hour))
	f.create(writer, "readable before the expiry")
	expires := time.Now().Add(5 * time.Second).Truncate(time.Millisecond)
	reader := ring.issue(t, watchUser, expires)
	key := publication.CredentialKey(reader)

	reached := make(chan publication.FrameInfo, 1)
	var once sync.Once
	hook := frameHook(func(_ context.Context, info publication.FrameInfo) {
		if info.Route != RouteRPC || !containsKey(info.Keys, key) {
			return
		}
		first := false
		once.Do(func() { first = true })
		if !first {
			return
		}
		reached <- info
		time.Sleep(time.Until(expires.Add(100 * time.Millisecond)))
	})
	f.staged.Store(&hook)
	defer f.staged.Store(nil)
	mark := f.recorder.Mark()
	reply := f.call(reader, "bead.ready", map[string]any{"limit": 50}, "")
	info := waitInfo(t, reached)
	if !info.Deadline.Equal(expires) {
		t.Fatalf("the staged response's deadline %v is not the credential's expiry %v", info.Deadline, expires)
	}
	if reply.status != http.StatusUnauthorized || reply.Error == nil || reply.Error.Data.Code != "token_expired" || len(reply.Result) != 0 ||
		reply.header.Get("WWW-Authenticate") != "Bearer" || bytes.Contains(reply.raw, []byte("items")) {
		t.Fatalf("response crossing the expiry: HTTP %d %s; want the typed token_expired refusal", reply.status, reply.raw)
	}
	trace := eventsAfter(f.recorder.Events(), mark, func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Stream == info.Stream
	})
	if got := kinds(trace); strings.Join(got, ",") != "stage,admit_refused" || trace[1].Error != "expired" {
		t.Fatalf("response trace %+v; want stage then an expired admission refusal", trace)
	}
	noWriteAtOrAfter(t, f.recorder.Events(), key, expires)
}

// TestRevokedCredentialEndsItsSession revokes the stream's key at its
// provider after the stream attached: the next frame's re-admission is
// refused before it is staged, the stream is aborted with the reason
// unauthenticated, and the credential's unattached watches close too.
func TestRevokedCredentialEndsItsSession(t *testing.T) {
	f, _ := newLifetimeFixture(t, lifetimeOptions{})
	writer := f.token(watchAgent)
	issued, err := f.keys.Issue(watchUser, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	reader, key := issued.Token, publication.CredentialKey(issued.Token)
	opened := f.openWatch(reader)
	f.subscribe(reader, "event.subscribe", map[string]any{"filter": map[string]any{}})
	stream := f.stream(reader, opened.SubscriptionID)
	stream.line(t)
	if count := f.watch.WatchCount(key); count != 2 {
		t.Fatalf("open watches before the revoke = %d, want 2", count)
	}

	mark := f.recorder.Mark()
	if !f.keys.Revoke(issued.ID) {
		t.Fatal("the key was not revoked")
	}
	revoked := time.Now()
	f.create(writer, "created after the revoke")
	aborted(t, stream)
	waitFor(t, "the revoked credential's watches to close", func() bool { return f.watch.WatchCount(key) == 0 })

	events := f.recorder.Since(mark)
	refused := ownerEventsIn(events, 0, EventCredentialRefused)
	if len(refused) != 1 || refused[0].Stream != opened.SubscriptionID || refused[0].Route != RouteWatch || refused[0].Error != "unauthenticated" {
		t.Fatalf("credential refusals %+v; want one unauthenticated refusal of the stream's next frame", refused)
	}
	if frames := frameTrace(events, opened.SubscriptionID, refused[0].Sequence); len(frames) != 0 {
		t.Fatalf("the refused frame reached the fence: %+v", frames)
	}
	if end := ownerTrace(events, EventWatchEnd, opened.SubscriptionID); len(end) != 1 || end[0].Error != "unauthenticated" {
		t.Fatalf("stream end %+v", end)
	}
	if ends := sessionEnds(events, 0, key); len(ends) != 1 || ends[0].Error != "unauthenticated" {
		t.Fatalf("session end %+v", ends)
	}
	noWriteAtOrAfter(t, events, key, revoked)
}

// TestUnreportedExpiryIsRefusedAtTheNextFrame: with a provider that reports
// no expiry, a key that expires mid-stream is refused at its next frame's
// re-admission (token_expired), before staging, and its session and
// unattached watches end with it.
func TestUnreportedExpiryIsRefusedAtTheNextFrame(t *testing.T) {
	f, _ := newLifetimeFixture(t, lifetimeOptions{})
	writer := f.token(watchAgent)
	expires := time.Now().Add(5 * time.Second)
	issued, err := f.keys.Issue(watchUser, expires)
	if err != nil {
		t.Fatal(err)
	}
	reader, key := issued.Token, publication.CredentialKey(issued.Token)
	opened := f.openWatch(reader)
	f.subscribe(reader, "event.subscribe", map[string]any{"filter": map[string]any{}})
	stream := f.stream(reader, opened.SubscriptionID)
	stream.line(t)
	time.Sleep(time.Until(expires.Add(50 * time.Millisecond)))
	mark := f.recorder.Mark()
	f.create(writer, "created after the expiry")
	aborted(t, stream)
	waitFor(t, "the expired credential's watches to close", func() bool { return f.watch.WatchCount(key) == 0 })
	events := f.recorder.Since(mark)
	if refused := ownerEventsIn(events, 0, EventCredentialRefused); len(refused) != 1 || refused[0].Error != "token_expired" || refused[0].Stream != opened.SubscriptionID {
		t.Fatalf("credential refusals %+v; want one token_expired refusal of the next frame", refused)
	}
	if ends := sessionEnds(events, 0, key); len(ends) != 1 || ends[0].Error != "token_expired" {
		t.Fatalf("session end %+v", ends)
	}
	noWriteAtOrAfter(t, events, key, expires)
}

// TestWatchSessionIdleTTL: with no reported expiry, a credential's session
// lives while admissions of the credential refresh it and ends after the
// idle TTL without one: its unattached watch closes and its idle stream is
// aborted with the reason session_idle.
func TestWatchSessionIdleTTL(t *testing.T) {
	const ttl = 2 * time.Second
	f, _ := newLifetimeFixture(t, lifetimeOptions{sessionTTL: ttl})
	reader := f.token(watchUser)
	key := publication.CredentialKey(reader)
	opened := f.openWatch(reader)
	unattached := f.subscribe(reader, "event.subscribe", map[string]any{"filter": map[string]any{}})
	mark := f.recorder.Mark()

	// Admissions of the credential keep its session alive past the TTL.
	until := time.Now().Add(5 * ttl / 2)
	for time.Now().Before(until) {
		f.list(reader, map[string]any{})
		time.Sleep(ttl / 8)
	}
	if count := f.watch.WatchCount(key); count != 2 {
		t.Fatalf("watches of an active credential = %d, want 2", count)
	}
	stream := f.stream(reader, opened.SubscriptionID)
	stream.line(t)
	aborted(t, stream)
	waitFor(t, "the idle session's watches to close", func() bool { return f.watch.WatchCount(key) == 0 })
	events := f.recorder.Since(mark)
	if ends := sessionEnds(events, 0, key); len(ends) != 1 || ends[0].Error != "session_idle" {
		t.Fatalf("session end %+v", ends)
	}
	if end := ownerTrace(events, EventWatchEnd, opened.SubscriptionID); len(end) != 1 || end[0].Error != "session_idle" {
		t.Fatalf("stream end %+v", end)
	}
	// The credential itself is still valid: it attaches nothing that ended
	// and opens a fresh session.
	attach := f.post(reader, unattached.SubscriptionID)
	if body, _ := io.ReadAll(attach.reader); attach.response.StatusCode != http.StatusNotFound {
		t.Fatalf("attach of a watch closed by the idle TTL: HTTP %d %s", attach.response.StatusCode, body)
	}
	if fresh := f.openWatch(reader); fresh.SubscriptionID == "" || f.watch.WatchCount(key) != 1 {
		t.Fatalf("a fresh watch after the idle end: %+v, %d watches", fresh, f.watch.WatchCount(key))
	}
}

// TestSessionsWithoutWatchesAreReleased: a request that opens no watch
// leaves no credential session behind.
func TestSessionsWithoutWatchesAreReleased(t *testing.T) {
	f, _ := newLifetimeFixture(t, lifetimeOptions{})
	reader := f.token(watchUser)
	f.list(reader, map[string]any{})
	f.watch.sessionMu.Lock()
	left := len(f.watch.sessions)
	f.watch.sessionMu.Unlock()
	if left != 0 {
		t.Fatalf("%d credential sessions left after a request that opened no watch", left)
	}
	opened := f.openWatch(reader)
	f.watch.sessionMu.Lock()
	left = len(f.watch.sessions)
	f.watch.sessionMu.Unlock()
	if left != 1 {
		t.Fatalf("%d credential sessions while a watch is open, want 1", left)
	}
	f.unsubscribe(reader, opened.SubscriptionID)
	f.list(reader, map[string]any{})
	f.watch.sessionMu.Lock()
	left = len(f.watch.sessions)
	f.watch.sessionMu.Unlock()
	if left != 0 {
		t.Fatalf("%d credential sessions left after the last watch closed", left)
	}
}

// TestNewWatchBoundsTheSessionTTL: the session TTL may shorten, never widen,
// the default ceiling.
func TestNewWatchBoundsTheSessionTTL(t *testing.T) {
	for _, ttl := range []time.Duration{-time.Second, DefaultSessionTTL + time.Nanosecond} {
		if _, err := NewWatch(WatchConfig{SessionTTL: ttl}); err == nil {
			t.Fatalf("NewWatch accepted the session TTL %v", ttl)
		}
	}
	w, err := NewWatch(WatchConfig{})
	if err != nil || w.config.SessionTTL != DefaultSessionTTL {
		t.Fatalf("default session TTL: %v %v", w, err)
	}
	_ = w.Close()
}

// TestOversizeFrameOfStoppedKeyIsRefusedAsStopped releases a response larger
// than the release frame for a key that is stopped: the stop refusal (401
// unauthenticated) takes precedence over the size refusal, and nothing in
// the answer discloses the result's size. A latched owner answers with its
// latch the same way. A live key still gets the size refusal.
func TestOversizeFrameOfStoppedKeyIsRefusedAsStopped(t *testing.T) {
	f := newWatchFixture(t)
	stopped, live := f.token(watchUser), f.token(watchUser)
	request := []byte(`{"jsonrpc":"2.0","id":9,"method":"bead.ready","params":{}}`)
	oversize := []byte(`{"jsonrpc":"2.0","id":9,"result":{"items":["` + strings.Repeat("x", int(f.owner.Fence().Config().MaxFrameBytes)) + `"]}}`)
	f.deny(stopped)

	got := f.release(stopped, request, oversize)
	if got.status != http.StatusUnauthorized || got.header.Get("WWW-Authenticate") != "Bearer" || bytes.Contains(got.body, []byte("unsupported")) ||
		bytes.Contains(got.body, []byte("exceeds")) || got.header.Get("X-Buffered-Result") != "" {
		t.Fatalf("oversize result of a stopped key: HTTP %d %v %s; want the stop refusal", got.status, got.header, got.body)
	}
	var reply rpcReply
	if err := json.Unmarshal(got.body, &reply); err != nil || reply.Error == nil || reply.Error.Data.Code != "unauthenticated" || len(reply.Result) != 0 {
		t.Fatalf("stop refusal %s: %v", got.body, err)
	}
	refused := eventsAfter(f.recorder.Events(), 0, func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Kind == publication.EventStageRefused && event.Stream == got.stream
	})
	if len(refused) != 1 || refused[0].Error != "too_large" {
		t.Fatalf("stage refusal %+v; want the fence's own too_large refusal behind the stop answer", refused)
	}

	control := f.release(live, request, oversize)
	if control.status != http.StatusServiceUnavailable || !bytes.Contains(control.body, []byte("unsupported")) {
		t.Fatalf("oversize result of a live key: HTTP %d %s; want the size refusal", control.status, control.body)
	}

	f.owner.Fence().Latch("test latch")
	latched := f.release(live, request, oversize)
	var latchReply rpcReply
	if err := json.Unmarshal(latched.body, &latchReply); err != nil || latched.status != http.StatusServiceUnavailable || latchReply.Error == nil ||
		latchReply.Error.Data.Code != "lease_not_held" || latchReply.Error.Data.Hint != latchedHint || bytes.Contains(latched.body, []byte("unsupported")) {
		t.Fatalf("oversize result while latched: HTTP %d %s; want the latched refusal", latched.status, latched.body)
	}
	if err := f.owner.Recover(f.ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
}

// discardWriter is a ResponseWriter that records whether anything was
// written.
type discardWriter struct {
	header  http.Header
	written int
}

func (w *discardWriter) Header() http.Header         { return w.header }
func (w *discardWriter) WriteHeader(int)             { w.written++ }
func (w *discardWriter) Write(p []byte) (int, error) { w.written += len(p); return len(p), nil }

// TestOversizeWatchFrameOfStoppedKeyIsRefusedAsStopped: the watch frame
// writer gives a stop the same precedence over a size refusal.
func TestOversizeWatchFrameOfStoppedKeyIsRefusedAsStopped(t *testing.T) {
	f := newWatchFixture(t)
	reader := f.token(watchUser)
	key := f.deny(reader)
	under := &discardWriter{header: http.Header{}}
	frames := &frameWriter{
		owner: f.owner, ctx: f.ctx, fence: f.owner.Fence(), under: under, header: http.Header{},
		frame: publication.Frame{Route: RouteWatch, Connection: publication.NewNonce(), Stream: "sub-oversize", Keys: []publication.Key{key}},
	}
	frames.WriteHeader(http.StatusOK)
	line := append(bytes.Repeat([]byte("x"), int(f.owner.Fence().Config().MaxFrameBytes)+1), '\n')
	if n, err := frames.Write(line); n != 0 || !errors.Is(err, publication.ErrStopped) || !errors.Is(frames.refused, publication.ErrStopped) {
		t.Fatalf("oversize frame of a stopped key: %d %v (end reason %v); want the stop", n, err, frames.refused)
	}
	if under.written != 0 {
		t.Fatalf("the refused frame wrote %d bytes", under.written)
	}
}

// TestCommitRefusalsAreTyped: every fence refusal of the ordinary pre-COMMIT
// callback maps to its typed, catalog-framed answer; none is an
// internal_error.
func TestCommitRefusalsAreTyped(t *testing.T) {
	f := newWatchFixture(t)
	stopped := &publication.StoppedError{Record: publication.StopRecord{Key: "k", StopID: "s", Lifetime: LifetimeCredential, Term: 1, Sequence: 1}}
	for _, tc := range []struct {
		err       error
		code      string
		retryable bool
	}{
		{publication.ErrDeadline, "busy", true},
		{publication.ErrCancelled, "busy", true},
		{publication.ErrCapacity, "busy", true},
		{publication.ErrTooLarge, "busy", true},
		{publication.ErrNotServing, "lease_not_held", true},
		{publication.ErrLatched, "lease_not_held", true},
		{stopped, "unauthenticated", false},
	} {
		mapped := commitRefusal(tc.err)
		var typed *model.Error
		if !errors.As(mapped, &typed) || string(typed.Data.Code) != tc.code {
			t.Fatalf("commitRefusal(%v) = %v; want %s", tc.err, mapped, tc.code)
		}
		var wire struct {
			Error struct {
				Data struct {
					Code      string `json:"code"`
					Retryable bool   `json:"retryable"`
				} `json:"data"`
			} `json:"error"`
		}
		if err := json.Unmarshal(f.owner.comp.RPC.TransportError(mapped), &wire); err != nil || wire.Error.Data.Code != tc.code || wire.Error.Data.Retryable != tc.retryable {
			t.Fatalf("wire form of %v: %+v %v; want %s retryable=%v", tc.err, wire, err, tc.code, tc.retryable)
		}
	}
	if commitRefusal(nil) != nil {
		t.Fatal("a passed check was mapped to an error")
	}
	if err := commitRefusal(publication.ErrInvalid); !errors.Is(err, publication.ErrInvalid) {
		t.Fatalf("misuse kept its own error: %v", err)
	}
}

// TestCommitDeadlineAnswersRetryableBusy holds the fence's exclusive side
// across an ordinary bead.create: its pre-COMMIT check runs out of its
// publication budget, the write rolls back, and the caller receives a
// retryable busy (never internal_error); the head does not move. A retry
// with the same idempotency key commits.
func TestCommitDeadlineAnswersRetryableBusy(t *testing.T) {
	f, _ := newLifetimeFixture(t, lifetimeOptions{fence: func(config *publication.Config) { config.PublicationBudget = 200 * time.Millisecond }})
	writer := f.token(watchAgent)
	key := publication.CredentialKey(writer)
	f.create(writer, "seed before the held commit")
	headBefore := f.meta().Head

	hold, err := f.owner.Fence().BeginCommit(f.ctx, publication.CommitIntent{Control: true, Method: "test.hold-exclusive"})
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Aborted() // idempotent
	reached := make(chan publication.FrameInfo, 1)
	var once sync.Once
	hook := frameHook(func(_ context.Context, info publication.FrameInfo) {
		if info.Route != RouteRPC || !containsKey(info.Keys, key) {
			return
		}
		once.Do(func() {
			// The pre-COMMIT check already refused: release the side so the
			// response itself can be admitted.
			hold.Aborted()
			reached <- info
		})
	})
	f.staged.Store(&hook)
	mark := f.recorder.Mark()
	params := map[string]any{"type": "issue", "fields": map[string]any{"title": "refused at the commit deadline"}}
	reply := f.call(writer, "bead.create", params, idempotencyKey("commit-deadline"))
	f.staged.Store(nil)
	info := waitInfo(t, reached)
	if reply.status != http.StatusOK || reply.Error == nil || reply.Error.Data.Code != "busy" || !reply.Error.Data.Retryable || len(reply.Result) != 0 {
		t.Fatalf("bead.create at the commit deadline: HTTP %d %s; want a retryable busy", reply.status, reply.raw)
	}
	refused := eventsAfter(f.recorder.Events(), mark, func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Kind == publication.EventCommitRefused && event.Stream == info.Stream
	})
	if len(refused) != 1 || refused[0].Error != "deadline" {
		t.Fatalf("commit refusals %+v; want one deadline refusal of the request", refused)
	}
	if head := f.meta().Head; head.String() != headBefore.String() {
		t.Fatalf("the refused commit moved the head %s -> %s", headBefore, head)
	}
	retry := f.call(writer, "bead.create", params, idempotencyKey("commit-deadline"))
	if retry.status != http.StatusOK || retry.Error != nil || len(retry.Result) == 0 {
		t.Fatalf("retry after the commit deadline: HTTP %d %s", retry.status, retry.raw)
	}
}

// flakyRing answers unavailable for chosen calls of one bearer, as a provider
// whose admission budget ran out does, and otherwise authenticates with the
// ring.
type flakyRing struct {
	ring  *authnapikey.Provider
	mu    sync.Mutex
	token string
	calls int
	fail  map[int]bool
}

// arm counts the calls for token from one and fails the listed calls.
func (r *flakyRing) arm(token string, fail ...int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.token, r.calls, r.fail = token, 0, map[int]bool{}
	for _, call := range fail {
		r.fail[call] = true
	}
}

func (r *flakyRing) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *flakyRing) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	r.mu.Lock()
	unavailable := false
	if token == r.token {
		r.calls++
		unavailable = r.fail[r.calls]
	}
	r.mu.Unlock()
	if unavailable {
		return model.PrincipalRef{}, authn.ErrUnavailable
	}
	return r.ring.Authenticate(ctx, token)
}

// TestReadmissionRetriesAnUnavailableProvider: a re-admission that the
// provider answers unavailable is asked again, readmitAttempts times in all,
// and the result is released once an admission succeeds. When every attempt
// is unavailable the result is refused with the typed authn_unavailable
// answer and the credential's session lives on.
func TestReadmissionRetriesAnUnavailableProvider(t *testing.T) {
	flaky := &flakyRing{}
	f, _ := newLifetimeFixture(t, lifetimeOptions{provider: func(ring *authnapikey.Provider) authn.Provider {
		flaky.ring = ring
		return flaky
	}})
	params := map[string]any{"filter": map[string]any{}, "limit": 10}

	// Call 1 is the transport admission; calls 2 and 3, the first two
	// re-admission attempts, are unavailable; call 4 admits.
	recovered := f.token(watchUser)
	flaky.arm(recovered, 2, 3)
	mark := f.recorder.Mark()
	reply := f.call(recovered, EventListMethod, params, "")
	if reply.status != http.StatusOK || reply.Error != nil || len(reply.Result) == 0 || flaky.count() != 4 {
		t.Fatalf("event.list after two unavailable re-admissions: HTTP %d %s after %d provider calls; want the result after 4", reply.status, reply.raw, flaky.count())
	}
	if refused := ownerEventsIn(f.recorder.Events(), mark, EventCredentialRefused); len(refused) != 0 {
		t.Fatalf("a recovered re-admission was refused: %+v", refused)
	}

	unavailable := f.token(watchUser)
	key := publication.CredentialKey(unavailable)
	flaky.arm(unavailable, 2, 3, 4)
	mark = f.recorder.Mark()
	reply = f.call(unavailable, EventListMethod, params, "")
	if reply.status != http.StatusServiceUnavailable || reply.Error == nil || reply.Error.Data.Code != "authn_unavailable" || !reply.Error.Data.Retryable ||
		len(reply.Result) != 0 || flaky.count() != 1+readmitAttempts {
		t.Fatalf("event.list with an unavailable provider: HTTP %d %s after %d provider calls; want authn_unavailable after %d", reply.status, reply.raw, flaky.count(), 1+readmitAttempts)
	}
	events := f.recorder.Events()
	if refused := ownerEventsIn(events, mark, EventCredentialRefused); len(refused) != 1 || refused[0].Error != "authn_unavailable" {
		t.Fatalf("credential refusals %+v", refused)
	}
	if ends := sessionEnds(events, mark, key); len(ends) != 0 {
		t.Fatalf("an unavailable provider ended the credential's session: %+v", ends)
	}
}

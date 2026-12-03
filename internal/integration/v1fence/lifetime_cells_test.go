package v1fence_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/owner"
)

// credentialRing is a TEST-ONLY credential view of the fixture key ring
// (host.keys): the ring authenticates every bearer itself, and the
// credential this view reports is the ring key's public ID and the exact
// expiry the key was issued with, which is the credential the integrated
// principalauthn provider reports for a ring key. A bearer the ring admits
// but this view did not issue is refused. It never reports anything the
// ring did not issue and never admits a bearer the ring refuses.
type credentialRing struct {
	ring *authnapikey.Provider
	mu   sync.Mutex
	keys map[[sha256.Size]byte]authnapikey.IssuedKey
}

func (r *credentialRing) issue(t *testing.T, by model.PrincipalRef, expires time.Time) authnapikey.IssuedKey {
	t.Helper()
	issued, err := r.ring.Issue(by, expires)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.keys[sha256.Sum256([]byte(issued.Token))] = issued
	r.mu.Unlock()
	return issued
}

func (r *credentialRing) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	principal, _, err := r.AuthenticateCredential(ctx, token)
	return principal, err
}

func (r *credentialRing) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, authn.Credential, error) {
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
		Issuer: "v1fence-key-ring", Subject: strings.TrimPrefix(principal.ID, principal.Kind+":"), Kind: principal.Kind,
		ID: issued.ID, ExpiresAt: issued.ExpiresAt,
	}, nil
}

// newRingHost is newHost with the owner composed over the credentialRing
// view of the host's fixture key ring instead of the bare ring. Its bind
// mirrors host.bind with only the provider replaced.
func newRingHost(t *testing.T, e engine, floor *registryProcess, recorder *publication.Recorder, opts hostOptions) (*host, *credentialRing) {
	t.Helper()
	if opts.owner == "" {
		opts.owner = "owner-a"
	}
	_, issuerPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &host{t: t, ctx: context.Background(), e: e, recorder: recorder, floor: floor, opts: opts, hooks: &interceptor{}, issuer: issuerPrivate,
		keys: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})}
	ring := &credentialRing{ring: h.keys, keys: map[[sha256.Size]byte]authnapikey.IssuedKey{}}
	h.open()
	t.Cleanup(h.close)
	h.seed()
	h.facts, err = authzrpc.NewMutableFacts(h.base)
	if err != nil {
		t.Fatal(err)
	}
	fence := h.opts.fence
	fence.Hooks.Staged = h.hooks.onStaged
	fence.Hooks.Admitted = h.hooks.onAdmitted
	h.owner, err = owner.New(h.ctx, owner.Config{
		Host: authzrpc.Config{
			Store: h.store, Lease: h.lease, Provider: ring, Facts: h.facts,
			Namespace: h.base.Namespace, DefaultProject: project, Hierarchy: true,
			Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(sourceRef)),
		},
		Registry:     h.floor.client(h.t, h.recorder),
		Verifier:     h.floor.verifier(),
		Binding:      owner.Binding{Installation: installation, Owner: h.opts.owner},
		Fence:        fence,
		Tracer:       h.ownerTracer(),
		FloorTimeout: h.opts.floorTimeout,
		Issuers:      map[string]owner.IssuerConfig{"v1fence-issuer": {Key: h.issuer.Public().(ed25519.PublicKey), Namespace: []string{"v1fence-issuer"}}},
		Hooks:        owner.Hooks{AfterAdmission: h.hooks.onAdmission},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.public = httptest.NewUnstartedServer(nil)
	h.public.Config = h.owner.HTTPServer()
	h.public.Start()
	h.trust = httptest.NewServer(h.owner.TrustedHandler())
	return h, ring
}

// setupBead creates a bead as cell setup, not as the subject under test.
// A retryable refusal (for example the authorization chain's 50 ms budget
// running out on a loaded host) is retried with the same idempotency key at
// most twice, logged, as a client must.
func setupBead(t *testing.T, h *host, c *conn, token, label, title string) wireCall {
	t.Helper()
	for attempt := 0; ; attempt++ {
		h.renew()
		call := c.call(token, label, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}},
			map[string]any{"project": project, "idempotencyKey": idem(label + ":" + title), "return": "full"})
		if call.Status == http.StatusOK && call.Reply.Error == nil {
			return call
		}
		if attempt == 2 || call.Reply.Error == nil || !call.Reply.Error.Data.Retryable {
			t.Fatalf("setup create %q: %s", title, describe(call))
		}
		t.Logf("setup create %q: retry %d after a retryable refusal: %s", title, attempt+1, describe(call))
	}
}

// ownerEventsOf returns the owner events of kind among events.
func ownerEventsOf(events []publication.Event, kind string) []publication.Event {
	var out []publication.Event
	for _, event := range events {
		if event.Source == owner.SourceOwner && event.Kind == kind {
			out = append(out, event)
		}
	}
	return out
}

// streamEvents returns the owner events of kind for stream.
func streamEvents(events []publication.Event, kind, stream string) []publication.Event {
	var out []publication.Event
	for _, event := range ownerEventsOf(events, kind) {
		if event.Stream == stream {
			out = append(out, event)
		}
	}
	return out
}

// keyEvents returns the owner events of kind for exactly key.
func keyEvents(events []publication.Event, kind string, key publication.Key) []publication.Event {
	var out []publication.Event
	for _, event := range ownerEventsOf(events, kind) {
		if len(event.Keys) == 1 && event.Keys[0] == key {
			out = append(out, event)
		}
	}
	return out
}

// writesOfKey returns the fence write_begin events of every frame staged or
// admitted for key.
func writesOfKey(events []publication.Event, key publication.Key) []publication.Event {
	streams := map[string]bool{}
	for _, event := range events {
		if event.Source == publication.SourceFence && (event.Kind == publication.EventStage || event.Kind == publication.EventAdmit) && hasKey(event.Keys, key) {
			streams[event.Stream] = true
		}
	}
	var out []publication.Event
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Kind == publication.EventWriteBegin && streams[event.Stream] {
			out = append(out, event)
		}
	}
	return out
}

// noWriteFrom fails when a frame of key began its write at or after
// boundary, and returns the latest write start before it.
func noWriteFrom(t *testing.T, what string, events []publication.Event, key publication.Key, boundary time.Time) time.Time {
	t.Helper()
	var last time.Time
	for _, event := range writesOfKey(events, key) {
		if !event.At.Before(boundary) {
			t.Fatalf("%s: a frame of the credential began its write at %v, at or after %v: %+v", what, event.At, boundary, event)
		}
		if event.At.After(last) {
			last = event.At
		}
	}
	return last
}

// waitWatchCount waits until the credential's open watches reach want.
func waitWatchCount(t *testing.T, h *host, key publication.Key, want int, what string) time.Time {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if h.owner.Watch().WatchCount(key) == want {
			return time.Now().UTC()
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the credential still has %d open watches, want %d", what, h.owner.Watch().WatchCount(key), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// streamEnd reads a stream until it ends and requires that it ends with an
// error (an aborted response) and no further frame.
func streamEnd(t *testing.T, what string, stream *watchStream, timeout time.Duration) watchFrame {
	t.Helper()
	frame, ok := stream.next(timeout)
	if !ok {
		t.Fatalf("%s: the stream did not end within %v", what, timeout)
	}
	if frame.Err == nil || len(frame.Bytes) != 0 {
		t.Fatalf("%s: the stream delivered a frame instead of ending: %q", what, frame.Bytes)
	}
	return frame
}

// TestLifetimeCells binds the owner's watch sessions and releases to the
// admitted credential's lifetime (P-1) on both engines, through the public
// HTTP routes, with a provider that reports each key's expiry:
//
//   - expiry mid-stream: a reader with a key that expires a few seconds out
//     attaches a stream and opens two unattached watches; a frame staged
//     within the lane lifetime before the expiry has the expiry as its
//     deadline and is delivered before it, the stream ends at the expiry
//     with the typed reason token_expired, the
//     unattached watches end with it, no frame begins its write at or after
//     the expiry, and the key can neither attach nor open afterwards;
//   - provider revoke after attach: the next frame's re-admission is
//     refused before staging, the stream ends with the reason
//     unauthenticated, and the unattached watch ends too;
//   - RPC response crossing the expiry: a bead.ready result paused at its
//     staged point past the expiry is refused at admission as expired and
//     answered with the typed token_expired refusal and zero result bytes.
func TestLifetimeCells(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "P1-credential-lifetime", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h, ring := newRingHost(t, e, floor, recorder, hostOptions{})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		creator := ring.issue(t, worker("p1-creator"), time.Now().Add(2*time.Hour)).Token
		setupBead(t, h, h.conn(calls), creator, "creator", "p1 seed")
		results := map[string]any{}
		results["expiry-mid-stream"] = expiryMidStream(t, h, ring, recorder, calls, creator)
		results["revoke-after-attach"] = revokeAfterAttach(t, h, ring, recorder, calls, creator)
		results["rpc-crossing-expiry"] = rpcCrossingExpiry(t, h, ring, recorder, calls)
		ev.write("cells", results)
		ev.note("provider: TEST-ONLY credentialRing view of the fixture authnapikey ring; the ring authenticates, the view reports the issued key ID and expiry (as principalauthn does on the integrated composition)")
		ev.note("timestamps: fence write_begin At (server) compared with the issued expiry; client receive times are in the wire and cell records")
	})
}

func expiryMidStream(t *testing.T, h *host, ring *credentialRing, recorder *publication.Recorder, calls *journal, creator string) map[string]any {
	t.Helper()
	c := h.conn(calls)
	lane := h.owner.Fence().Config().FrameLifetime
	expires := time.Now().Add(lane + 3*time.Second).Truncate(time.Millisecond).UTC()
	reader := ring.issue(t, model.PrincipalRef{Kind: "user", ID: "user:v1fence-p1-expiring"}, expires).Token
	key := publication.CredentialKey(reader)
	sub, stream, snapshot := openWatch(t, h, h.conn(calls), reader, "p1-expiring")
	idle := []subscription{subscribeAll(t, h, c, reader, "p1-expiring"), subscribeAll(t, h, c, reader, "p1-expiring")}
	if count := h.owner.Watch().WatchCount(key); count != 3 {
		t.Fatalf("expiry: the credential has %d open watches before the expiry, want 3", count)
	}
	var mu sync.Mutex
	deadlines := map[uint64]time.Time{}
	h.hooks.set(func(_ context.Context, info publication.FrameInfo) {
		if info.Route == owner.RouteWatch && info.Stream == sub.ID {
			mu.Lock()
			deadlines[info.Sequence] = info.Deadline
			mu.Unlock()
		}
	}, nil, nil)
	defer h.hooks.clear()
	// Stage the delta inside the last lane lifetime before the expiry, so
	// its deadline must be the credential's expiry rather than the lane's.
	if wait := time.Until(expires.Add(-lane + time.Second)); wait > 0 {
		time.Sleep(wait)
	}
	setupBead(t, h, c, creator, "creator", "p1 delivered before the expiry")
	delta, ok := stream.next(10 * time.Second)
	if !ok || delta.Err != nil || delta.Partial {
		t.Fatalf("expiry: delta before the expiry: ok=%v %+v", ok, delta)
	}
	if !delta.At.Before(expires) {
		t.Fatalf("expiry: the fixture delivered the delta at %v, not before the expiry %v", delta.At, expires)
	}
	mu.Lock()
	frameDeadlines := map[uint64]time.Time{}
	for sequence, deadline := range deadlines {
		frameDeadlines[sequence] = deadline
		if !deadline.Equal(expires) {
			mu.Unlock()
			t.Fatalf("expiry: frame %d of the stream has deadline %v, want the credential's expiry %v", sequence, deadline, expires)
		}
	}
	mu.Unlock()
	if len(frameDeadlines) == 0 {
		t.Fatal("expiry: no frame of the stream was staged before the expiry")
	}

	end := streamEnd(t, "expiry", stream, time.Until(expires)+10*time.Second)
	if end.At.Before(expires) || end.At.After(expires.Add(5*time.Second)) {
		t.Fatalf("expiry: the stream ended at %v; want at the credential's expiry %v", end.At, expires)
	}
	closed := waitWatchCount(t, h, key, 0, "expiry")
	setupBead(t, h, c, creator, "creator", "p1 created after the expiry")

	events := recorder.Events()
	lastWrite := noWriteFrom(t, "expiry", events, key, expires)
	watchEnd := streamEvents(events, owner.EventWatchEnd, sub.ID)
	if len(watchEnd) != 1 || watchEnd[0].Error != "token_expired" || watchEnd[0].At.Before(expires) {
		t.Fatalf("expiry: stream end %+v; want one token_expired end at or after the expiry", watchEnd)
	}
	sessionEnd := keyEvents(events, owner.EventSessionEnd, key)
	if len(sessionEnd) != 1 || sessionEnd[0].Error != "token_expired" || sessionEnd[0].At.Before(expires) {
		t.Fatalf("expiry: session end %+v; want one token_expired end at or after the expiry", sessionEnd)
	}

	// The expired key is refused with the typed expiry everywhere.
	var attaches []map[string]any
	for _, watch := range append(idle, sub) {
		attach := h.conn(calls).stream(reader, watch.ID)
		if attach.Status != http.StatusUnauthorized {
			t.Fatalf("expiry: attach of %s with the expired key: HTTP %d", watch.ID, attach.Status)
		}
		attach.close()
		attaches = append(attaches, map[string]any{"subscription": watch.ID, "status": attach.Status})
	}
	h.renew()
	open := c.call(reader, "p1-expiring", "event.subscribe", map[string]any{"filter": map[string]any{}}, nil)
	refusedCall(t, open, http.StatusUnauthorized, "token_expired")
	return map[string]any{
		"expiresAt": expires, "laneLifetime": lane.String(), "subscription": sub.ID, "unattached": idle, "snapshot": string(snapshot.Bytes), "delta": string(delta.Bytes), "deltaReceivedAt": delta.At,
		"frameDeadlines": frameDeadlines, "lastWriteBegin": lastWrite, "streamEndedAt": end.At, "streamEndError": end.Err.Error(), "watchesClosedBy": closed,
		"watchEnd": watchEnd, "sessionEnd": sessionEnd, "attachesAfterExpiry": attaches, "openAfterExpiry": open,
	}
}

func revokeAfterAttach(t *testing.T, h *host, ring *credentialRing, recorder *publication.Recorder, calls *journal, creator string) map[string]any {
	t.Helper()
	c := h.conn(calls)
	issued := ring.issue(t, model.PrincipalRef{Kind: "user", ID: "user:v1fence-p1-revoked"}, time.Now().Add(2*time.Hour))
	reader, key := issued.Token, publication.CredentialKey(issued.Token)
	sub, stream, _ := openWatch(t, h, h.conn(calls), reader, "p1-revoked")
	unattached := subscribeAll(t, h, c, reader, "p1-revoked")
	if count := h.owner.Watch().WatchCount(key); count != 2 {
		t.Fatalf("revoke: the credential has %d open watches before the revoke, want 2", count)
	}
	mark := recorder.Mark()
	if !h.keys.Revoke(issued.ID) {
		t.Fatal("revoke: the provider did not revoke the key")
	}
	revoked := time.Now().UTC()
	setupBead(t, h, c, creator, "creator", "p1 created after the revoke")
	end := streamEnd(t, "revoke", stream, 10*time.Second)
	closed := waitWatchCount(t, h, key, 0, "revoke")

	events := recorder.Since(mark)
	noWriteFrom(t, "revoke", events, key, revoked)
	refused := streamEvents(events, owner.EventCredentialRefused, sub.ID)
	if len(refused) != 1 || refused[0].Error != "unauthenticated" || refused[0].Route != owner.RouteWatch {
		t.Fatalf("revoke: credential refusals %+v; want one unauthenticated refusal of the stream's next frame", refused)
	}
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Stream == sub.ID && event.Sequence == refused[0].Sequence {
			t.Fatalf("revoke: the refused frame reached the fence: %+v", event)
		}
	}
	watchEnd := streamEvents(events, owner.EventWatchEnd, sub.ID)
	if len(watchEnd) != 1 || watchEnd[0].Error != "unauthenticated" {
		t.Fatalf("revoke: stream end %+v; want one unauthenticated end", watchEnd)
	}
	sessionEnd := keyEvents(events, owner.EventSessionEnd, key)
	if len(sessionEnd) != 1 || sessionEnd[0].Error != "unauthenticated" {
		t.Fatalf("revoke: session end %+v; want one unauthenticated end", sessionEnd)
	}
	h.renew()
	after := c.call(reader, "p1-revoked", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
	refusedCall(t, after, http.StatusUnauthorized, "unauthenticated")
	return map[string]any{
		"revokedAt": revoked, "subscription": sub.ID, "unattached": unattached.ID, "streamEndedAt": end.At, "streamEndError": end.Err.Error(),
		"watchesClosedBy": closed, "credentialRefused": refused, "watchEnd": watchEnd, "sessionEnd": sessionEnd, "readAfterRevoke": after,
	}
}

func rpcCrossingExpiry(t *testing.T, h *host, ring *credentialRing, recorder *publication.Recorder, calls *journal) map[string]any {
	t.Helper()
	expires := time.Now().Add(4 * time.Second).Truncate(time.Millisecond).UTC()
	reader := ring.issue(t, model.PrincipalRef{Kind: "user", ID: "user:v1fence-p1-crossing"}, expires).Token
	key := publication.CredentialKey(reader)
	gate := newPauseGate(t, keyed(reader, owner.RouteRPC))
	h.hooks.set(gate.hook, nil, nil)
	defer h.hooks.clear()
	mark := recorder.Mark()
	h.renew()
	got := h.conn(calls).goCall(reader, "p1-crossing", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
	info := gate.wait(t)
	if !info.Deadline.Equal(expires) {
		gate.open()
		t.Fatalf("crossing: the staged response's deadline %v is not the credential's expiry %v", info.Deadline, expires)
	}
	time.Sleep(time.Until(expires.Add(200 * time.Millisecond)))
	releasedAt := time.Now().UTC()
	gate.open()
	call := await(t, got)
	refusedCall(t, call, http.StatusUnauthorized, "token_expired")
	if strings.Contains(call.Body, `"items"`) || call.BodySHA256 == info.Digest || call.Header.Get("X-Content-Type-Options") != "" || call.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("crossing: stale result bytes or headers reached the socket: %s", describe(call))
	}
	events := recorder.Since(mark)
	var frame []string
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Stream == info.Stream {
			frame = append(frame, event.Kind+"/"+event.Error)
		}
	}
	if strings.Join(frame, ",") != "stage/,admit_refused/expired" {
		t.Fatalf("crossing: frame trace %v; want stage then an expired admission refusal", frame)
	}
	noWriteFrom(t, "crossing", events, key, expires)
	return map[string]any{"expiresAt": expires, "staged": info, "releasedAt": releasedAt, "refusal": call, "frameTrace": frame}
}

// TestLifetimeUnreportedExpiry runs the expiry mid-stream on both engines
// with the bare fixture ring, which reports no key expiry: authnapikey
// issues a reader key that expires a few seconds out. The stream's next
// frame after the expiry is refused at its re-admission (token_expired)
// before staging, the stream ends with that reason, and the credential's
// session ends, so its unattached watch ends too. No frame of the key
// begins its write at or after the expiry.
func TestLifetimeUnreportedExpiry(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "P1-unreported-expiry", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h := newHost(t, e, floor, recorder, hostOptions{})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		creator := h.issue(worker("p1u-creator"))
		setupBead(t, h, c, creator, "creator", "p1u seed")
		expires := time.Now().Add(5 * time.Second).Truncate(time.Millisecond).UTC()
		issued, err := h.keys.Issue(model.PrincipalRef{Kind: "user", ID: "user:v1fence-p1u-expiring"}, expires)
		if err != nil {
			t.Fatal(err)
		}
		reader, key := issued.Token, publication.CredentialKey(issued.Token)
		sub, stream, _ := openWatch(t, h, h.conn(calls), reader, "p1u-expiring")
		unattached := subscribeAll(t, h, c, reader, "p1u-expiring")
		if count := h.owner.Watch().WatchCount(key); count != 2 {
			t.Fatalf("the credential has %d open watches before the expiry, want 2", count)
		}
		time.Sleep(time.Until(expires.Add(200 * time.Millisecond)))
		mark := recorder.Mark()
		setupBead(t, h, c, creator, "creator", "p1u created after the expiry")
		end := streamEnd(t, "unreported expiry", stream, 10*time.Second)
		closed := waitWatchCount(t, h, key, 0, "unreported expiry")
		events := recorder.Since(mark)
		noWriteFrom(t, "unreported expiry", recorder.Events(), key, expires)
		refused := streamEvents(events, owner.EventCredentialRefused, sub.ID)
		if len(refused) != 1 || refused[0].Error != "token_expired" {
			t.Fatalf("credential refusals %+v; want one token_expired refusal of the next frame", refused)
		}
		watchEnd := streamEvents(events, owner.EventWatchEnd, sub.ID)
		if len(watchEnd) != 1 || watchEnd[0].Error != "token_expired" {
			t.Fatalf("stream end %+v", watchEnd)
		}
		sessionEnd := keyEvents(events, owner.EventSessionEnd, key)
		if len(sessionEnd) != 1 || sessionEnd[0].Error != "token_expired" {
			t.Fatalf("session end %+v", sessionEnd)
		}
		ev.write("cell", map[string]any{
			"expiresAt": expires, "subscription": sub.ID, "unattached": unattached.ID, "streamEndedAt": end.At, "streamEndError": end.Err.Error(),
			"watchesClosedBy": closed, "credentialRefused": refused, "watchEnd": watchEnd, "sessionEnd": sessionEnd,
		})
		ev.note("provider: the bare fixture authnapikey ring, which reports no credential expiry; the session is bounded by the idle TTL and by re-admission")
	})
}

// TestStopPrecedesSizeRefusal (P-7): with a 16 KiB release frame limit, a
// bead.ready page over the limit is refused as too large for a live key
// (control), but a key stopped during dispatch of that page gets the stop
// refusal (401 unauthenticated) and an owner latched during dispatch gets
// its latched refusal: neither answer carries the "unsupported" size hint.
func TestStopPrecedesSizeRefusal(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "P7-stop-precedence", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		const limit = 16 << 10
		h := newHost(t, e, floor, recorder, hostOptions{fence: publication.Config{MaxFrameBytes: limit}})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		creator := h.issue(worker("p7-creator"))
		title := strings.Repeat("p7 oversize page ", 120)
		for i := 0; i < 12; i++ {
			setupBead(t, h, c, creator, "creator", title+string(rune('a'+i)))
		}

		// Control: the page exceeds the limit for a live key.
		live := h.issue(readerUser)
		control := readyPage(t, h, c, live, "live")
		refusedCall(t, control, http.StatusServiceUnavailable, "unsupported")
		var tooLarge []publication.Event
		for _, event := range recorder.Events() {
			if event.Kind == publication.EventStageRefused && event.Error == "too_large" && hasKey(event.Keys, publication.CredentialKey(live)) {
				tooLarge = append(tooLarge, event)
			}
		}
		if len(tooLarge) != 1 || tooLarge[0].Length <= limit {
			t.Fatalf("control: size refusals %+v; want one too_large refusal of a page over %d bytes", tooLarge, limit)
		}

		// pauseDispatch holds the first bead.ready dispatch of token. Its
		// open is Once-guarded and registered as a test cleanup (after
		// newHost, so it runs before the host closes): a failure inside the
		// pause window releases the parked handler instead of hanging the
		// binary until the go test or Bazel timeout (the P-14 pattern).
		pauseDispatch := func(token string) (<-chan struct{}, func()) {
			reached, release := make(chan struct{}), make(chan struct{})
			var opened sync.Once
			open := func() { opened.Do(func() { close(release) }) }
			t.Cleanup(open)
			var once sync.Once
			key := publication.CredentialKey(token)
			h.hooks.setAdmission(func(_ context.Context, keys []publication.Key, methods []string) {
				if len(methods) != 1 || methods[0] != "bead.ready" || !hasKey(keys, key) {
					return
				}
				once.Do(func() {
					close(reached)
					<-release
				})
			})
			return reached, open
		}
		awaitReached := func(reached <-chan struct{}, what string) {
			select {
			case <-reached:
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: the dispatch pause was not reached", what)
			}
		}

		// Stop during dispatch.
		stopped := h.issue(readerUser)
		reached, open := pauseDispatch(stopped)
		h.renew()
		mark := recorder.Mark()
		got := h.conn(calls).goCall(stopped, "stopped", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
		awaitReached(reached, "stop")
		stop := selfStop(t, h, calls, stopped, "p7-stop")
		open()
		call := await(t, got)
		h.hooks.clear()
		refusedCall(t, call, http.StatusUnauthorized, "unauthenticated")
		if strings.Contains(call.Body, "unsupported") || strings.Contains(call.Body, "exceeds") || strings.Contains(call.Body, `"items"`) {
			t.Fatalf("stop: the refusal of a stopped key discloses the result: %s", describe(call))
		}
		stopEvents := recorder.Since(mark)
		stoppedKey := publication.CredentialKey(stopped)
		if deny := denyIndex(stopEvents, stoppedKey); deny < 0 {
			t.Fatal("stop: no deny was installed during the dispatch")
		}
		refused := keyEvents(stopEvents, owner.EventCredentialRefused, stoppedKey)
		if len(refused) != 1 || refused[0].Error != "stopped" {
			t.Fatalf("stop: credential refusals %+v; want one stopped refusal before staging", refused)
		}

		// Latch during dispatch: the re-admission passes (a latch does not
		// refuse a credential), the page is refused at staging as too large,
		// and the latch takes precedence on the wire.
		latchedKey := h.issue(readerUser)
		reached, open = pauseDispatch(latchedKey)
		h.renew()
		mark = recorder.Mark()
		got = h.conn(calls).goCall(latchedKey, "latched", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
		awaitReached(reached, "latch")
		h.owner.Fence().Latch("p7 latch during dispatch")
		open()
		latched := await(t, got)
		h.hooks.clear()
		refusedCall(t, latched, http.StatusServiceUnavailable, "lease_not_held")
		if latched.Reply.Error.Data.Hint != "owner admission is latched pending reconciliation" || strings.Contains(latched.Body, "unsupported") || strings.Contains(latched.Body, "exceeds") {
			t.Fatalf("latch: want the latched refusal without the size hint: %s", describe(latched))
		}
		var stageRefusals []publication.Event
		for _, event := range recorder.Since(mark) {
			if event.Kind == publication.EventStageRefused && hasKey(event.Keys, publication.CredentialKey(latchedKey)) {
				stageRefusals = append(stageRefusals, event)
			}
		}
		if len(stageRefusals) != 1 || stageRefusals[0].Error != "too_large" {
			t.Fatalf("latch: stage refusals %+v; want the fence's own too_large refusal behind the latched answer", stageRefusals)
		}
		if err := h.owner.Recover(context.Background()); err != nil {
			t.Fatalf("recover after the latch: %v", err)
		}
		if hp := readHealth(t, c); !hp.Serving {
			t.Fatalf("health after recover: %+v", hp)
		}
		ev.write("cells", map[string]any{
			"frameLimit": limit, "control": control, "controlRefusal": tooLarge, "stop": stop, "stopRefusal": call, "stopCredentialRefused": refused,
			"latchRefusal": latched, "latchStageRefusal": stageRefusals,
		})
	})
}

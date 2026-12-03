package owner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// These tests answer the result of a request whose commit was published
// when the owner's release-time re-admission of its bearer finds the
// provider unavailable (R-11). They use the production composition of
// lifetime_test.go over loopback HTTP on a real SQLite store. The test-only
// parts are readmitOutage, a provider wrapper that fails the re-admissions
// of one armed bearer, and keylessCommit, which publishes a write without an
// idempotency key from the owner's trusted AfterAdmission evidence hook.

// withheldLifetime is the fence's frame lifetime in these tests: the bound
// of the re-admissions of a published result.
const withheldLifetime = 3 * time.Second

// withheldSlack bounds scheduling delay on a loaded host when the tests
// compare times with withheldLifetime.
const withheldSlack = 2 * time.Second

// ---- TEST-ONLY provider outage of re-admissions ----

// outageMode is how readmitOutage fails a re-admission.
type outageMode string

const (
	// outageUnavailable answers authn.ErrUnavailable at once.
	outageUnavailable outageMode = "unavailable"
	// outageSlow answers only after the authenticator's 50 ms admission
	// limit expired (it waits for the call's own context), as a provider
	// on a loaded host does.
	outageSlow outageMode = "slow"
)

// readmitOutage is a TEST-ONLY provider wrapper around the fixture's key
// ring. For the one bearer it is armed for, it lets the first
// authentication through to the ring (the transport's admission of the
// request) and fails the later ones (the owner's re-admissions of the
// bearer before its result is released) in its mode, up to failures of
// them (negative: all). After the failures, revoke (when set) revokes the
// bearer's key at the ring, so the ring refuses it definitively; otherwise
// the ring answers again. Every other bearer goes straight to the ring. It
// never admits a bearer the ring refuses.
type readmitOutage struct {
	ring *authnapikey.Provider

	mu       sync.Mutex
	armed    bool
	token    [sha256.Size]byte
	mode     outageMode
	failures int
	revoke   string
	counts   outageCounts
}

// outageCounts is what readmitOutage saw for its armed bearer.
type outageCounts struct {
	// Calls counts every authentication of the bearer, the transport's
	// admission included.
	Calls int `json:"calls"`
	// Failed counts the re-admissions it failed.
	Failed int `json:"failed"`
	// FirstFailure and LastFailure are when the first and the last failed
	// re-admission reached the provider.
	FirstFailure time.Time `json:"firstFailure"`
	LastFailure  time.Time `json:"lastFailure"`
	// Revoked reports that it revoked the bearer's key at the ring.
	Revoked bool `json:"revoked"`
}

func (p *readmitOutage) arm(token string, mode outageMode, failures int, revoke string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed, p.token, p.mode, p.failures, p.revoke, p.counts = true, sha256.Sum256([]byte(token)), mode, failures, revoke, outageCounts{}
}

// disarm stops failing and returns what the armed bearer saw.
func (p *readmitOutage) disarm() outageCounts {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed = false
	return p.counts
}

func (p *readmitOutage) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	p.mu.Lock()
	if !p.armed || sha256.Sum256([]byte(token)) != p.token {
		p.mu.Unlock()
		return p.ring.Authenticate(ctx, token)
	}
	p.counts.Calls++
	readmission := p.counts.Calls > 1
	fail := readmission && (p.failures < 0 || p.counts.Failed < p.failures)
	revoke := ""
	if readmission && !fail && p.revoke != "" {
		revoke, p.revoke, p.counts.Revoked = p.revoke, "", true
	}
	if fail {
		now := time.Now()
		if p.counts.Failed == 0 {
			p.counts.FirstFailure = now
		}
		p.counts.Failed++
		p.counts.LastFailure = now
	}
	mode := p.mode
	p.mu.Unlock()
	if revoke != "" {
		p.ring.Revoke(revoke)
	}
	if fail {
		if mode == outageSlow {
			<-ctx.Done()
			return model.PrincipalRef{}, ctx.Err()
		}
		return model.PrincipalRef{}, authn.ErrUnavailable
	}
	return p.ring.Authenticate(ctx, token)
}

// ---- TEST-ONLY publication without an idempotency key ----

// keylessCommit stands in for a composed method that publishes without an
// idempotency key, as the composed host's auth.stepUp.begin publishes its
// presence challenge (a protected checkpoint). Armed for one bearer's key
// and one method, it runs in the owner's AfterAdmission hook immediately
// before that request dispatches and publishes one new checkpoint through
// the store with the request's own context: the store runs the owner's
// pre-COMMIT check that serveRPC bound for the request before its native
// COMMIT, and the checkpoint is durable. Nothing is simulated; the request
// then answers with its own result.
type keylessCommit struct {
	store driver.CheckpointStore
	lease driver.ActiveLease

	mu         sync.Mutex
	key        publication.Key
	method     string
	checkpoint string
	payload    []byte
	done       chan keylessOutcome
}

// keylessOutcome is the publication keylessCommit made for one request.
type keylessOutcome struct {
	Request    string `json:"request"`
	Checkpoint string `json:"checkpoint"`
	Generation uint64 `json:"generation"`
	Err        string `json:"error,omitempty"`
}

func (k *keylessCommit) arm(key publication.Key, method, checkpoint string, payload []byte) <-chan keylessOutcome {
	done := make(chan keylessOutcome, 1)
	k.mu.Lock()
	k.key, k.method, k.checkpoint, k.payload, k.done = key, method, checkpoint, payload, done
	k.mu.Unlock()
	return done
}

func (k *keylessCommit) disarm() {
	k.mu.Lock()
	k.done = nil
	k.mu.Unlock()
}

// afterAdmission runs on the server goroutine: no testing.T calls.
func (k *keylessCommit) afterAdmission(ctx context.Context, keys []publication.Key, methods []string) {
	k.mu.Lock()
	done, checkpoint, payload := k.done, k.checkpoint, k.payload
	if done == nil || len(methods) != 1 || methods[0] != k.method || !containsKey(keys, k.key) {
		k.mu.Unlock()
		return
	}
	k.done = nil
	k.mu.Unlock()
	outcome := keylessOutcome{Request: publication.RequestFrom(ctx), Checkpoint: checkpoint}
	saved, err := k.store.SaveCheckpoint(ctx, k.lease, checkpoint, 0, payload)
	if err != nil {
		outcome.Err = err.Error()
	}
	outcome.Generation = saved.Generation
	done <- outcome
}

// newWithheldFixture is newLifetimeFixture over a readmitOutage of the
// fixture's key ring, with frame lifetime withheldLifetime. The owner's
// AfterAdmission hook is keylessCommit's (TEST-ONLY), installed before the
// fixture serves any request.
func newWithheldFixture(t *testing.T) (*watchFixture, *readmitOutage, *keylessCommit) {
	t.Helper()
	outage := &readmitOutage{}
	f, _ := newLifetimeFixture(t, lifetimeOptions{
		provider: func(ring *authnapikey.Provider) authn.Provider {
			outage.ring = ring
			return outage
		},
		fence: func(config *publication.Config) { config.FrameLifetime = withheldLifetime },
	})
	checkpoints, ok := f.store.(driver.CheckpointStore)
	if !ok {
		t.Fatalf("store %T has no checkpoints", f.store)
	}
	keyless := &keylessCommit{store: checkpoints, lease: f.lease}
	f.owner.cfg.Hooks.AfterAdmission = keyless.afterAdmission
	return f, outage, keyless
}

// ---- assertions ----

// dispatchedRequest returns the request nonce of the one dispatch of
// method with key recorded after mark, or "" when there is not exactly one
// (the transport refused the request before dispatch).
func dispatchedRequest(events []publication.Event, mark uint64, method string, key publication.Key) string {
	dispatched := eventsAfter(events, mark, func(event publication.Event) bool {
		return event.Source == SourceOwner && event.Kind == EventDispatch && event.Method == method && containsKey(event.Keys, key)
	})
	if len(dispatched) != 1 {
		return ""
	}
	return dispatched[0].Stream
}

// requestOf is dispatchedRequest that requires the dispatch.
func requestOf(t *testing.T, events []publication.Event, mark uint64, method string, key publication.Key) string {
	t.Helper()
	request := dispatchedRequest(events, mark, method, key)
	if request == "" {
		t.Fatalf("dispatches of %s after %d: want exactly one", method, mark)
	}
	return request
}

// reachedCommit reports whether the request of method with key dispatched
// after mark and a commit of it passed the owner's pre-COMMIT check. A
// request that did not was refused before it published anything (the
// transport's or the authorization chain's time limit on a loaded host): a
// harness miss, not the behaviour under test, which the case retries with
// fresh identifiers.
func reachedCommit(f *watchFixture, mark uint64, method string, key publication.Key) bool {
	events := f.recorder.Events()
	request := dispatchedRequest(events, mark, method, key)
	return request != "" && len(commitChecks(events, mark, request)) != 0
}

// caseAttempts bounds the attempts of one case whose request may be refused
// before its commit on a loaded host (reachedCommit).
const caseAttempts = 3

// missed logs a harness miss of attempt, or fails the case after the last.
func missed(t *testing.T, what string, attempt int, reply rpcReply) {
	t.Helper()
	if attempt >= caseAttempts {
		t.Fatalf("%s: no attempt reached its commit; the last answered HTTP %d %s", what, reply.status, reply.raw)
	}
	t.Logf("%s: attempt %d never reached its commit (refused before it on a loaded host): HTTP %d %s; retried with fresh identifiers", what, attempt, reply.status, reply.raw)
}

// requestEvents returns the owner events of kind for request after mark.
func requestEvents(events []publication.Event, mark uint64, kind, request string) []publication.Event {
	return eventsAfter(events, mark, func(event publication.Event) bool {
		return event.Source == SourceOwner && event.Kind == kind && event.Stream == request
	})
}

// fenceFrames returns the fence frame events (stage, admission, write) of
// request after mark.
func fenceFrames(events []publication.Event, mark uint64, request string) []publication.Event {
	return eventsAfter(events, mark, func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Route == RouteRPC && event.Stream == request
	})
}

// commitChecks returns the fence's passed pre-COMMIT checks of request.
func commitChecks(events []publication.Event, mark uint64, request string) []publication.Event {
	return eventsAfter(events, mark, func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Kind == publication.EventCommitChecked && event.Stream == request
	})
}

// withheldAnswer requires the typed committed-outcome control response:
// HTTP 503, the retryable authn_unavailable error with the withheld hint and
// exactly details, no result, and none of the buffered response's headers
// (the JSON transport's nosniff header) or bytes.
func withheldAnswer(t *testing.T, what string, reply rpcReply, details map[string]any, secrets ...string) {
	t.Helper()
	if reply.status != http.StatusServiceUnavailable || reply.Error == nil || reply.Error.Code != -32003 || reply.Error.Data.Code != "authn_unavailable" ||
		!reply.Error.Data.Retryable || reply.Error.Data.Hint != withheldHint || len(reply.Result) != 0 {
		t.Fatalf("%s: HTTP %d %s; want the retryable authn_unavailable committed-outcome answer", what, reply.status, reply.raw)
	}
	if !reflect.DeepEqual(reply.Error.Data.Details, details) {
		t.Fatalf("%s: details %#v; want %#v", what, reply.Error.Data.Details, details)
	}
	if reply.header.Get("Content-Type") != "application/json" || reply.header.Get("Cache-Control") != "no-store" || reply.header.Get("X-Content-Type-Options") != "" {
		t.Fatalf("%s: headers %v; want only the control response's headers", what, reply.header)
	}
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(reply.raw, []byte(secret)) {
			t.Fatalf("%s: the answer carries result data %q: %s", what, secret, reply.raw)
		}
	}
}

// bareUnavailable requires today's bare refusal of an unavailable
// provider: HTTP 503, retryable authn_unavailable, no hint, no details, no
// result.
func bareUnavailable(t *testing.T, what string, reply rpcReply) {
	t.Helper()
	if reply.status != http.StatusServiceUnavailable || reply.Error == nil || reply.Error.Data.Code != "authn_unavailable" || !reply.Error.Data.Retryable ||
		reply.Error.Data.Hint != "" || len(reply.Error.Data.Details) != 0 || len(reply.Result) != 0 {
		t.Fatalf("%s: HTTP %d %s; want the bare retryable authn_unavailable refusal", what, reply.status, reply.raw)
	}
}

// replayed reports whether a result carries the replay marker.
func replayed(t *testing.T, reply rpcReply) bool {
	t.Helper()
	var envelope struct {
		Meta struct {
			Replayed bool `json:"replayed"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(reply.raw, &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.Meta.Replayed
}

// commitRef returns the one result ref of a bead.create receipt.
func commitRef(t *testing.T, what string, reply rpcReply) model.Ref {
	t.Helper()
	var commit model.Commit
	if reply.status != http.StatusOK || reply.Error != nil || json.Unmarshal(reply.Result, &commit) != nil || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
		t.Fatalf("%s: HTTP %d %s; want a bead.create receipt", what, reply.status, reply.raw)
	}
	return commit.Results[0].Ref
}

// beadsTitled counts the beads with title in the store's current snapshot
// (labelled readback, not through the owner).
func beadsTitled(t *testing.T, store driver.Store, title string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	count := 0
	var cursor *driver.Cursor
	for {
		page, err := reader.Query(ctx, driver.Query{Filter: map[string]any{"kind": "bead"}, Limit: 1000, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range page.Items {
			var image struct {
				Fields map[string]any `json:"fields"`
			}
			if json.Unmarshal(row.Body, &image) == nil && image.Fields["title"] == title {
				count++
			}
		}
		if page.NextCursor == nil {
			return count
		}
		cursor = page.NextCursor
	}
}

func headOf(t *testing.T, f *watchFixture) uint64 {
	t.Helper()
	head, err := f.meta().Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// ---- tests ----

// TestPublishedResultClassifier pins what counts as a published result: a
// commit of the request passed the owner's pre-COMMIT check and its
// response carries a result, not an error, and the idempotency key the
// answer reports is the one key of the calls that carry a result, read from
// params._meta as the dispatcher reads it.
func TestPublishedResultClassifier(t *testing.T) {
	const keyA, keyB = "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "1f1e2d3c4b5a69788796a5b4c3d2e1f1"
	cell := func(request string, checked bool) *rpcRequest {
		calls, batch := requestCalls([]byte(request))
		r := &rpcRequest{calls: calls, methods: callMethods(calls), batch: batch}
		if checked {
			r.commitChecked()
		}
		return r
	}
	create := func(id, key string) string {
		meta := `{}`
		if key != "" {
			meta = `{"idempotencyKey":"` + key + `"}`
		}
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"bead.create","params":{"type":"issue","fields":{},"_meta":` + meta + `}}`
	}
	ready := func(id string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"bead.ready","params":{"limit":5}}`
	}
	result := func(id string) string { return `{"jsonrpc":"2.0","id":` + id + `,"result":{"results":[]}}` }
	failure := func(id string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"error":{"code":-32016,"message":"busy","data":{"code":"busy","retryable":true}}}`
	}
	for _, tc := range []struct {
		name      string
		cell      *rpcRequest
		body      string
		published bool
		methods   string
		key       string
	}{
		{name: "keyed result", cell: cell(create("1", keyA), true), body: result("1"), published: true, methods: "bead.create", key: keyA},
		{name: "unkeyed result", cell: cell(create("2", ""), true), body: result("2"), published: true, methods: "bead.create"},
		{name: "unchecked result", cell: cell(create("3", keyA), false), body: result("3")},
		{name: "checked error", cell: cell(create("4", keyA), true), body: failure("4")},
		{name: "read", cell: cell(ready("5"), false), body: result("5")},
		{name: "result and error members", cell: cell(create("6", keyA), true), body: `{"jsonrpc":"2.0","id":6,"result":{},"error":{"code":-32016}}`},
		{name: "null result", cell: cell(create("7", keyA), true), body: `{"jsonrpc":"2.0","id":7,"result":null}`, published: true, methods: "bead.create", key: keyA},
		{name: "malformed body", cell: cell(create("8", keyA), true), body: `{"jsonrpc":"2.0","id":8,"result":`},
		{name: "nil cell", body: result("9")},
		{name: "batch write result", cell: cell("["+ready("1")+","+create(`"w"`, keyA)+"]", true), body: "[" + failure("1") + "," + result(`"w"`) + "]", published: true, methods: "bead.create", key: keyA},
		{name: "batch read result only", cell: cell("["+ready("1")+","+create(`"w"`, keyA)+"]", true), body: "[" + result("1") + "," + failure(`"w"`) + "]", published: true, methods: "bead.ready"},
		{name: "batch two keys", cell: cell("["+create("1", keyA)+","+create("2", keyB)+"]", true), body: "[" + result("1") + "," + result("2") + "]", published: true, methods: "bead.create"},
		{name: "batch one key twice", cell: cell("["+create("1", keyA)+","+ready("2")+"]", true), body: "[" + result("1") + "," + result("2") + "]", published: true, methods: "bead.create,bead.ready", key: keyA},
		{name: "batch errors only", cell: cell("["+create("1", keyA)+"]", true), body: "[" + failure("1") + "]"},
		{name: "malformed batch", cell: cell("["+create("1", keyA)+"]", true), body: "[" + result("1")},
	} {
		got, ok := tc.cell.published([]byte(tc.body))
		if ok != tc.published || got.methods != tc.methods || got.idempotencyKey != tc.key {
			t.Errorf("%s: published = %+v %v; want methods %q key %q published %v", tc.name, got, ok, tc.methods, tc.key, tc.published)
		}
	}
	for _, tc := range []struct {
		name string
		body string
		key  string
	}{
		{"key", create("1", keyA), keyA},
		{"no meta", ready("1"), ""},
		{"no params", `{"jsonrpc":"2.0","id":1,"method":"bead.ready"}`, ""},
		{"null params", `{"jsonrpc":"2.0","id":1,"method":"bead.ready","params":null}`, ""},
		{"positional params", `{"jsonrpc":"2.0","id":1,"method":"bead.ready","params":[1,2]}`, ""},
		{"non-string key", `{"jsonrpc":"2.0","id":1,"method":"bead.create","params":{"_meta":{"idempotencyKey":7}}}`, ""},
		{"key beside a bad member", `{"jsonrpc":"2.0","id":1,"method":"bead.create","params":{"_meta":{"idempotencyKey":"` + keyA + `","dryRun":"yes"}}}`, keyA},
	} {
		calls, _ := requestCalls([]byte(tc.body))
		if len(calls) != 1 || calls[0].idempotencyKey != tc.key {
			t.Errorf("%s: calls %+v; want one call with key %q", tc.name, calls, tc.key)
		}
	}
	var none *rpcRequest
	none.commitChecked()
	if requestCell(context.Background()) != nil {
		t.Fatal("a context without a request cell returned one")
	}
}

// TestPublishedResultIsWithheldWithItsOutcome: a keyed bead.create commits,
// then every re-admission of its bearer finds the provider unavailable,
// answering at once or only after the authenticator's 50 ms limit. The
// owner keeps re-admitting it with backoff beyond the fixed count of a read,
// within the frame's lifetime, then answers the typed committed-outcome
// control response with the request's idempotency key instead of a bare
// retryable refusal: no result bytes or buffered headers, no frame staged,
// and the withheld result traced. Once the provider recovers, a replay with
// the same key returns the receipt, and exactly one bead exists.
func TestPublishedResultIsWithheldWithItsOutcome(t *testing.T) {
	f, outage, _ := newWithheldFixture(t)
	writer := f.token(watchAgent)
	key := publication.CredentialKey(writer)
	for _, mode := range []outageMode{outageUnavailable, outageSlow} {
		t.Run(string(mode), func(t *testing.T) {
			var (
				reply       rpcReply
				counts      outageCounts
				title, idem string
				params      map[string]any
				headBefore  uint64
				mark        uint64
			)
			for attempt := 1; ; attempt++ {
				title = fmt.Sprintf("r11 withheld keyed %s %d", mode, attempt)
				idem = idempotencyKey(title)
				params = map[string]any{"type": "issue", "fields": map[string]any{"title": title}}
				headBefore, mark = headOf(t, f), f.recorder.Mark()
				outage.arm(writer, mode, -1, "")
				reply = f.call(writer, "bead.create", params, idem)
				counts = outage.disarm()
				if reachedCommit(f, mark, "bead.create", key) {
					break
				}
				missed(t, "bead.create", attempt, reply)
			}
			withheldAnswer(t, "bead.create", reply, map[string]any{"outcome": "committed", "idempotencyKey": idem}, title)

			events := f.recorder.Events()
			request := requestOf(t, events, mark, "bead.create", key)
			refused := requestEvents(events, mark, EventCredentialRefused, request)
			withheld := requestEvents(events, mark, EventResultWithheld, request)
			if len(refused) != 1 || refused[0].Error != "authn_unavailable" || len(withheld) != 1 || withheld[0].Seq < refused[0].Seq {
				t.Fatalf("credential refusals %+v and withheld results %+v; want one authn_unavailable refusal, then one withheld result", refused, withheld)
			}
			if w := withheld[0]; w.Route != RouteRPC || w.Sequence != 1 || w.Method != "bead.create" || w.Detail != idem || w.Error != "authn_unavailable" || !containsKey(w.Keys, key) {
				t.Fatalf("withheld result %+v", w)
			}
			if frames := fenceFrames(events, mark, request); len(frames) != 0 {
				t.Fatalf("the withheld result reached the fence: %+v", frames)
			}
			// Kept re-admitting beyond the fixed count, until the frame's
			// lifetime ran out and never past it.
			waited := time.Duration(withheld[0].WaitNanos)
			if counts.Failed <= readmitAttempts || counts.Calls != 1+counts.Failed || waited < withheldLifetime || waited > withheldLifetime+withheldSlack ||
				counts.LastFailure.Sub(counts.FirstFailure) > withheldLifetime+withheldSlack {
				t.Fatalf("re-admissions %+v over %v; want more than %d failed attempts, all within the %v frame lifetime", counts, waited, readmitAttempts, withheldLifetime)
			}
			headAfter := headOf(t, f)
			if headAfter <= headBefore {
				t.Fatalf("the withheld request's commit is not durable: head %d -> %d", headBefore, headAfter)
			}
			if ends := sessionEnds(events, mark, key); len(ends) != 0 {
				t.Fatalf("an unavailable provider ended the credential's session: %+v", ends)
			}

			// The provider recovered: the same request and key read the receipt.
			again := f.call(writer, "bead.create", params, idem)
			for resend := 1; resend <= 2 && bareRetryable(again); resend++ {
				t.Logf("replay: resend %d with the same key after a bare retryable refusal (load): HTTP %d %s", resend, again.status, again.raw)
				again = f.call(writer, "bead.create", params, idem)
			}
			ref := commitRef(t, "replay", again)
			if !replayed(t, again) {
				t.Fatalf("the replay with the same key was not a replay: %s", again.raw)
			}
			if bytes.Contains(reply.raw, []byte(ref.ID)) {
				t.Fatalf("the withheld answer carries the created ref %s: %s", ref.ID, reply.raw)
			}
			if head := headOf(t, f); head != headAfter {
				t.Fatalf("the replay committed again: head %d -> %d", headAfter, head)
			}
			if n := beadsTitled(t, f.store, title); n != 1 {
				t.Fatalf("%d beads titled %q; want exactly one", n, title)
			}
		})
	}
}

// bareRetryable reports a refusal before anything was published: retryable,
// no hint, no details, no result (the transport's or the authorization
// chain's time limit on a loaded host).
func bareRetryable(reply rpcReply) bool {
	return reply.Error != nil && reply.Error.Data.Retryable && reply.Error.Data.Hint == "" && len(reply.Error.Data.Details) == 0 && len(reply.Result) == 0
}

// TestPublishedResultRecoversWithinTheFrameDeadline: re-admissions that
// stay unavailable for twice the fixed count of a read are retried, and the
// result is released once the provider admits the bearer again.
func TestPublishedResultRecoversWithinTheFrameDeadline(t *testing.T) {
	f, outage, _ := newWithheldFixture(t)
	writer := f.token(watchAgent)
	key := publication.CredentialKey(writer)
	var (
		reply  rpcReply
		counts outageCounts
		title  string
		mark   uint64
	)
	for attempt := 1; ; attempt++ {
		title = fmt.Sprintf("r11 recovered %d", attempt)
		mark = f.recorder.Mark()
		outage.arm(writer, outageUnavailable, 2*readmitAttempts, "")
		reply = f.call(writer, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}}, idempotencyKey(title))
		counts = outage.disarm()
		if reachedCommit(f, mark, "bead.create", key) {
			break
		}
		missed(t, "bead.create", attempt, reply)
	}
	commitRef(t, "bead.create after the provider recovered", reply)
	if replayed(t, reply) || counts.Failed != 2*readmitAttempts || counts.Calls != 2+counts.Failed {
		t.Fatalf("re-admissions %+v; want %d failures, then the admission that released the result", counts, 2*readmitAttempts)
	}
	events := f.recorder.Events()
	request := requestOf(t, events, mark, "bead.create", key)
	if refused := requestEvents(events, mark, EventCredentialRefused, request); len(refused) != 0 {
		t.Fatalf("a recovered re-admission was refused: %+v", refused)
	}
	if withheld := requestEvents(events, mark, EventResultWithheld, request); len(withheld) != 0 {
		t.Fatalf("a recovered result was withheld: %+v", withheld)
	}
	if n := beadsTitled(t, f.store, title); n != 1 {
		t.Fatalf("%d beads titled %q; want exactly one", n, title)
	}
}

// TestWithheldResultControls keeps every other answer: a read whose
// re-admission is unavailable gets today's bare retryable refusal after the
// fixed count; a definitive refusal (the key revoked at its first
// re-admission, or during the backoff) gets 401 as before, even after a
// published commit; and a publication without an idempotency key still gets
// the committed outcome, without a key.
func TestWithheldResultControls(t *testing.T) {
	f, outage, keyless := newWithheldFixture(t)

	t.Run("read", func(t *testing.T) {
		reader := f.token(watchUser)
		headBefore := headOf(t, f)
		mark := f.recorder.Mark()
		outage.arm(reader, outageUnavailable, -1, "")
		reply := f.call(reader, "bead.ready", map[string]any{"limit": 50}, "")
		counts := outage.disarm()
		bareUnavailable(t, "bead.ready", reply)
		if counts.Calls != 1+readmitAttempts {
			t.Fatalf("re-admissions %+v; want the fixed %d attempts of a read", counts, readmitAttempts)
		}
		events := f.recorder.Events()
		request := requestOf(t, events, mark, "bead.ready", publication.CredentialKey(reader))
		if refused := requestEvents(events, mark, EventCredentialRefused, request); len(refused) != 1 || refused[0].Error != "authn_unavailable" {
			t.Fatalf("credential refusals %+v", refused)
		}
		if withheld := requestEvents(events, mark, EventResultWithheld, request); len(withheld) != 0 {
			t.Fatalf("a read's result was reported withheld: %+v", withheld)
		}
		if head := headOf(t, f); head != headBefore {
			t.Fatalf("the refused read moved the head %d -> %d", headBefore, head)
		}
	})

	for _, tc := range []struct {
		name     string
		failures int
	}{{"revoked", 0}, {"revoked during backoff", 2 * readmitAttempts}} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				reply      rpcReply
				counts     outageCounts
				title      string
				token      string
				headBefore uint64
				mark       uint64
			)
			for attempt := 1; ; attempt++ {
				// A fresh key each attempt: the armed outage revokes it.
				issued, err := f.keys.Issue(watchAgent, time.Now().Add(time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				token, title = issued.Token, fmt.Sprintf("r11 %s %d", tc.name, attempt)
				headBefore, mark = headOf(t, f), f.recorder.Mark()
				outage.arm(token, outageUnavailable, tc.failures, issued.ID)
				reply = f.call(token, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}}, idempotencyKey(title))
				counts = outage.disarm()
				if reachedCommit(f, mark, "bead.create", publication.CredentialKey(token)) {
					break
				}
				missed(t, "bead.create", attempt, reply)
			}
			if reply.status != http.StatusUnauthorized || reply.Error == nil || reply.Error.Data.Code != "unauthenticated" || reply.Error.Data.Retryable ||
				len(reply.Error.Data.Details) != 0 || len(reply.Result) != 0 || reply.header.Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("revoked bearer: HTTP %d %s; want the typed 401 unauthenticated refusal", reply.status, reply.raw)
			}
			if !counts.Revoked || counts.Failed != tc.failures {
				t.Fatalf("re-admissions %+v; want %d failures, then the revoke", counts, tc.failures)
			}
			events := f.recorder.Events()
			request := requestOf(t, events, mark, "bead.create", publication.CredentialKey(token))
			if refused := requestEvents(events, mark, EventCredentialRefused, request); len(refused) != 1 || refused[0].Error != "unauthenticated" {
				t.Fatalf("credential refusals %+v", refused)
			}
			if withheld := requestEvents(events, mark, EventResultWithheld, request); len(withheld) != 0 {
				t.Fatalf("a definitive refusal was reported withheld: %+v", withheld)
			}
			// The commit published before the refusal: answered as before.
			if head := headOf(t, f); head <= headBefore || beadsTitled(t, f.store, title) != 1 {
				t.Fatalf("the refused request's commit: head %d -> %d, %d beads", headBefore, head, beadsTitled(t, f.store, title))
			}
		})
	}

	t.Run("publication without a key", func(t *testing.T) {
		writer := f.token(watchAgent)
		key := publication.CredentialKey(writer)
		var (
			reply   rpcReply
			counts  outageCounts
			outcome keylessOutcome
			mark    uint64
		)
		for attempt := 1; ; attempt++ {
			checkpoint := fmt.Sprintf("test.owner.r11/keyless/%d", attempt)
			mark = f.recorder.Mark()
			done := keyless.arm(key, "rpc.discover", checkpoint, []byte(`{"challenge":"r11-keyless"}`))
			outage.arm(writer, outageUnavailable, -1, "")
			reply = f.call(writer, "rpc.discover", map[string]any{}, "")
			counts = outage.disarm()
			keyless.disarm()
			select {
			case outcome = <-done:
			default:
				outcome = keylessOutcome{}
			}
			if outcome.Request != "" && reachedCommit(f, mark, "rpc.discover", key) {
				break
			}
			missed(t, "rpc.discover", attempt, reply)
		}
		if outcome.Err != "" || outcome.Generation != 1 {
			t.Fatalf("keyless publication: %+v", outcome)
		}
		withheldAnswer(t, "rpc.discover after a keyless publication", reply, map[string]any{"outcome": "committed"}, "openrpc", "r11-keyless")
		events := f.recorder.Events()
		request := requestOf(t, events, mark, "rpc.discover", key)
		if outcome.Request != request {
			t.Fatalf("the keyless publication ran for request %s, not %s", outcome.Request, request)
		}
		withheld := requestEvents(events, mark, EventResultWithheld, request)
		if len(withheld) != 1 || withheld[0].Method != "rpc.discover" || withheld[0].Detail != "" || counts.Failed <= readmitAttempts {
			t.Fatalf("withheld results %+v after re-admissions %+v", withheld, counts)
		}
		saved, err := keyless.store.LoadCheckpoint(f.ctx, outcome.Checkpoint)
		if err != nil || saved.Generation != 1 || string(saved.Payload) != `{"challenge":"r11-keyless"}` {
			t.Fatalf("the keyless publication is not durable exactly once: %+v %v", saved, err)
		}
	})
}

// TestWithheldAnswerIsCatalogFramed: the committed-outcome answer passes the
// composition's error catalog unchanged (never internal_error), with the
// unavailable code's JSON-RPC code and retry flag.
func TestWithheldAnswerIsCatalogFramed(t *testing.T) {
	f := newWatchFixture(t)
	for _, key := range []string{idempotencyKey("r11-catalog"), ""} {
		recorder := &statusRecorder{header: http.Header{}}
		f.owner.answerWithheld(recorder, key)
		var wire struct {
			ID    json.RawMessage `json:"id"`
			Error struct {
				Code int             `json:"code"`
				Data model.ErrorData `json:"data"`
			} `json:"error"`
		}
		if err := json.Unmarshal(recorder.body.Bytes(), &wire); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"outcome": "committed"}
		if key != "" {
			want["idempotencyKey"] = key
		}
		if recorder.status != http.StatusServiceUnavailable || string(wire.ID) != "null" || wire.Error.Code != -32003 || wire.Error.Data.Code != "authn_unavailable" ||
			!wire.Error.Data.Retryable || wire.Error.Data.Hint != withheldHint || !reflect.DeepEqual(wire.Error.Data.Details, want) {
			t.Fatalf("answer with key %q: HTTP %d %s", key, recorder.status, recorder.body.Bytes())
		}
	}
	if errors.Is(authn.ErrUnavailable, authn.ErrUnauthenticated) || definitive(authn.ErrUnavailable) {
		t.Fatal("an unavailable provider is classified as a definitive refusal")
	}
}

// statusRecorder is a minimal http.ResponseWriter.
type statusRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *statusRecorder) Header() http.Header { return r.header }

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(p)
}

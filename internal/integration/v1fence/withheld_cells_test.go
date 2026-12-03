package v1fence_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// r11CellName names the evidence of TestCommittedWithheldCells.
const r11CellName = "R11-committed-withheld"

// r11Hint is the owner's hint of a published result whose bearer could not
// be re-admitted (owner answerWithheld).
const r11Hint = "commit published; its result was withheld because the credential could not be re-admitted; replay a keyed write with the same idempotency key to read its result; do not resend an unkeyed write"

// r11FixedAttempts is the owner's fixed count of re-admission attempts of a
// result that published nothing (owner readmitAttempts).
const r11FixedAttempts = 3

// r11Attempts bounds the attempts of one case whose request may be refused
// before its commit on a loaded host (r11Case.reachedCommit).
const r11Attempts = 3

// ---- TEST-ONLY provider outage of re-admissions ----

// r11Mode is how r11Outage fails a re-admission.
type r11Mode string

const (
	// r11Unavailable answers authn.ErrUnavailable at once.
	r11Unavailable r11Mode = "unavailable"
	// r11Slow answers only after authn.Admit's 50 ms provider limit
	// expired (it waits for the call's own context), as a provider on a
	// loaded host does.
	r11Slow r11Mode = "slow"
)

// r11Outage is a TEST-ONLY provider wrapper around the host's fixture key
// ring. For the one bearer it is armed for, it lets the first
// authentication through to the ring (the transport's admission of the
// request) and fails the later ones (the owner's re-admissions of the
// bearer before it releases the result) in its mode, up to failures of them
// (negative: all). After the failures, revoke (when set) revokes the
// bearer's key at the ring, which then refuses it definitively. Every other
// bearer goes straight to the ring, and it never admits a bearer the ring
// refuses.
type r11Outage struct {
	ring *authnapikey.Provider

	mu       sync.Mutex
	armed    bool
	token    [sha256.Size]byte
	mode     r11Mode
	failures int
	revoke   string
	counts   r11Counts
}

// r11Counts is what r11Outage saw for its armed bearer.
type r11Counts struct {
	Mode         r11Mode   `json:"mode"`
	Calls        int       `json:"calls"`
	Failed       int       `json:"failedReadmissions"`
	FirstFailure time.Time `json:"firstFailure"`
	LastFailure  time.Time `json:"lastFailure"`
	Revoked      bool      `json:"revoked"`
}

func (p *r11Outage) arm(token string, mode r11Mode, failures int, revoke string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed, p.token, p.mode, p.failures, p.revoke, p.counts = true, sha256.Sum256([]byte(token)), mode, failures, revoke, r11Counts{Mode: mode}
}

func (p *r11Outage) disarm() r11Counts {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed = false
	return p.counts
}

func (p *r11Outage) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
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
		now := time.Now().UTC()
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
		if mode == r11Slow {
			<-ctx.Done()
			return model.PrincipalRef{}, ctx.Err()
		}
		return model.PrincipalRef{}, authn.ErrUnavailable
	}
	return p.ring.Authenticate(ctx, token)
}

// ---- TEST-ONLY publication without an idempotency key ----

// r11Publication stands in for a composed method that publishes without an
// idempotency key, as the composed host's auth.stepUp.begin publishes its
// presence challenge (a protected checkpoint). Armed for one bearer's key
// and one method, it runs in the owner's AfterAdmission hook (the host's
// interceptor) immediately before that request dispatches, and publishes
// one new checkpoint through the host's store with the request's own
// context: the store runs the owner's pre-COMMIT check that the owner bound
// for the request before its native COMMIT, and the checkpoint is durable.
// Nothing is simulated; the request then answers with its own result.
type r11Publication struct {
	store fullStore
	lease driver.ActiveLease

	mu         sync.Mutex
	key        publication.Key
	method     string
	checkpoint string
	payload    []byte
	done       chan r11Published
}

// r11Published is the publication r11Publication made for one request.
type r11Published struct {
	Request    string `json:"request"`
	Checkpoint string `json:"checkpoint"`
	Generation uint64 `json:"generation"`
	Err        string `json:"error,omitempty"`
}

func (p *r11Publication) arm(key publication.Key, method, checkpoint string, payload []byte) <-chan r11Published {
	done := make(chan r11Published, 1)
	p.mu.Lock()
	p.key, p.method, p.checkpoint, p.payload, p.done = key, method, checkpoint, payload, done
	p.mu.Unlock()
	return done
}

func (p *r11Publication) disarm() {
	p.mu.Lock()
	p.done = nil
	p.mu.Unlock()
}

// afterAdmission runs on the server goroutine: no testing.T calls.
func (p *r11Publication) afterAdmission(ctx context.Context, keys []publication.Key, methods []string) {
	p.mu.Lock()
	done, checkpoint, payload := p.done, p.checkpoint, p.payload
	if done == nil || len(methods) != 1 || methods[0] != p.method || !hasKey(keys, p.key) {
		p.mu.Unlock()
		return
	}
	p.done = nil
	p.mu.Unlock()
	out := r11Published{Request: publication.RequestFrom(ctx), Checkpoint: checkpoint}
	saved, err := p.store.SaveCheckpoint(ctx, p.lease, checkpoint, 0, payload)
	if err != nil {
		out.Err = err.Error()
	}
	out.Generation = saved.Generation
	done <- out
}

// ---- the cell ----

// r11Case is one case of the cell: what its request was and what the owner
// and the store did with it.
type r11Case struct {
	Case            string              `json:"case"`
	Attempts        int                 `json:"attempts"`
	Request         string              `json:"request"`
	IdempotencyKey  string              `json:"idempotencyKey,omitempty"`
	Answer          wireCall            `json:"answer"`
	Outage          r11Counts           `json:"outage"`
	RequestEvents   []publication.Event `json:"requestEvents"`
	Before          readback            `json:"readbackBefore"`
	After           readback            `json:"readbackAfter"`
	Classified      map[string]any      `json:"clientClassifier,omitempty"`
	Replay          *wireCall           `json:"replay,omitempty"`
	AfterReplay     *readback           `json:"readbackAfterReplay,omitempty"`
	BeadsTitled     *int                `json:"beadsTitled,omitempty"`
	Published       *r11Published       `json:"keylessPublication,omitempty"`
	CheckpointAfter *uint64             `json:"checkpointGeneration,omitempty"`
}

// r11Cell is one engine's run of the cell.
type r11Cell struct {
	t        *testing.T
	h        *host
	recorder *publication.Recorder
	c        *conn
	direct   driver.Store
	outage   *r11Outage
	keyless  *r11Publication
}

// requestEvents returns every owner event of request and the fence's commit
// events of it, recorded after mark.
func (c *r11Cell) requestEvents(mark uint64, request string) []publication.Event {
	var out []publication.Event
	for _, event := range c.recorder.Since(mark) {
		if event.Stream == request && (event.Source == owner.SourceOwner || event.Source == publication.SourceFence) {
			out = append(out, event)
		}
	}
	return out
}

// dispatched returns the request nonce of the one dispatch of method with
// key after mark, or "" when there is not exactly one (the transport refused
// the request before dispatch).
func (c *r11Cell) dispatched(mark uint64, method string, key publication.Key) string {
	var requests []string
	for _, event := range ownerEventsOf(c.recorder.Since(mark), owner.EventDispatch) {
		if event.Method == method && hasKey(event.Keys, key) {
			requests = append(requests, event.Stream)
		}
	}
	if len(requests) != 1 {
		return ""
	}
	return requests[0]
}

// reachedCommit reports whether the request of method with key dispatched
// after mark and a commit of it passed the owner's pre-COMMIT check. A
// request that did not was refused before it published anything (the
// transport's or the authorization chain's time limit on a loaded host): a
// harness miss, not the behaviour under test; the case retries it with
// fresh identifiers, logged.
func (c *r11Cell) reachedCommit(mark uint64, method string, key publication.Key) (string, bool) {
	request := c.dispatched(mark, method, key)
	if request == "" {
		return "", false
	}
	return request, countWhere(c.recorder.Since(mark), func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Kind == publication.EventCommitChecked && event.Stream == request
	}) != 0
}

func (c *r11Cell) missed(what string, attempt int, call wireCall) {
	c.t.Helper()
	if attempt >= r11Attempts {
		c.t.Fatalf("%s: no attempt reached its commit; the last: %s", what, describe(call))
	}
	c.t.Logf("%s: attempt %d never reached its commit (refused before it on a loaded host): %s; retried with fresh identifiers", what, attempt, describe(call))
}

// withheld requires the typed committed-outcome control response on the
// socket: HTTP 503, the retryable authn_unavailable error (JSON-RPC -32003,
// id null) with the owner's withheld hint and exactly details, no result,
// no replay marker, none of the buffered response's headers (the JSON
// transport's nosniff header) and none of secrets.
func (c *r11Cell) withheld(what string, call wireCall, details map[string]any, secrets ...string) {
	c.t.Helper()
	t := c.t
	reply := call.Reply
	if call.Status != http.StatusServiceUnavailable || reply.Error == nil || reply.Error.Code != -32003 || reply.code() != "authn_unavailable" ||
		!reply.Error.Data.Retryable || reply.Error.Data.Hint != r11Hint || len(reply.Result) != 0 || reply.Meta.Replayed {
		t.Fatalf("%s: %s; want the retryable authn_unavailable committed-outcome answer", what, describe(call))
	}
	if !reflect.DeepEqual(reply.Error.Data.Details, details) {
		t.Fatalf("%s: details %#v; want %#v", what, reply.Error.Data.Details, details)
	}
	if !strings.Contains(call.Body, `"id":null`) || call.Header.Get("Content-Type") != "application/json" || call.Header.Get("Cache-Control") != "no-store" ||
		call.Header.Get("X-Content-Type-Options") != "" {
		t.Fatalf("%s: %v %s; want only the control response's headers and id null", what, call.Header, call.Body)
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(call.Body, secret) {
			t.Fatalf("%s: the answer carries result data %q: %s", what, secret, call.Body)
		}
	}
}

// withheldTrace requires the owner's trace of a withheld result: one
// authn_unavailable credential refusal of the request's frame, then one
// withheld result naming method and key, and no frame of the request at the
// fence. It returns the withheld result event.
func (c *r11Cell) withheldTrace(what string, events []publication.Event, method, key string, credential publication.Key) publication.Event {
	c.t.Helper()
	var refused, withheld []publication.Event
	for _, event := range events {
		switch {
		case event.Source == owner.SourceOwner && event.Kind == owner.EventCredentialRefused:
			refused = append(refused, event)
		case event.Source == owner.SourceOwner && event.Kind == owner.EventResultWithheld:
			withheld = append(withheld, event)
		case event.Source == publication.SourceFence && event.Route == owner.RouteRPC:
			c.t.Fatalf("%s: the withheld result reached the fence: %+v", what, event)
		}
	}
	if len(refused) != 1 || refused[0].Error != "authn_unavailable" || len(withheld) != 1 || withheld[0].Seq < refused[0].Seq {
		c.t.Fatalf("%s: credential refusals %+v and withheld results %+v; want one authn_unavailable refusal, then one withheld result", what, refused, withheld)
	}
	if w := withheld[0]; w.Route != owner.RouteRPC || w.Sequence != 1 || w.Method != method || w.Detail != key || w.Error != "authn_unavailable" || !hasKey(w.Keys, credential) {
		c.t.Fatalf("%s: withheld result %+v", what, w)
	}
	return withheld[0]
}

// beadsTitled counts the beads with title through the independent readback
// handle.
func (c *r11Cell) beadsTitled(title string) int {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	meta, err := c.direct.Meta(ctx)
	if err != nil {
		c.t.Fatal(err)
	}
	reader, err := c.direct.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		c.t.Fatal(err)
	}
	defer reader.Close()
	count := 0
	var cursor *driver.Cursor
	for {
		page, err := reader.Query(ctx, driver.Query{Filter: map[string]any{"kind": "bead"}, Limit: 1000, Cursor: cursor})
		if err != nil {
			c.t.Fatal(err)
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

// classified runs the cell harness's own transient classifier (setupCall)
// on an answer: a client that resends only bare time-limit refusals.
func classified(call wireCall) map[string]any {
	code, retryable, reason := classifyTransient(call)
	return map[string]any{"code": code, "resent": retryable, "reason": reason}
}

// TestCommittedWithheldCells (R-11) answers the result of a request whose
// commit was published when the owner's release-time re-admission of its
// bearer finds the provider unavailable, on both engines through the public
// loopback route with the K2 frame lifetime. The provider is the TEST-ONLY
// r11Outage view of the host's key ring.
//
//   - keyed (unavailable, slow): a keyed bead.create commits, then every
//     re-admission of its bearer is unavailable, answered at once or only
//     after authn.Admit's 50 ms limit. The owner keeps re-admitting beyond
//     the fixed count, within the frame's lifetime, then answers HTTP 503
//     authn_unavailable, retryable, with details {"outcome":"committed",
//     "idempotencyKey":<key>} and the withheld hint, carrying no result, and
//     traces the withheld result. The cell's own transient classifier does
//     not resend it. Once the provider recovers, a replay with the same key
//     returns the receipt (replayed), the head does not move and exactly
//     one bead exists;
//   - keyless: the request publishes a checkpoint without an idempotency
//     key (r11Publication), then answers rpc.discover's result: the owner
//     answers the committed outcome without a key;
//   - read: bead.ready with every re-admission unavailable keeps the bare
//     retryable refusal after the fixed count; nothing changed;
//   - revoked: a keyed bead.create whose key is revoked at its first
//     re-admission keeps the 401 unauthenticated refusal, though its commit
//     published.
func TestCommittedWithheldCells(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, r11CellName, e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		outage := &r11Outage{}
		h := newHost(t, e, floor, recorder, hostOptions{provider: func(ring *authnapikey.Provider) authn.Provider {
			outage.ring = ring
			return outage
		}})
		keyless := &r11Publication{store: h.store, lease: h.lease}
		h.hooks.setAdmission(keyless.afterAdmission)
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := &r11Cell{t: t, h: h, recorder: recorder, c: h.conn(calls), direct: directStore(t, e), outage: outage, keyless: keyless}
		cfg := h.owner.Fence().Config()
		results := map[string]any{"frameLifetime": cfg.FrameLifetime.String(), "fixedReadmissionAttempts": r11FixedAttempts, "hint": r11Hint}
		var cases []r11Case
		ev.attachValue("cases", func() any { return cases })
		ev.write("cell", results)

		by := worker("r11")
		writer := h.issue(by)
		for _, mode := range []r11Mode{r11Unavailable, r11Slow} {
			cases = append(cases, c.keyed(mode, by, writer, cfg.FrameLifetime))
		}
		cases = append(cases, c.keylessPublication(writer, cfg.FrameLifetime), c.read(), c.revoked(by))
		ev.note("provider: TEST-ONLY r11Outage view of the host's fixture key ring; it admits the transport's first authentication of the armed bearer and fails its re-admissions (unavailable at once, or after authn.Admit's 50 ms limit), or revokes its key at the ring")
		ev.note("keyless: TEST-ONLY r11Publication in the owner's AfterAdmission hook publishes one checkpoint through the host's store with the request's own context, so the owner's bound pre-COMMIT check runs; it stands in for a composed method that publishes without an idempotency key")
		ev.note("readback: head and receipts through an independent store handle on the engine's direct DSN")
	})
}

// keyed runs the keyed case in mode.
func (c *r11Cell) keyed(mode r11Mode, by model.PrincipalRef, writer string, lifetime time.Duration) r11Case {
	t, h := c.t, c.h
	t.Helper()
	what := "keyed/" + string(mode)
	key := publication.CredentialKey(writer)
	var (
		record r11Case
		params map[string]any
		meta   map[string]any
		title  string
		mark   uint64
	)
	for attempt := 1; ; attempt++ {
		title = fmt.Sprintf("r11 keyed %s %s %d", mode, nonce(), attempt)
		record = r11Case{Case: what, Attempts: attempt, IdempotencyKey: idem(title)}
		params = map[string]any{"type": "issue", "fields": map[string]any{"title": title}}
		meta = map[string]any{"project": project, "idempotencyKey": record.IdempotencyKey, "return": "full"}
		h.renew()
		record.Before = directReadback(t, c.direct, by, "bead.create", record.IdempotencyKey)
		mark = c.recorder.Mark()
		c.outage.arm(writer, mode, -1, "")
		record.Answer = c.c.call(writer, what, "bead.create", params, meta)
		record.Outage = c.outage.disarm()
		var reached bool
		if record.Request, reached = c.reachedCommit(mark, "bead.create", key); reached {
			break
		}
		c.missed(what, attempt, record.Answer)
	}
	c.withheld(what, record.Answer, map[string]any{"outcome": "committed", "idempotencyKey": record.IdempotencyKey}, title)
	record.RequestEvents = c.requestEvents(mark, record.Request)
	withheld := c.withheldTrace(what, record.RequestEvents, "bead.create", record.IdempotencyKey, key)
	// Kept re-admitting beyond the fixed count, until the frame's lifetime
	// ran out and never past it (a loaded host's scheduling slack aside).
	waited := time.Duration(withheld.WaitNanos)
	if o := record.Outage; o.Failed <= r11FixedAttempts || o.Calls != 1+o.Failed || waited < lifetime || waited > lifetime+5*time.Second ||
		o.LastFailure.Sub(o.FirstFailure) > lifetime+5*time.Second {
		t.Fatalf("%s: re-admissions %+v over %v; want more than %d failed attempts, all within the %v frame lifetime", what, o, waited, r11FixedAttempts, lifetime)
	}
	record.After = directReadback(t, c.direct, by, "bead.create", record.IdempotencyKey)
	if record.Before.Receipt || !record.After.Receipt || record.After.Head <= record.Before.Head {
		t.Fatalf("%s: readback %+v -> %+v; want the request's commit and receipt durable", what, record.Before, record.After)
	}
	// A client that resends only bare time-limit refusals does not resend it.
	record.Classified = classified(record.Answer)
	if code, resent, reason := classifyTransient(record.Answer); code != "authn_unavailable" || resent || !strings.Contains(reason, "hint or details") {
		t.Fatalf("%s: the cell's transient classifier would resend the withheld answer: %v", what, record.Classified)
	}

	// The provider recovered: the same request and key read the receipt.
	h.renew()
	replay := c.c.call(writer, what+"/replay", "bead.create", params, meta)
	for resend := 1; resend <= 2 && r11Bare(replay); resend++ {
		t.Logf("%s: replay resend %d with the same key after a bare retryable refusal (load): %s", what, resend, describe(replay))
		h.renew()
		replay = c.c.call(writer, what+"/replay", "bead.create", params, meta)
	}
	record.Replay = &replay
	ref := createdBead(t, replay)
	if !replay.Reply.Meta.Replayed {
		t.Fatalf("%s: the replay with the same key is not a replay: %s", what, describe(replay))
	}
	if strings.Contains(record.Answer.Body, ref) {
		t.Fatalf("%s: the withheld answer carries the created bead %s", what, ref)
	}
	afterReplay := directReadback(t, c.direct, by, "bead.create", record.IdempotencyKey)
	record.AfterReplay = &afterReplay
	if afterReplay.Head != record.After.Head {
		t.Fatalf("%s: the replay committed again: head %d -> %d", what, record.After.Head, afterReplay.Head)
	}
	n := c.beadsTitled(title)
	record.BeadsTitled = &n
	if n != 1 {
		t.Fatalf("%s: %d beads titled %q; want exactly one", what, n, title)
	}
	return record
}

// r11Bare reports a refusal before anything was published: retryable, no
// hint, no details, no result.
func r11Bare(call wireCall) bool {
	data := call.Reply.Error
	return data != nil && data.Data.Retryable && data.Data.Hint == "" && len(data.Data.Details) == 0 && len(call.Reply.Result) == 0
}

// keylessPublication runs the keyless case.
func (c *r11Cell) keylessPublication(writer string, lifetime time.Duration) r11Case {
	t, h := c.t, c.h
	t.Helper()
	const what = "keyless"
	key := publication.CredentialKey(writer)
	payload := []byte(`{"challenge":"r11-keyless"}`)
	var (
		record    r11Case
		published r11Published
		mark      uint64
	)
	for attempt := 1; ; attempt++ {
		record = r11Case{Case: what, Attempts: attempt}
		checkpoint := "test.v1fence.r11/keyless/" + nonce()
		h.renew()
		mark = c.recorder.Mark()
		done := c.keyless.arm(key, "rpc.discover", checkpoint, payload)
		c.outage.arm(writer, r11Unavailable, -1, "")
		record.Answer = c.c.call(writer, what, "rpc.discover", map[string]any{}, nil)
		record.Outage = c.outage.disarm()
		c.keyless.disarm()
		published = r11Published{}
		select {
		case published = <-done:
		default:
		}
		var reached bool
		if record.Request, reached = c.reachedCommit(mark, "rpc.discover", key); reached && published.Request == record.Request {
			break
		}
		c.missed(what, attempt, record.Answer)
	}
	record.Published = &published
	if published.Err != "" || published.Generation != 1 {
		t.Fatalf("%s: the keyless publication: %+v", what, published)
	}
	c.withheld(what, record.Answer, map[string]any{"outcome": "committed"}, "openrpc", "r11-keyless")
	record.RequestEvents = c.requestEvents(mark, record.Request)
	withheld := c.withheldTrace(what, record.RequestEvents, "rpc.discover", "", key)
	if waited := time.Duration(withheld.WaitNanos); record.Outage.Failed <= r11FixedAttempts || waited < lifetime {
		t.Fatalf("%s: re-admissions %+v over %v; want more than %d failed attempts over the %v frame lifetime", what, record.Outage, waited, r11FixedAttempts, lifetime)
	}
	var stored map[string]any
	generation := checkpointState(t, c.direct, published.Checkpoint, &stored)
	record.CheckpointAfter = &generation
	if generation != 1 || stored["challenge"] != "r11-keyless" {
		t.Fatalf("%s: the keyless publication is not durable exactly once: generation %d %v", what, generation, stored)
	}
	record.Classified = classified(record.Answer)
	if _, resent, _ := classifyTransient(record.Answer); resent {
		t.Fatalf("%s: the cell's transient classifier would resend the withheld answer: %v", what, record.Classified)
	}
	return record
}

// read runs the read control: nothing published, so the bare refusal stays.
func (c *r11Cell) read() r11Case {
	t, h := c.t, c.h
	t.Helper()
	const what = "read"
	reader := h.issue(worker("r11-reader"))
	key := publication.CredentialKey(reader)
	record := r11Case{Case: what, Attempts: 1}
	h.renew()
	record.Before = directReadback(t, c.direct, worker("r11-reader"), "bead.ready", "")
	before := h.writeMark(t)
	mark := c.recorder.Mark()
	c.outage.arm(reader, r11Unavailable, -1, "")
	record.Answer = c.c.call(reader, what, "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
	record.Outage = c.outage.disarm()
	after := h.writeMark(t)
	reply := record.Answer.Reply
	if record.Answer.Status != http.StatusServiceUnavailable || reply.code() != "authn_unavailable" || !reply.Error.Data.Retryable ||
		reply.Error.Data.Hint != "" || len(reply.Error.Data.Details) != 0 || len(reply.Result) != 0 {
		t.Fatalf("%s: %s; want the bare retryable authn_unavailable refusal", what, describe(record.Answer))
	}
	if record.Request = c.dispatched(mark, "bead.ready", key); record.Request == "" {
		t.Fatalf("%s: the read was not dispatched", what)
	}
	if record.Outage.Calls != 1+r11FixedAttempts {
		t.Fatalf("%s: re-admissions %+v; want the fixed %d attempts", what, record.Outage, r11FixedAttempts)
	}
	record.RequestEvents = c.requestEvents(mark, record.Request)
	if n := countWhere(record.RequestEvents, func(event publication.Event) bool { return event.Kind == owner.EventResultWithheld }); n != 0 {
		t.Fatalf("%s: a read's result was reported withheld: %+v", what, record.RequestEvents)
	}
	record.After = directReadback(t, c.direct, worker("r11-reader"), "bead.ready", "")
	if same, diff := h.probe.sameWrites(before.engine, after.engine); !same || before.head != after.head {
		t.Fatalf("%s: the refused read changed the store: head %s -> %s, engine %s", what, before.head, after.head, diff)
	}
	record.Classified = classified(record.Answer)
	return record
}

// revoked runs the definitive control: the bearer's key is revoked at its
// first re-admission, after its commit published.
func (c *r11Cell) revoked(by model.PrincipalRef) r11Case {
	t, h := c.t, c.h
	t.Helper()
	const what = "revoked"
	var (
		record r11Case
		title  string
		mark   uint64
	)
	for attempt := 1; ; attempt++ {
		// A fresh key each attempt: the armed outage revokes it.
		issued, err := h.keys.Issue(by, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		key := publication.CredentialKey(issued.Token)
		title = fmt.Sprintf("r11 revoked %s %d", nonce(), attempt)
		record = r11Case{Case: what, Attempts: attempt, IdempotencyKey: idem(title)}
		h.renew()
		record.Before = directReadback(t, c.direct, by, "bead.create", record.IdempotencyKey)
		mark = c.recorder.Mark()
		c.outage.arm(issued.Token, r11Unavailable, 0, issued.ID)
		record.Answer = c.c.call(issued.Token, what, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}},
			map[string]any{"project": project, "idempotencyKey": record.IdempotencyKey, "return": "full"})
		record.Outage = c.outage.disarm()
		var reached bool
		if record.Request, reached = c.reachedCommit(mark, "bead.create", key); reached {
			break
		}
		c.missed(what, attempt, record.Answer)
	}
	refusedCall(t, record.Answer, http.StatusUnauthorized, "unauthenticated")
	if record.Answer.Header.Get("WWW-Authenticate") != "Bearer" || record.Answer.Reply.Error.Data.Retryable || len(record.Answer.Reply.Error.Data.Details) != 0 || !record.Outage.Revoked {
		t.Fatalf("%s: %s after %+v; want the typed 401 of a revoked key", what, describe(record.Answer), record.Outage)
	}
	record.RequestEvents = c.requestEvents(mark, record.Request)
	refused := 0
	for _, event := range record.RequestEvents {
		switch {
		case event.Source == owner.SourceOwner && event.Kind == owner.EventResultWithheld:
			t.Fatalf("%s: a definitive refusal was reported withheld: %+v", what, event)
		case event.Source == owner.SourceOwner && event.Kind == owner.EventCredentialRefused && event.Error == "unauthenticated":
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("%s: request events %+v; want one unauthenticated credential refusal", what, record.RequestEvents)
	}
	// The commit published before the refusal: answered as before.
	record.After = directReadback(t, c.direct, by, "bead.create", record.IdempotencyKey)
	n := c.beadsTitled(title)
	record.BeadsTitled = &n
	if !record.After.Receipt || record.After.Head <= record.Before.Head || n != 1 {
		t.Fatalf("%s: readback %+v -> %+v with %d beads; want the published commit", what, record.Before, record.After, n)
	}
	if bytes.Contains([]byte(record.Answer.Body), []byte(title)) {
		t.Fatalf("%s: the refusal carries result data: %s", what, record.Answer.Body)
	}
	return record
}

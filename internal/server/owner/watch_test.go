package owner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// These tests drive the owner's public handler over loopback HTTP on a real
// SQLite store: authentication, the fixed checker, the Writer, the watch
// manager and the publication fence are the production components. Only the
// external term registry is an in-test fake that signs with a real
// authorityfloor.Signer, and keyed denies are installed with a control commit
// on the owner's fence (the identity.stop route is not part of this slice).

const watchProject = "owner-watch-project"

var (
	watchUser   = model.PrincipalRef{Kind: "user", ID: "user:owner-watch"}
	watchAgent  = model.PrincipalRef{Kind: "agent", ID: "agent:owner-watch", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:owner-watch"}}
	watchSource = model.RefByID("ontology/owner-watch", model.Natural64(0))
)

// ---- in-test term registry ----

// memoryRegistry is an in-memory authorityfloor.API. Every result is signed
// with a real Signer so the owner verifies it with its pinned Verifier.
type memoryRegistry struct {
	mu      sync.Mutex
	signer  authorityfloor.Signer
	current authorityfloor.TermReceipt
	entries []authorityfloor.FloorEntry
}

func newMemoryRegistry(t *testing.T) (*memoryRegistry, authorityfloor.Verifier) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const name = "registry-owner-watch-test"
	return &memoryRegistry{signer: authorityfloor.Signer{Registry: name, Key: private}}, authorityfloor.Verifier{Registry: name, Key: public}
}

func (r *memoryRegistry) chain(installation, lineage string) string {
	if len(r.entries) == 0 {
		return authorityfloor.Genesis(installation, lineage)
	}
	return r.entries[len(r.entries)-1].Chain
}

func (r *memoryRegistry) ReadCurrent(_ context.Context, installation string) (authorityfloor.State, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.current
	current.Installation = installation
	return r.signer.SignState(authorityfloor.State{Installation: installation, Current: current, Entries: append([]authorityfloor.FloorEntry(nil), r.entries...), Nonce: publication.NewNonce()}), nil
}

func (r *memoryRegistry) OpenTerm(_ context.Context, request authorityfloor.OpenRequest) (authorityfloor.TermReceipt, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current.Status == authorityfloor.StatusOpen {
		if r.current.Operation == request.OperationID {
			return r.current, nil
		}
		return authorityfloor.TermReceipt{}, authorityfloor.ErrTermOpen
	}
	if request.Predecessor != r.current.Term {
		return authorityfloor.TermReceipt{}, authorityfloor.ErrConflict
	}
	r.current = r.signer.SignTerm(authorityfloor.TermReceipt{
		Installation: request.Installation, Lineage: request.Lineage, Incarnation: request.Incarnation, Owner: request.Owner,
		Term: request.Predecessor + 1, Status: authorityfloor.StatusOpen, Operation: request.OperationID,
		Chain: r.chain(request.Installation, request.Lineage), Root: authorityfloor.FloorRoot(request.Installation, r.entries), Entries: len(r.entries),
	})
	return r.current, nil
}

// AppendStop is unused: these tests publish no floor entry.
func (r *memoryRegistry) AppendStop(context.Context, authorityfloor.AppendRequest) (authorityfloor.AppendReceipt, error) {
	return authorityfloor.AppendReceipt{}, authorityfloor.ErrUnavailable
}

func (r *memoryRegistry) CloseTerm(_ context.Context, request authorityfloor.CloseRequest) (authorityfloor.TermReceipt, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current.Status != authorityfloor.StatusOpen || request.Term != r.current.Term || request.Owner != r.current.Owner {
		return authorityfloor.TermReceipt{}, authorityfloor.ErrForeign
	}
	closed := r.current
	closed.Status, closed.Operation = authorityfloor.StatusClosed, request.OperationID
	closed.Sequence, closed.Chain, closed.Root, closed.Entries = request.Sequence, request.Chain, request.Root, len(request.Entries)
	r.current = r.signer.SignTerm(closed)
	return r.current, nil
}

// ---- fixture ----

type frameHook func(context.Context, publication.FrameInfo)

type watchFixture struct {
	t        *testing.T
	ctx      context.Context
	store    driver.Store
	lease    driver.ActiveLease
	keys     *authnapikey.Provider
	recorder *publication.Recorder
	owner    *Owner
	watch    *Watch
	term     authorityfloor.TermReceipt
	server   *httptest.Server
	staged   atomic.Pointer[frameHook]
	admitted atomic.Pointer[frameHook]
	seq      atomic.Int64
	denies   atomic.Uint64
	mu       sync.Mutex
	streams  []*ndjsonStream
}

func newWatchFixture(t *testing.T) *watchFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &watchFixture{t: t, ctx: ctx, recorder: &publication.Recorder{}}
	var err error
	f.store, err = (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "owner-watch.db")})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	f.lease, err = f.store.Lease(ctx, "owner-watch", driver.LeaseTTL)
	if err != nil {
		_ = f.store.Close()
		cancel()
		t.Fatal(err)
	}
	// Nothing in this composition renews the lease; store health (and with it
	// every watch delivery) needs an unexpired lease.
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
	// Only protected host configuration is seeded; every bead is written
	// through the owner's public RPC route.
	body, err := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, f.store, f.lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "owner-watch-ontology-fixture"}},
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
	registry, verifier := newMemoryRegistry(t)
	cursorKey := sha256.Sum256([]byte("owner-watch-test-cursor-key"))
	config := Config{
		Host: authzrpc.Config{
			Store: f.store, Lease: f.lease, Provider: f.keys, Facts: facts, Namespace: ns,
			DefaultProject: watchProject, Hierarchy: true, CursorKey: cursorKey[:],
			Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(watchSource)),
		},
		Registry: registry, Verifier: verifier,
		Binding: Binding{Installation: "inst-owner-watch", Owner: "owner-watch-a"},
		// Generous budgets keep admission deterministic on a loaded host; the
		// K2 deadline and saturation controls are not under test here.
		Fence: publication.Config{
			AdmissionBudget: 5 * time.Second, PublicationBudget: 5 * time.Second, FrameLifetime: 30 * time.Second,
			Hooks: publication.Hooks{Staged: f.onStaged, Admitted: f.onAdmitted},
		},
		Tracer: f.recorder,
	}
	f.owner, f.watch = composeWatchOwner(t, ctx, config)
	if f.term, err = f.owner.Start(ctx); err != nil {
		t.Fatalf("owner start: %v", err)
	}
	f.server = httptest.NewUnstartedServer(f.owner.Handler())
	f.server.Config.ConnContext = f.owner.ConnContext
	f.server.Start()
	return f
}

// composeWatchOwner builds the owner with owner.New. While the identity.stop
// catalog descriptor and authzrpc's HostBinding.Fence wiring are missing,
// owner.New refuses construction at its identity.stop extension; the owner is
// then composed exactly as New composes it, minus that one extension.
func composeWatchOwner(t *testing.T, ctx context.Context, config Config) (*Owner, *Watch) {
	t.Helper()
	newTestWatch := func() *Watch {
		w, err := NewWatch(HostWatchConfig(config.Host, WatchConfig{MaxLag: time.Minute, Coalesce: 10 * time.Millisecond}))
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	w := newTestWatch()
	config.Host.Extensions = []authzrpc.HostExtension{w}
	o, err := New(ctx, config)
	if err == nil {
		return o, w
	}
	_ = w.Close()
	if !strings.Contains(err.Error(), StopMethod) {
		t.Fatalf("owner.New: %v", err)
	}
	t.Logf("owner.New refused construction (%v); composing it without the identity.stop extension", err)
	w = newTestWatch()
	config.Host.Extensions = []authzrpc.HostExtension{w}
	return newOwnerWithoutStop(t, ctx, config), w
}

// newOwnerWithoutStop mirrors New step by step, except that it appends no
// identity.stop extension.
func newOwnerWithoutStop(t *testing.T, ctx context.Context, config Config) *Owner {
	t.Helper()
	if config.FloorTimeout <= 0 {
		config.FloorTimeout = 2 * time.Second
	}
	if config.DrainTimeout <= 0 {
		config.DrainTimeout = 5 * time.Second
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	fenceConfig := config.Fence
	fenceConfig.Tracer = config.Tracer
	fence, err := publication.New(fenceConfig)
	if err != nil {
		t.Fatal(err)
	}
	o := &Owner{cfg: config, store: config.Host.Store, lease: config.Host.Lease, fence: fence, registry: config.Registry, tracer: config.Tracer, phase: "new"}
	provider, err := NewStopProvider(config.Host.Provider, fence, config.Tracer)
	if err != nil {
		t.Fatal(err)
	}
	host := config.Host
	host.Provider = provider
	host.Fence = fence
	host.Extensions = append([]authzrpc.HostExtension(nil), config.Host.Extensions...)
	comp, err := authzrpc.New(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	o.comp = comp
	o.journal = newJournal(config.Host.Store, config.Host.Lease, config.Binding.Installation, config.Clock)
	o.public = o.newPublicHandler()
	o.trusted = o.newTrustedHandler()
	return o
}

func (f *watchFixture) onStaged(ctx context.Context, info publication.FrameInfo) {
	if hook := f.staged.Load(); hook != nil {
		(*hook)(ctx, info)
	}
}

func (f *watchFixture) onAdmitted(ctx context.Context, info publication.FrameInfo) {
	if hook := f.admitted.Load(); hook != nil {
		(*hook)(ctx, info)
	}
}

// pause returns a hook that holds one watch frame of subscription at
// sequence until release is closed, reporting its binding first.
func pause(subscription string, sequence uint64, reached chan<- publication.FrameInfo, release <-chan struct{}) *frameHook {
	hook := frameHook(func(_ context.Context, info publication.FrameInfo) {
		if info.Route != RouteWatch || info.Stream != subscription || info.Sequence != sequence {
			return
		}
		reached <- info
		<-release
	})
	return &hook
}

func (f *watchFixture) meta() driver.Meta {
	f.t.Helper()
	meta, err := f.store.Meta(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return meta
}

func (f *watchFixture) token(by model.PrincipalRef) string {
	f.t.Helper()
	issued, err := f.keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		f.t.Fatal(err)
	}
	return issued.Token
}

// deny installs a keyed deny for token's credential with a control commit on
// the owner's fence, as a committed stop does.
func (f *watchFixture) deny(token string) publication.Key {
	f.t.Helper()
	key := publication.CredentialKey(token)
	n := f.denies.Add(1)
	ticket, err := f.owner.Fence().BeginCommit(f.ctx, publication.CommitIntent{Control: true, Method: "test.deny", Request: string(key)})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := ticket.Deny(publication.StopRecord{Key: key, StopID: fmt.Sprintf("stop:owner-watch-test-%d", n), Lifetime: LifetimeCredential, Term: f.term.Term, Sequence: n}); err != nil {
		ticket.Aborted()
		f.t.Fatal(err)
	}
	ticket.Committed()
	return key
}

type rpcReply struct {
	status int
	header http.Header
	raw    []byte
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    model.ErrorData `json:"data"`
	} `json:"error"`
}

func idempotencyKey(label string) string {
	sum := sha256.Sum256([]byte("owner-watch-test\x00" + label))
	return hex.EncodeToString(sum[:])
}

func (f *watchFixture) call(token, method string, params map[string]any, key string) rpcReply {
	f.t.Helper()
	values := make(map[string]any, len(params)+1)
	for name, value := range params {
		values[name] = value
	}
	meta := map[string]any{"project": watchProject}
	if key != "" {
		meta["idempotencyKey"], meta["return"] = key, "full"
	}
	values["_meta"] = meta
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": f.seq.Add(1), "method": method, "params": values})
	if err != nil {
		f.t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(f.ctx, http.MethodPost, f.server.URL+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	request.Header.Set("Plug-RPC", "1")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := f.server.Client().Do(request)
	if err != nil {
		f.t.Fatalf("%s: %v", method, err)
	}
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		f.t.Fatalf("%s: %v", method, err)
	}
	var reply rpcReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		f.t.Fatalf("%s: HTTP %d %s: %v", method, response.StatusCode, raw, err)
	}
	reply.status, reply.header, reply.raw = response.StatusCode, response.Header, raw
	return reply
}

func (f *watchFixture) ok(reply rpcReply, method string) json.RawMessage {
	f.t.Helper()
	if reply.status != http.StatusOK || reply.Error != nil || len(reply.Result) == 0 {
		// Diagnostics: the latest owner and fence events (stop keys are
		// one-way digests; no bearer material is traced).
		events := f.recorder.Events()
		if len(events) > 24 {
			events = events[len(events)-24:]
		}
		for _, event := range events {
			f.t.Logf("trace %d %s %s route=%s stream=%s method=%s error=%q", event.Seq, event.Source, event.Kind, event.Route, event.Stream, event.Method, event.Error)
		}
		f.t.Fatalf("%s: want a result, got HTTP %d %s", method, reply.status, reply.raw)
	}
	return reply.Result
}

// create writes one bead through the owner's RPC route. It is fixture setup,
// not the subject under test: a retryable refusal is retried with the same
// idempotency key (at most twice, logged), as a client must, because the
// Writer's 2 s pre-commit budget can lapse on a heavily loaded host.
func (f *watchFixture) create(token, title string) model.Ref {
	f.t.Helper()
	params := map[string]any{"type": "issue", "fields": map[string]any{"title": title}}
	reply := f.call(token, "bead.create", params, idempotencyKey(title))
	for attempt := 1; attempt <= 2 && reply.Error != nil && reply.Error.Data.Retryable; attempt++ {
		f.t.Logf("bead.create %q retry %d after a retryable refusal: %s", title, attempt, reply.raw)
		reply = f.call(token, "bead.create", params, idempotencyKey(title))
	}
	var commit model.Commit
	if err := json.Unmarshal(f.ok(reply, "bead.create"), &commit); err != nil || len(commit.Results) != 1 {
		f.t.Fatalf("bead.create commit %s: %v", reply.Result, err)
	}
	return commit.Results[0].Ref
}

// list pages event.list from the floor to the head. A page ends after a
// boundary changeset (the seeded ontology), so a reader follows the cursor
// until a page adds no event and no progress.
func (f *watchFixture) list(token string, filter map[string]any) []wireEvent {
	f.t.Helper()
	var all []wireEvent
	after := ""
	for range 16 {
		params := map[string]any{"filter": filter, "limit": 100}
		if after != "" {
			params["after"] = after
		}
		var page struct {
			Events []wireEvent `json:"events"`
			Cursor string      `json:"cursor"`
		}
		if err := json.Unmarshal(f.ok(f.call(token, EventListMethod, params, ""), EventListMethod), &page); err != nil || page.Cursor == "" {
			f.t.Fatalf("event.list page: %+v %v", page, err)
		}
		all = append(all, page.Events...)
		if len(page.Events) == 0 && page.Cursor == after {
			return all
		}
		after = page.Cursor
	}
	f.t.Fatal("event.list did not reach the head")
	return nil
}

type openedWatch struct {
	SubscriptionID string `json:"subscriptionId"`
	Cursor         string `json:"cursor"`
}

func (f *watchFixture) subscribe(token, method string, params map[string]any) openedWatch {
	f.t.Helper()
	var opened openedWatch
	if err := json.Unmarshal(f.ok(f.call(token, method, params, ""), method), &opened); err != nil || opened.SubscriptionID == "" || opened.Cursor == "" {
		f.t.Fatalf("%s result: %+v %v", method, opened, err)
	}
	return opened
}

func (f *watchFixture) unsubscribe(token, subscription string) {
	f.t.Helper()
	var result struct {
		Unsubscribed bool `json:"unsubscribed"`
	}
	if err := json.Unmarshal(f.ok(f.call(token, "event.unsubscribe", map[string]any{"subscriptionId": subscription}, ""), "event.unsubscribe"), &result); err != nil || !result.Unsubscribed {
		f.t.Fatalf("event.unsubscribe: %+v %v", result, err)
	}
}

// reopen opens a watch positioned after the protected seed. A from-floor
// snapshot ends at the seeded ontology's boundary with a terminal reset; the
// watch protocol reopens from that cursor. params must not carry "from".
func (f *watchFixture) reopen(token, method string, params map[string]any) openedWatch {
	f.t.Helper()
	floor := f.subscribe(token, method, params)
	f.unsubscribe(token, floor.SubscriptionID)
	after := make(map[string]any, len(params)+1)
	for name, value := range params {
		after[name] = value
	}
	after["from"] = floor.Cursor
	return f.subscribe(token, method, after)
}

func (f *watchFixture) openWatch(token string) openedWatch {
	f.t.Helper()
	return f.reopen(token, "event.subscribe", map[string]any{"filter": map[string]any{}})
}

type ndjsonStream struct {
	response *http.Response
	reader   *bufio.Reader
	cancel   context.CancelFunc
}

func (s *ndjsonStream) close() {
	s.cancel()
	_ = s.response.Body.Close()
}

func (f *watchFixture) closeStreams() {
	f.mu.Lock()
	streams := f.streams
	f.streams = nil
	f.mu.Unlock()
	for _, stream := range streams {
		stream.close()
	}
}

// post sends the stream attach request and returns the response with its
// headers; the body is not read.
func (f *watchFixture) post(token, subscription string) *ndjsonStream {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, time.Minute)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.server.URL+WatchPath, strings.NewReader(fmt.Sprintf(`{"subscriptionId":%q}`, subscription)))
	if err != nil {
		cancel()
		f.t.Fatal(err)
	}
	request.Header.Set("Plug-RPC", "1")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := f.server.Client().Do(request)
	if err != nil {
		cancel()
		f.t.Fatalf("watch stream: %v", err)
	}
	stream := &ndjsonStream{response: response, reader: bufio.NewReader(response.Body), cancel: cancel}
	f.mu.Lock()
	f.streams = append(f.streams, stream)
	f.mu.Unlock()
	return stream
}

func (f *watchFixture) stream(token, subscription string) *ndjsonStream {
	f.t.Helper()
	stream := f.post(token, subscription)
	if stream.response.StatusCode != http.StatusOK || stream.response.Header.Get("Content-Type") != "application/x-ndjson" {
		body, _ := io.ReadAll(stream.reader)
		f.t.Fatalf("watch stream: HTTP %d %q: %s", stream.response.StatusCode, stream.response.Header.Get("Content-Type"), body)
	}
	return stream
}

// refused attaches and expects a typed JSON refusal with no NDJSON byte.
func (f *watchFixture) refused(token, subscription string, status int, code model.ErrorCode) rpcReply {
	f.t.Helper()
	stream := f.post(token, subscription)
	raw, err := io.ReadAll(stream.reader)
	if err != nil {
		f.t.Fatalf("refused stream body: %v", err)
	}
	var reply rpcReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		f.t.Fatalf("refused stream: HTTP %d %s: %v", stream.response.StatusCode, raw, err)
	}
	reply.status, reply.header, reply.raw = stream.response.StatusCode, stream.response.Header, raw
	if reply.status != status || reply.header.Get("Content-Type") != "application/json" || reply.Error == nil || reply.Error.Data.Code != code || len(reply.Result) != 0 {
		f.t.Fatalf("stream attach: want HTTP %d %s, got HTTP %d %q %s", status, code, reply.status, reply.header.Get("Content-Type"), raw)
	}
	if bytes.Contains(raw, []byte(subscription)) {
		f.t.Fatalf("refusal discloses the subscription: %s", raw)
	}
	return reply
}

func (s *ndjsonStream) line(t *testing.T) []byte {
	t.Helper()
	line, err := s.reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read frame: %v (partial %q)", err, line)
	}
	return line
}

type wireEvent struct {
	Category string          `json:"category"`
	Type     string          `json:"type"`
	Resource string          `json:"resource"`
	Details  json.RawMessage `json:"details"`
}

type wireFrame struct {
	SubscriptionID string      `json:"subscriptionId"`
	Events         []wireEvent `json:"events"`
	Cursor         string      `json:"cursor"`
}

type watchDetails struct {
	SubscriptionID string      `json:"subscriptionId"`
	FromCursor     string      `json:"fromCursor"`
	ToCursor       string      `json:"toCursor"`
	Reason         string      `json:"reason"`
	SnapshotCursor string      `json:"snapshotCursor"`
	Events         []wireEvent `json:"events"`
}

func decodeFrame(t *testing.T, line []byte) wireFrame {
	t.Helper()
	var frame wireFrame
	if err := json.Unmarshal(line, &frame); err != nil {
		t.Fatalf("frame %s: %v", line, err)
	}
	return frame
}

func (e wireEvent) details(t *testing.T) watchDetails {
	t.Helper()
	var details watchDetails
	if err := json.Unmarshal(e.Details, &details); err != nil {
		t.Fatalf("control details %s: %v", e.Details, err)
	}
	return details
}

func hasEvent(events []wireEvent, kind, resource string) bool {
	for _, event := range events {
		if event.Category == "durable" && event.Type == kind && event.Resource == resource {
			return true
		}
	}
	return false
}

func sum(b []byte) string {
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:])
}

// frameTrace returns the fence events of one watch frame in trace order.
func frameTrace(events []publication.Event, subscription string, sequence uint64) []publication.Event {
	var out []publication.Event
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Route == RouteWatch && event.Stream == subscription && event.Sequence == sequence {
			out = append(out, event)
		}
	}
	return out
}

func kinds(events []publication.Event) []string {
	out := make([]string, len(events))
	for i, event := range events {
		out[i] = event.Kind
	}
	return out
}

func ownerTrace(events []publication.Event, kind, subscription string) []publication.Event {
	var out []publication.Event
	for _, event := range events {
		if event.Source == SourceOwner && event.Kind == kind && event.Stream == subscription {
			out = append(out, event)
		}
	}
	return out
}

func commitKind(kind string) bool {
	switch kind {
	case publication.EventCommitBegin, publication.EventCommitChecked, publication.EventCommitRefused, publication.EventCommitted, publication.EventAborted, publication.EventIndeterminate:
		return true
	}
	return false
}

// written waits for the write_end of one watch frame. The client can read a
// frame's flushed bytes before the server goroutine records its write_end.
func (f *watchFixture) written(subscription string, sequence uint64) {
	f.t.Helper()
	waitFor(f.t, fmt.Sprintf("write_end of frame %d", sequence), func() bool {
		for _, event := range frameTrace(f.recorder.Events(), subscription, sequence) {
			if event.Kind == publication.EventWriteEnd {
				return true
			}
		}
		return false
	})
}

func waitInfo(t *testing.T, reached <-chan publication.FrameInfo) publication.FrameInfo {
	t.Helper()
	select {
	case info := <-reached:
		return info
	case <-time.After(30 * time.Second):
		t.Fatal("the watch frame was not staged")
		return publication.FrameInfo{}
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// aborted reads the rest of a stream and requires zero further bytes and an
// aborted HTTP response (no terminating chunk).
func aborted(t *testing.T, stream *ndjsonStream) {
	t.Helper()
	rest, err := io.ReadAll(stream.reader)
	if len(rest) != 0 {
		t.Fatalf("stream delivered %d stale bytes: %q", len(rest), rest)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("stream end: %v; want an aborted response", err)
	}
}

// ---- tests ----

// TestWatchFramesReleaseThroughFence opens a watch over loopback HTTP, writes
// a bead through /rpc/v1 and reads the exact NDJSON frames from the stream.
// Each frame is staged, admitted and written through the owner's fence with
// the digest of the received bytes, the stream's credential key and one
// physical connection, and releasing the delta publishes no store commit.
func TestWatchFramesReleaseThroughFence(t *testing.T) {
	f := newWatchFixture(t)
	reader, writer := f.token(watchUser), f.token(watchAgent)
	key := publication.CredentialKey(reader)

	// A from-floor watch ends at the seeded ontology with a terminal reset,
	// released through the fence like every frame; the stream then ends.
	floor := f.subscribe(reader, "event.subscribe", map[string]any{"filter": map[string]any{}})
	mark := f.recorder.Mark()
	stream := f.stream(reader, floor.SubscriptionID)
	resetLine := stream.line(t)
	reset := decodeFrame(t, resetLine)
	if reset.SubscriptionID != floor.SubscriptionID || reset.Cursor != floor.Cursor || len(reset.Events) == 0 ||
		reset.Events[len(reset.Events)-1].Type != "watch.reset" || reset.Events[len(reset.Events)-1].details(t).Reason != "ontology_changed" {
		t.Fatalf("from-floor frame %s: want a terminal ontology reset at the opening cursor", resetLine)
	}
	if rest, err := io.ReadAll(stream.reader); err != nil || len(rest) != 0 {
		t.Fatalf("after a terminal reset: %q %v; want a clean end", rest, err)
	}
	f.written(floor.SubscriptionID, 1)
	if got := kinds(frameTrace(f.recorder.Since(mark), floor.SubscriptionID, 1)); !reflect.DeepEqual(got, []string{publication.EventStage, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd}) {
		t.Fatalf("reset frame trace %v", got)
	}

	opened := f.subscribe(reader, "event.subscribe", map[string]any{"filter": map[string]any{}, "from": reset.Cursor})
	mark = f.recorder.Mark()
	stream = f.stream(reader, opened.SubscriptionID)
	snapshotLine := stream.line(t)
	snapshot := decodeFrame(t, snapshotLine)
	if snapshot.SubscriptionID != opened.SubscriptionID || snapshot.Cursor != opened.Cursor || len(snapshot.Events) != 0 {
		t.Fatalf("snapshot frame %s: want an empty snapshot at the opening cursor", snapshotLine)
	}

	bead := f.create(writer, "watched through the fence")
	head := f.meta().Head
	deltaLine := stream.line(t)
	delta := decodeFrame(t, deltaLine)
	if delta.SubscriptionID != opened.SubscriptionID || len(delta.Events) != 1 || delta.Events[0].Type != "watch.delta" {
		t.Fatalf("delta frame %s: want one watch.delta control", deltaLine)
	}
	details := delta.Events[0].details(t)
	if details.SubscriptionID != opened.SubscriptionID || details.FromCursor != snapshot.Cursor || details.ToCursor != delta.Cursor ||
		!hasEvent(details.Events, string(model.EventBeadCreated), "bead/"+bead.ID) {
		t.Fatalf("delta frame %s: want bead.created for %s after the snapshot cursor", deltaLine, bead.ID)
	}
	f.written(opened.SubscriptionID, 2)
	if after := f.meta().Head; after.String() != head.String() {
		t.Fatalf("producing and releasing the delta moved the head %s -> %s", head, after)
	}

	events := f.recorder.Since(mark)
	want := []string{publication.EventStage, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd}
	connection := ""
	for i, line := range [][]byte{snapshotLine, deltaLine} {
		trace := frameTrace(events, opened.SubscriptionID, uint64(i+1))
		if !reflect.DeepEqual(kinds(trace), want) {
			t.Fatalf("frame %d trace %v; want %v", i+1, kinds(trace), want)
		}
		for _, event := range trace {
			if event.Digest != sum(line) || event.Length != len(line) || event.Error != "" {
				t.Fatalf("frame %d %s: digest %s length %d error %q; received %s (%d bytes)", i+1, event.Kind, event.Digest, event.Length, event.Error, sum(line), len(line))
			}
		}
		for _, event := range trace[:2] {
			if !reflect.DeepEqual(event.Keys, []publication.Key{key}) {
				t.Fatalf("frame %d %s keys %v; want the stream's credential key", i+1, event.Kind, event.Keys)
			}
		}
		if trace[0].Connection == "" || connection != "" && trace[0].Connection != connection {
			t.Fatalf("frame %d connection %q; want the stream's one connection nonce", i+1, trace[0].Connection)
		}
		connection = trace[0].Connection
		if trace[1].Term != f.term.Term {
			t.Fatalf("frame %d admitted under term %d; want %d", i+1, trace[1].Term, f.term.Term)
		}
	}
	release := frameTrace(events, opened.SubscriptionID, 2)
	for _, event := range events {
		if event.Seq > release[0].Seq && event.Seq < release[3].Seq && commitKind(event.Kind) {
			t.Fatalf("a store publication (%s) ran inside the release of the delta frame", event.Kind)
		}
		if event.Route == RouteWatch && strings.HasSuffix(event.Kind, "_refused") {
			t.Fatalf("watch release refused: %+v", event)
		}
	}
	if attach := ownerTrace(events, EventWatchAttach, opened.SubscriptionID); len(attach) != 1 || attach[0].Connection != connection || !reflect.DeepEqual(attach[0].Keys, []publication.Key{key}) {
		t.Fatalf("owner attach trace %+v", attach)
	}
}

// TestWatchRefusesStoppedCredential: once a credential's key is stopped, it
// can neither open, page nor stream, its open watch closes, and another
// credential of the same user keeps the unchanged read authority.
func TestWatchRefusesStoppedCredential(t *testing.T) {
	f := newWatchFixture(t)
	stopped, other, writer := f.token(watchUser), f.token(watchUser), f.token(watchAgent)
	opened := f.openWatch(stopped)
	bead := f.create(writer, "readable after a stop")
	mark := f.recorder.Mark()
	key := f.deny(stopped)

	for _, call := range []struct {
		method string
		params map[string]any
	}{
		{"event.subscribe", map[string]any{"filter": map[string]any{}}},
		{"bead.watch", map[string]any{"id": bead}},
		{"event.unsubscribe", map[string]any{"subscriptionId": opened.SubscriptionID}},
		{EventListMethod, map[string]any{"filter": map[string]any{}, "limit": 10}},
	} {
		reply := f.call(stopped, call.method, call.params, "")
		if reply.status != http.StatusUnauthorized || reply.header.Get("WWW-Authenticate") != "Bearer" || reply.Error == nil || reply.Error.Data.Code != "unauthenticated" || len(reply.Result) != 0 {
			t.Fatalf("%s with a stopped credential: HTTP %d %s", call.method, reply.status, reply.raw)
		}
	}
	refusal := f.refused(stopped, opened.SubscriptionID, http.StatusUnauthorized, "unauthenticated")
	if refusal.header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("stream refusal headers %v", refusal.header)
	}
	waitFor(t, "the stopped credential's watch to close", func() bool { return f.watch.WatchCount(key) == 0 })

	// Another credential of the same principal still reads, through the same
	// authority, but the stopped credential's watch is not in its session.
	if events := f.list(other, map[string]any{"resources": []string{"bead/" + bead.ID}}); !hasEvent(events, string(model.EventBeadCreated), "bead/"+bead.ID) {
		t.Fatalf("event.list after the stop: %+v", events)
	}
	attach := f.post(other, opened.SubscriptionID)
	if body, _ := io.ReadAll(attach.reader); attach.response.StatusCode != http.StatusNotFound {
		t.Fatalf("another credential attached the stopped credential's watch: HTTP %d %s", attach.response.StatusCode, body)
	}

	refusals := 0
	for _, event := range f.recorder.Since(mark) {
		if event.Source == SourceOwner && event.Kind == EventAuthRefused && reflect.DeepEqual(event.Keys, []publication.Key{key}) {
			refusals++
		}
	}
	if refusals == 0 {
		t.Fatal("authentication admission recorded no refusal of the stopped key")
	}
}

// TestWatchFrameStoppedBetweenStageAndAdmit stops the stream's credential
// after a delta frame is staged and before it is admitted: the frame is
// refused at admission, zero of its bytes reach the socket and the response
// is aborted.
func TestWatchFrameStoppedBetweenStageAndAdmit(t *testing.T) {
	f := newWatchFixture(t)
	reader, writer := f.token(watchUser), f.token(watchAgent)
	opened := f.openWatch(reader)
	stream := f.stream(reader, opened.SubscriptionID)
	stream.line(t)

	reached, release := make(chan publication.FrameInfo, 1), make(chan struct{})
	f.staged.Store(pause(opened.SubscriptionID, 2, reached, release))
	mark := f.recorder.Mark()
	f.create(writer, "staged before the stop")
	info := waitInfo(t, reached)
	key := f.deny(reader)
	close(release)
	aborted(t, stream)

	events := f.recorder.Since(mark)
	trace := frameTrace(events, opened.SubscriptionID, 2)
	if !reflect.DeepEqual(kinds(trace), []string{publication.EventStage, publication.EventAdmitRefused}) || trace[1].Error != "stopped" || trace[0].Digest != info.Digest {
		t.Fatalf("staged frame trace %+v; want stage then a stopped admission refusal", trace)
	}
	if end := ownerTrace(events, EventWatchEnd, opened.SubscriptionID); len(end) != 1 || end[0].Error != "stopped" || end[0].Sequence != 2 {
		t.Fatalf("owner end trace %+v", end)
	}
	waitFor(t, "the refused watch to close", func() bool { return f.watch.WatchCount(key) == 0 })
}

// TestWatchFrameAdmittedBeforeStopIsDelivered stops the credential after a
// delta frame is admitted and before its first byte is written: the admitted
// frame is delivered with its exact admitted bytes on the same connection,
// and the stream then ends without another byte.
func TestWatchFrameAdmittedBeforeStopIsDelivered(t *testing.T) {
	f := newWatchFixture(t)
	reader, writer := f.token(watchUser), f.token(watchAgent)
	opened := f.openWatch(reader)
	stream := f.stream(reader, opened.SubscriptionID)
	stream.line(t)

	reached, release := make(chan publication.FrameInfo, 1), make(chan struct{})
	f.admitted.Store(pause(opened.SubscriptionID, 2, reached, release))
	mark := f.recorder.Mark()
	bead := f.create(writer, "admitted before the stop")
	info := waitInfo(t, reached)
	key := f.deny(reader)
	close(release)
	line := stream.line(t)
	if sum(line) != info.Digest || len(line) != info.Length {
		t.Fatalf("delivered %s (%d bytes); want the admitted frame %s (%d bytes)", sum(line), len(line), info.Digest, info.Length)
	}
	if delta := decodeFrame(t, line); len(delta.Events) != 1 || !hasEvent(delta.Events[0].details(t).Events, string(model.EventBeadCreated), "bead/"+bead.ID) {
		t.Fatalf("admitted frame %s", line)
	}
	aborted(t, stream)
	f.written(opened.SubscriptionID, 2)

	events := f.recorder.Since(mark)
	trace := frameTrace(events, opened.SubscriptionID, 2)
	if !reflect.DeepEqual(kinds(trace), []string{publication.EventStage, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd}) || trace[3].Error != "" {
		t.Fatalf("admitted frame trace %+v", trace)
	}
	var installed *publication.Event
	for i, event := range events {
		if event.Kind == publication.EventDenyInstalled && reflect.DeepEqual(event.Keys, []publication.Key{key}) {
			installed = &events[i]
		}
	}
	if installed == nil || !(trace[1].Seq < installed.Seq && installed.Seq < trace[2].Seq) {
		t.Fatalf("deny %+v must land between the admission and the write of frame 2 %+v", installed, trace)
	}
	if end := ownerTrace(events, EventWatchEnd, opened.SubscriptionID); len(end) != 1 || end[0].Error != "stopped" || end[0].Sequence != 2 {
		t.Fatalf("owner end trace %+v", end)
	}
}

// TestWatchEndsWhenOwnerCloses: closing the owner term ends an open stream
// with an aborted response, and new streams and opens are refused with the
// typed not-serving answer.
func TestWatchEndsWhenOwnerCloses(t *testing.T) {
	f := newWatchFixture(t)
	reader := f.token(watchUser)
	opened := f.openWatch(reader)
	stream := f.stream(reader, opened.SubscriptionID)
	stream.line(t)
	closed, err := f.owner.Close(f.ctx)
	if err != nil || closed.Status != authorityfloor.StatusClosed {
		t.Fatalf("owner close: %+v %v", closed, err)
	}
	aborted(t, stream)
	f.refused(reader, opened.SubscriptionID, http.StatusServiceUnavailable, "lease_not_held")
	if reply := f.call(reader, "event.subscribe", map[string]any{"filter": map[string]any{}}, ""); reply.status != http.StatusServiceUnavailable || reply.Error == nil || reply.Error.Data.Code != "lease_not_held" {
		t.Fatalf("event.subscribe after close: HTTP %d %s", reply.status, reply.raw)
	}
}

// TestWatchReadAuthorityMatchesRPC: the watch and the event pager disclose a
// bead exactly when bead.get on the RPC route does (the fixed chain lets a
// user read and refuses a sponsored agent).
func TestWatchReadAuthorityMatchesRPC(t *testing.T) {
	f := newWatchFixture(t)
	user, agent := f.token(watchUser), f.token(watchAgent)
	bead := f.create(agent, "authority parity")
	resource := "bead/" + bead.ID

	f.ok(f.call(user, "bead.get", map[string]any{"id": bead}, ""), "bead.get")
	if reply := f.call(agent, "bead.get", map[string]any{"id": bead}, ""); reply.Error == nil || len(reply.Result) != 0 {
		t.Fatalf("bead.get by the agent: HTTP %d %s; want a refusal", reply.status, reply.raw)
	}

	for _, tc := range []struct {
		name     string
		token    string
		readable bool
	}{{"user", user, true}, {"agent", agent, false}} {
		events := f.list(tc.token, map[string]any{"resources": []string{resource}})
		if got := hasEvent(events, string(model.EventBeadCreated), resource); got != tc.readable || !tc.readable && len(events) != 0 {
			t.Fatalf("%s event.list disclosed %v (%+v); bead.get readable=%v", tc.name, got, events, tc.readable)
		}

		opened := f.reopen(tc.token, "bead.watch", map[string]any{"id": bead})
		snapshot := decodeFrame(t, f.stream(tc.token, opened.SubscriptionID).line(t))
		if got := hasEvent(snapshot.Events, string(model.EventBeadCreated), resource); got != tc.readable || !tc.readable && len(snapshot.Events) != 0 {
			t.Fatalf("%s bead.watch snapshot disclosed %v (%+v); bead.get readable=%v", tc.name, got, snapshot, tc.readable)
		}
	}
}

// TestHostWatchConfig covers the cursor key derivation and the generation
// fallback that owner.New uses for its default watch.
func TestHostWatchConfig(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	config := HostWatchConfig(authzrpc.Config{CursorKey: key, Facts: &authzrpc.MutableFacts{}}, WatchConfig{})
	if len(config.CursorKey) != 32 || bytes.Equal(config.CursorKey, key) || config.ReadPolicyGeneration == nil {
		t.Fatalf("derived config %+v", config)
	}
	if again := HostWatchConfig(authzrpc.Config{CursorKey: key, Facts: &authzrpc.MutableFacts{}}, WatchConfig{}); !bytes.Equal(again.CursorKey, config.CursorKey) {
		t.Fatal("the derived cursor key is not stable across restarts")
	}
	caller := authzrpc.DefaultCallerSource(model.Natural64(1))
	if got := HostWatchConfig(authzrpc.Config{Facts: authzrpc.StaticFacts{}, Caller: caller}, WatchConfig{}); got.ReadPolicyGeneration != nil || got.CursorKey != nil {
		t.Fatalf("a custom caller source must leave the generation unset: %+v", got)
	}
	if _, err := NewWatch(WatchConfig{CursorKey: key[:16]}); err == nil {
		t.Fatal("a short cursor key was accepted")
	}
	extensions := withOwnerWatch(authzrpc.Config{Facts: authzrpc.StaticFacts{}})
	if len(extensions) != 1 {
		t.Fatalf("default watch extensions %v", extensions)
	}
	if again := withOwnerWatch(authzrpc.Config{Extensions: extensions}); len(again) != 1 || again[0] != extensions[0] {
		t.Fatal("withOwnerWatch added a second watch transport")
	}
	_ = extensions[0].(*Watch).Close()
}

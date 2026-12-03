package v1fence_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"sync"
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
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const (
	project      = "v1fence-project"
	installation = "v1fence-installation"
)

var sourceRef = ref("ontology/v1fence")

func ref(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// Principals. Users read; a sponsored agent creates and claims (fixed
// policy: Modify needs an agent with an involved user sponsor).
var (
	ownerUser  = model.PrincipalRef{Kind: "user", ID: "user:v1fence-owner"}
	readerUser = model.PrincipalRef{Kind: "user", ID: "user:v1fence-reader"}
)

func worker(name string) model.PrincipalRef {
	return model.PrincipalRef{Kind: "agent", ID: "agent:v1fence-" + name, Sponsor: &model.PrincipalRef{Kind: "user", ID: ownerUser.ID}}
}

// interceptor is a test-installed callback on a fence or owner hook.
type interceptor struct {
	mu        sync.Mutex
	staged    func(context.Context, publication.FrameInfo)
	admitted  func(context.Context, publication.FrameInfo)
	dispatch  func(context.Context, []string)
	admitted2 func(context.Context, []publication.Key, []string)
	// resolving is the owner's TEST-ONLY Hooks.Resolving (controls_test.go).
	resolving func(context.Context)
}

func (i *interceptor) onStaged(ctx context.Context, info publication.FrameInfo) {
	i.mu.Lock()
	fn := i.staged
	i.mu.Unlock()
	if fn != nil {
		fn(ctx, info)
	}
}

func (i *interceptor) onAdmitted(ctx context.Context, info publication.FrameInfo) {
	i.mu.Lock()
	fn := i.admitted
	i.mu.Unlock()
	if fn != nil {
		fn(ctx, info)
	}
}

func (i *interceptor) onDispatch(ctx context.Context, methods []string) {
	i.mu.Lock()
	fn := i.dispatch
	i.mu.Unlock()
	if fn != nil {
		fn(ctx, methods)
	}
}

// onAdmission runs after authentication admission, before dispatch.
func (i *interceptor) onAdmission(ctx context.Context, keys []publication.Key, methods []string) {
	i.mu.Lock()
	fn := i.admitted2
	i.mu.Unlock()
	if fn != nil {
		fn(ctx, keys, methods)
	}
}

func (i *interceptor) setAdmission(fn func(context.Context, []publication.Key, []string)) {
	i.mu.Lock()
	i.admitted2 = fn
	i.mu.Unlock()
}

func (i *interceptor) set(staged, admitted func(context.Context, publication.FrameInfo), dispatch func(context.Context, []string)) {
	i.mu.Lock()
	i.staged, i.admitted, i.dispatch = staged, admitted, dispatch
	i.mu.Unlock()
}

func (i *interceptor) clear() { i.set(nil, nil, nil); i.setAdmission(nil) }

// hostOptions customizes one owner instance.
type hostOptions struct {
	owner        string
	fence        publication.Config
	floorTimeout time.Duration
	// pgProxy (TEST-ONLY, PostgreSQL only) makes the host open its store
	// through the fault proxy's loopback address instead of the engine's
	// direct DSN. Only the host's store (h.raw, h.store and the lease) goes
	// through it; the engine probe, engines() admin connection and direct
	// readback handles keep the direct DSN. Create the proxy before the host
	// so its cleanup runs after the host has closed its store.
	pgProxy *pgProxy
	// prepare is fixture setup that newHost runs on the raw store and lease
	// after the stock ontology seed and before the owner is composed. It
	// runs once per store (never on reopen or for a second owner).
	prepare func(*host)
	// tracer (TEST-ONLY, optional) receives every event the owner reports
	// through its Config.Tracer (owner and fence events, not the store or
	// floor client events) after the recorder has recorded it. It runs on
	// the reporting goroutine, inside the fence where the fence reports a
	// decision: a pause there holds that side of the fence.
	tracer publication.Tracer
	// provider, when set, builds the host's authentication provider around
	// its API-key ring (F4 composes credential issuers for issuer stops).
	provider func(*authnapikey.Provider) authn.Provider
	// beforeDispatch (TEST-ONLY) is installed as the composition's httpjson
	// BeforeDispatch seam (authzrpc.Config.HTTP.BeforeDispatch). The owner
	// runs it before its own seam on every validated /rpc/v1 dispatch, with
	// the request's stop keys, request and connection already bound. A
	// pre-COMMIT callback it binds with driver.WithWorkflowScopeAuthority
	// replaces the owner's CheckCommit binding for that request, so such a
	// callback must call the owner's CheckCommit (owner.Owner.CheckCommit:
	// the fence's check with the owner's typed refusals) itself.
	beforeDispatch func(context.Context, []byte) context.Context
}

// host is one owner instance on one engine.
type host struct {
	t        *testing.T
	ctx      context.Context
	e        engine
	recorder *publication.Recorder
	floor    *registryProcess
	keys     *authnapikey.Provider
	issuer   ed25519.PrivateKey
	opts     hostOptions
	hooks    *interceptor
	probe    *engineProbe

	raw    driver.Store
	store  *countingStore
	lease  driver.ActiveLease
	facts  *authzrpc.MutableFacts
	base   authzfixed.Facts
	owner  *owner.Owner
	public *httptest.Server
	trust  *httptest.Server
	seeded bool
}

// newHost opens the store, seeds the protected ontology source once, binds
// the facts and builds (but does not start) the owner.
func newHost(t *testing.T, e engine, floor *registryProcess, recorder *publication.Recorder, opts hostOptions) *host {
	t.Helper()
	if opts.owner == "" {
		opts.owner = "owner-a"
	}
	issuerPublic, issuerPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = issuerPublic
	h := &host{t: t, ctx: context.Background(), e: e, recorder: recorder, floor: floor, opts: opts, hooks: &interceptor{}, issuer: issuerPrivate,
		keys: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})}
	h.open()
	t.Cleanup(h.close)
	h.seed()
	if opts.prepare != nil {
		opts.prepare(h)
	}
	h.bind()
	return h
}

func (h *host) open() {
	h.t.Helper()
	open := h.e.open
	if h.opts.pgProxy != nil {
		open = h.opts.pgProxy.opener(h.t, h.e)
	}
	raw, err := open(h.ctx)
	if err != nil {
		h.t.Fatal(redactDSN(err.Error()))
	}
	h.raw = raw
	h.store = newCountingStore(h.t, raw, h.recorder)
	h.lease, err = raw.Lease(h.ctx, "v1fence-"+h.opts.owner, driver.LeaseTTL)
	if err != nil {
		h.t.Fatal(err)
	}
	if h.probe == nil {
		h.probe = newEngineProbe(h.t, h.e)
	}
}

func (h *host) seed() {
	h.t.Helper()
	body, err := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err = conformance.Seed(h.ctx, h.raw, h.lease, driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "system", ID: "v1fence-ontology-fixture"},
	}, []conformance.FixtureChange{{Ref: sourceRef, Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		h.t.Fatal(err)
	}
	m := h.meta()
	ns := authz.Namespace{StoreID: string(m.StoreID), Incarnation: m.Incarnation, InstallationID: "fixed", Authority: ref("authority")}
	h.base = authzfixed.Facts{Namespace: ns,
		Projects: []authzfixed.Project{{Ref: ref(project), Name: project, InstallationID: "fixed", Active: true}},
		Grants:   []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: ownerUser.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: ref(project)}, Role: "involved"}},
	}
	h.seeded = true
}

// bind builds a new owner on the current store and lease.
func (h *host) bind() {
	h.t.Helper()
	var err error
	h.facts, err = authzrpc.NewMutableFacts(h.base)
	if err != nil {
		h.t.Fatal(err)
	}
	fence := h.opts.fence
	fence.Hooks.Staged = h.hooks.onStaged
	fence.Hooks.Admitted = h.hooks.onAdmitted
	var provider authn.Provider = h.keys
	if h.opts.provider != nil {
		provider = h.opts.provider(h.keys)
	}
	h.owner, err = owner.New(h.ctx, owner.Config{
		Host: authzrpc.Config{
			Store: h.store, Lease: h.lease, Provider: provider, Facts: h.facts,
			Namespace: h.base.Namespace, DefaultProject: project, Hierarchy: true,
			Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(sourceRef)),
			HTTP:  httpjson.Config{BeforeDispatch: h.opts.beforeDispatch},
		},
		Registry:     h.floor.client(h.t, h.recorder),
		Verifier:     h.floor.verifier(),
		Binding:      owner.Binding{Installation: installation, Owner: h.opts.owner},
		Fence:        fence,
		Tracer:       h.ownerTracer(),
		FloorTimeout: h.opts.floorTimeout,
		Issuers:      map[string]owner.IssuerConfig{"v1fence-issuer": {Key: h.issuer.Public().(ed25519.PublicKey), Namespace: []string{"v1fence-issuer"}}},
		Hooks:        owner.Hooks{AfterAdmission: h.hooks.onAdmission, Resolving: h.hooks.onResolving},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	// Serve through the owner's own server helper: connection binding and
	// bounded timeouts as a composition would install them.
	h.public = httptest.NewUnstartedServer(nil)
	h.public.Config = h.owner.HTTPServer()
	h.public.Start()
	h.trust = httptest.NewServer(h.owner.TrustedHandler())
}

func (h *host) start() authorityfloor.TermReceipt {
	h.t.Helper()
	h.renew()
	term, err := h.owner.Start(h.ctx)
	if err != nil {
		h.t.Fatalf("owner start: %v", err)
	}
	return term
}

// renew renews the store lease. It is called only between measured release
// windows: a renewal is a store write on both engines.
func (h *host) renew() {
	h.t.Helper()
	if err := h.lease.Renew(h.ctx); err != nil {
		h.t.Fatalf("lease renew: %v", err)
	}
}

func (h *host) issue(by model.PrincipalRef) string {
	h.t.Helper()
	issued, err := h.keys.Issue(by, time.Now().Add(2*time.Hour))
	if err != nil {
		h.t.Fatal(err)
	}
	return issued.Token
}

func (h *host) meta() driver.Meta {
	h.t.Helper()
	m, err := h.raw.Meta(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return m
}

func (h *host) conn(j *journal) *conn { return newConn(h.t, h.public.URL, j) }

// shutdown closes the servers, then the lease and store (no owner close).
func (h *host) shutdown() {
	if h.public != nil {
		h.public.Close()
		h.public = nil
	}
	if h.trust != nil {
		h.trust.Close()
		h.trust = nil
	}
	if h.lease != nil {
		_ = h.lease.Release(h.ctx)
		h.lease = nil
	}
	if h.raw != nil {
		_ = h.raw.Close()
		h.raw = nil
	}
}

func (h *host) close() { h.shutdown() }

// reopen performs a cold reopen: servers, lease and store close; a new store
// handle, lease and owner are built on the same durable store. The key
// provider is kept so a still-valid key keeps authenticating and a stopped
// key is refused because of its durable stop.
func (h *host) reopen() {
	h.t.Helper()
	h.shutdown()
	h.open()
	h.bind()
}

// secondOwner builds a second runtime owner instance for the same
// installation on the same store and lease, with its own servers. It shares
// no owner state with h.
func (h *host) secondOwner(id string) *host {
	h.t.Helper()
	b := &host{t: h.t, ctx: h.ctx, e: h.e, recorder: h.recorder, floor: h.floor, keys: h.keys, issuer: h.issuer,
		opts:  hostOptions{owner: id, fence: h.opts.fence, floorTimeout: h.opts.floorTimeout, pgProxy: h.opts.pgProxy, provider: h.opts.provider},
		hooks: &interceptor{}, probe: h.probe, raw: h.raw, store: h.store, lease: h.lease, base: h.base, seeded: true}
	b.bind()
	h.t.Cleanup(func() {
		if b.public != nil {
			b.public.Close()
		}
		if b.trust != nil {
			b.trust.Close()
		}
	})
	return b
}

// issuerStop posts a notice signed by the fixture issuer to the trusted host
// route and returns the socket-observed response.
func (h *host) issuerStop(c *journal, notice owner.IssuerNotice) wireCall {
	h.t.Helper()
	notice.Issuer = "v1fence-issuer"
	notice.Signature = hex.EncodeToString(ed25519.Sign(h.issuer, owner.NoticeBytes(notice)))
	body, err := json.Marshal(notice)
	if err != nil {
		h.t.Fatal(err)
	}
	return newConn(h.t, h.trust.URL, c).post("", "issuer", "issuer-stop", owner.IssuerStopPath, body)
}

// statusBySecret reads one stop's status through the public control route.
func (h *host) statusBySecret(c *conn, statusSecret string) wireCall {
	h.t.Helper()
	body, err := json.Marshal(map[string]string{"statusSecret": statusSecret})
	if err != nil {
		h.t.Fatal(err)
	}
	return c.post("", "status-secret", "stop-status", owner.StopStatusPath, body)
}

// journalState reads the owner's durable journal checkpoint as readback.
func (h *host) journalCheckpoint() (uint64, json.RawMessage) {
	h.t.Helper()
	cp, err := h.raw.(fullStore).LoadCheckpoint(h.ctx, "plug.v1.owner/"+installation)
	if err != nil {
		h.t.Fatal(err)
	}
	return cp.Generation, json.RawMessage(cp.Payload)
}

// ownerTracer is the owner's tracer: the recorder, then the optional
// TEST-ONLY hostOptions.tracer.
func (h *host) ownerTracer() publication.Tracer {
	if h.opts.tracer == nil {
		return h.recorder
	}
	return publication.Tee{h.recorder, h.opts.tracer}
}

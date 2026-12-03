package v1compose_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Fixture constants. The installation, owner, issuers and relying party are
// disposable and fixture-scoped; the operator key is a fixture-only root.
const (
	installation  = "v1compose"
	ownerID       = "owner-a"
	audience      = "plug:v1-compose"
	rpID          = "plug.test"
	confirmOrigin = "https://confirm.plug.test"
	project       = "v1c"
	peopleIssuer  = "people_idp"
	buildIssuer   = "build_issuer"
	teamID        = "0000000001"
	journalKey    = "plug.v1.owner/" + installation
)

var sourceRef = nodeRef("ontology/v1-compose")

func nodeRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// clock is the controllable host clock shared by the registry, the presence
// service, the issuer rings and the owner journal. It is fixture state, not
// a production hook.
type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().UTC().Add(c.offset)
}

// identity is one fixture caller. token is the bearer secret; it is sent
// only in the Authorization header and never written to evidence.
type identity struct {
	label         string
	issuer        *principalauthn.Issuer
	subject       string
	kind          principal.Kind
	node          model.Ref
	nodeType      string
	sponsor       *model.PrincipalRef
	token         string
	credential    principal.Credential
	authenticator *virtualauthn.Authenticator
}

// admissionHooks routes the owner's AfterAdmission evidence hook to the
// callback a cell installs; nil installs nothing.
type admissionHooks struct {
	mu sync.Mutex
	fn func(ctx context.Context, keys []publication.Key, methods []string)
}

func (a *admissionHooks) set(fn func(ctx context.Context, keys []publication.Key, methods []string)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fn = fn
}

func (a *admissionHooks) call(ctx context.Context, keys []publication.Key, methods []string) {
	a.mu.Lock()
	fn := a.fn
	a.mu.Unlock()
	if fn != nil {
		fn(ctx, keys, methods)
	}
}

// traceTap is a test seam on the composed host's tracer: after the recorder
// has recorded an event, it runs the callback a cell installed, on the
// reporting goroutine; nil installs nothing. The fence reports a decision
// while the side of the fence that made it is still held, and the Tracer
// contract permits only reads there. A cell may still use the seam to latch
// the fence (Latch takes no gate side and never waits) or to sleep while a
// request holds the shared side (C4's protected-gate cases); it must clear
// the callback after each call.
type traceTap struct {
	mu sync.Mutex
	fn func(publication.Event)
}

func (a *traceTap) set(fn func(publication.Event)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fn = fn
}

func (a *traceTap) Trace(event publication.Event) {
	a.mu.Lock()
	fn := a.fn
	a.mu.Unlock()
	if fn != nil {
		fn(event)
	}
}

// hostOptions tunes one host. Zero values select the K2 fence defaults and
// the presence and fence composition alone; profile selects a full V1 host
// (fullhost_test.go).
type hostOptions struct {
	fence   publication.Config
	profile v1compose.Profile
}

// host is one disposable composed V1 owner host per engine, built by the
// production v1compose.New: the stock fixed CP7 composition with the
// binding-aware provider and the step-up extension, under the fence owner
// (term, release fence, identity.stop, stop provider, watch transport). The
// issuers, their rings, the operator key and the external floor registry
// survive a cold reopen; the store handle, lease and every host component
// are rebuilt.
type host struct {
	t        *testing.T
	ctx      context.Context
	e        engine
	ev       *evidence
	opts     hostOptions
	clock    *clock
	people   *principalauthn.Issuer
	build    *principalauthn.Issuer
	operator *virtualauthn.Operator
	floor    *registryProcess
	record   *publication.Recorder
	hooks    *admissionHooks
	tap      *traceTap

	raw     driver.Store
	store   *instrStore
	lease   driver.ActiveLease
	renew   context.CancelFunc
	renewed sync.WaitGroup
	app     *v1compose.Host
	n       *v1compose.NHost
	api     *httptest.Server
	base    string
	trusted *httptest.Server
	facts   authzfixed.Facts
	term    uint64
	seq     int
	// released counts public RPC responses with HTTP 200 and a body: the
	// dispatch results the owner must release through its fence.
	released int
	ids      map[string]*identity
	tokens   []string
	// admissionRetries counts the retries of a transient authn_unavailable
	// that the fence trace shows never reached dispatch (callToken and C4's
	// own call). C6 accepts a refused attempt's registry reads only within
	// this count.
	admissionRetries int
}

func newIssuer(t *testing.T, name string, kinds map[principal.Kind]string, c *clock) *principalauthn.Issuer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }, Now: c.now})
	issuer, err := principalauthn.NewIssuer(principalauthn.IssuerConfig{
		Name: name, Audience: audience, Kinds: kinds, Ring: ring, SigningKey: key, Now: c.now,
		MaxCeiling: principal.Ceiling{Actions: []string{"read", "attest", "write"}, Resources: []string{"*"}, Scopes: []string{"*"}, Delegation: []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

// newHost opens a fresh store on engine e, seeds the stock ontology source,
// starts the external floor registry process, composes the host with
// v1compose.New, opens the owner term, installs the protected registry and
// enrolls each human's virtual authenticator.
func newHost(t *testing.T, e engine, cell string, opts hostOptions) *host {
	t.Helper()
	h := newBareHost(t, e, cell, opts)
	h.bind()
	h.start()
	h.installRegistry()
	return h
}

// newBareHost opens and seeds the store but composes nothing.
func newBareHost(t *testing.T, e engine, cell string, opts hostOptions) *host {
	t.Helper()
	h := &host{t: t, ctx: context.Background(), e: e, opts: opts, clock: &clock{}, ids: map[string]*identity{},
		record: &publication.Recorder{}, hooks: &admissionHooks{}, tap: &traceTap{}}
	h.ev = newEvidence(t, cell, e.name)
	h.ev.attachTrace(h.record)
	h.people = newIssuer(t, peopleIssuer, map[principal.Kind]string{principal.KindUser: "human", principal.KindAgent: "agent"}, h.clock)
	h.build = newIssuer(t, buildIssuer, map[principal.Kind]string{principal.KindService: "ci_verifier"}, h.clock)
	var err error
	h.operator, err = virtualauthn.NewOperator()
	if err != nil {
		t.Fatal(err)
	}
	h.floor = startRegistry(t, installation, e.storeDir())
	h.open()
	t.Cleanup(h.close)
	if opts.profile != "" {
		h.fhSeed()
		return h
	}
	h.seedOntology(sourceRef, service.OntologySource{Base: ontology.DefaultDocument()})
	m := h.meta()
	ns := authz.Namespace{StoreID: string(m.StoreID), Incarnation: m.Incarnation, InstallationID: installation, Authority: nodeRef("authority")}
	h.facts = authzfixed.Facts{Namespace: ns,
		Projects: []authzfixed.Project{{Ref: nodeRef(project), Name: project, InstallationID: installation, Active: true}},
		Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: "user:hum-alice"},
			Scope: authz.Scope{Kind: authz.ProjectScope, Ref: nodeRef(project)}, Role: "involved"}},
	}
	return h
}

// seedOntology writes one ontology source record through the fixture writer
// on the raw store, before any host component exists.
func (h *host) seedOntology(ref model.Ref, source service.OntologySource) {
	h.t.Helper()
	body, err := service.MarshalOntologySource(source)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := conformance.Seed(h.ctx, h.raw, h.lease, driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "system", ID: "v1-compose-ontology-fixture"},
	}, []conformance.FixtureChange{{Ref: ref, Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		h.t.Fatal(err)
	}
}

// open opens the store, takes the lease, wraps the store with the
// instrumented wrapper every component shares, and renews the lease in the
// background (lease renewal goes through the lease, not the store).
func (h *host) open() {
	h.t.Helper()
	var err error
	h.raw, err = h.e.open(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	h.lease, err = h.raw.Lease(h.ctx, "v1-compose", driver.LeaseTTL)
	if err != nil {
		h.t.Fatal(err)
	}
	h.store = newInstrStore(h.t, h.raw)
	// The full-host cells serve a live watch whose manager reads the store
	// on its own goroutine: attribute violations to the transaction's
	// request or goroutine (see instrStore).
	h.store.concurrentReaders = h.opts.profile != ""
	h.ev.attachStore(h.store)
	ctx, cancel := context.WithCancel(context.Background())
	h.renew = cancel
	lease := h.lease
	h.renewed.Add(1)
	go func() {
		defer h.renewed.Done()
		ticker := time.NewTicker(driver.LeaseRenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = lease.Renew(ctx)
			}
		}
	}()
}

// config is the production composition for this host.
func (h *host) config() v1compose.Config {
	h.t.Helper()
	facts, err := authzrpc.NewMutableFacts(h.facts)
	if err != nil {
		h.t.Fatal(err)
	}
	if h.opts.profile != "" {
		return h.fhConfig(facts)
	}
	return v1compose.Config{
		Host: authzrpc.Config{
			Store: h.store, Lease: h.lease, Facts: facts, Namespace: h.facts.Namespace, DefaultProject: project, Hierarchy: true,
			Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(sourceRef)),
		},
		Installation: installation, Owner: ownerID,
		Floor: h.floor.client(h.t, h.record), Verifier: h.floor.verifier(),
		Issuers:      []*principalauthn.Issuer{h.people, h.build},
		RelyingParty: presence.RelyingParty{ID: rpID, Origins: []string{confirmOrigin}, Timeout: presence.MaxLifetime},
		Operators:    h.operator.Trust(),
		Methods:      []string{"gate.attest"}, HumanTypes: []string{"human"},
		Now: h.clock.now, Tracer: publication.Tee{h.record, h.tap}, Fence: h.opts.fence,
		Hooks:        owner.Hooks{AfterAdmission: h.hooks.call},
		FloorTimeout: 5 * time.Second,
	}
}

// bind composes the host with the production builder and serves its public
// and trusted routes on loopback listeners.
func (h *host) bind() {
	h.t.Helper()
	var err error
	h.app, err = v1compose.New(h.ctx, h.config())
	if err != nil {
		h.t.Fatal(err)
	}
	if h.opts.profile != "" {
		// Full V1 hosts are served by the builder's own loopback listener.
		h.base, err = h.app.Serve()
		if err != nil {
			h.t.Fatal(err)
		}
		h.trusted = httptest.NewServer(h.app.TrustedHandler())
		h.ev.host(strings.TrimPrefix(h.base, "http://"), h.meta())
		return
	}
	h.api = httptest.NewUnstartedServer(nil)
	h.api.Config = h.app.HTTPServer()
	h.api.Start()
	if addr, ok := h.api.Listener.Addr().(*net.TCPAddr); !ok || !addr.IP.IsLoopback() {
		h.t.Fatal("public route must listen on loopback")
	}
	h.trusted = httptest.NewServer(h.app.TrustedHandler())
	h.ev.host(h.api.Listener.Addr().String(), h.meta())
}

// start opens the owner term (external term, journal, fence) before any
// protected write or dispatch.
func (h *host) start() {
	h.t.Helper()
	if err := h.lease.Renew(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	term, err := h.app.Start(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	h.term = term.Term
	h.ev.readback("start", "owner term opened", map[string]any{"term": term.Term, "serving": h.app.Fence().Serving()})
}

// installRegistry writes the protected registry through the trusted offline
// host operations (each a fenced protected commit): issuer entries,
// principal nodes, bindings, genuine credentials issued by each issuer ring,
// then authenticator enrollment through the operator route.
func (h *host) installRegistry() {
	h.t.Helper()
	if h.opts.profile != "" {
		h.fhInstall()
		return
	}
	for _, issuer := range []*principalauthn.Issuer{h.people, h.build} {
		if _, err := h.app.Registry().PutIssuer(h.ctx, issuer.Entry()); err != nil {
			h.t.Fatal(err)
		}
	}
	h.addIdentity(&identity{label: "alice", issuer: h.people, subject: "alice@people", kind: principal.KindUser, node: nodeRef("hum-alice"), nodeType: "human"}, map[string]string{"employment": "current"}, nil)
	h.addIdentity(&identity{label: "bob", issuer: h.people, subject: "bob@people", kind: principal.KindUser, node: nodeRef("hum-bob"), nodeType: "human"}, map[string]string{"employment": "current"}, nil)
	h.addIdentity(&identity{label: "ci", issuer: h.build, subject: "ci-runner", kind: principal.KindService, node: nodeRef("svc-ci"), nodeType: "ci_verifier"}, nil, []model.Ref{nodeRef(teamID)})
	for _, label := range []string{"alice", "bob"} {
		h.enroll(h.ids[label])
	}
}

// addIdentity registers a principal node, binds the issuer subject and has
// the issuer issue a genuine API-key credential recorded in the registry.
func (h *host) addIdentity(id *identity, fields map[string]string, memberOf []model.Ref) {
	h.t.Helper()
	if _, err := h.app.Registry().PutNode(h.ctx, principal.Node{Ref: id.node, Type: id.nodeType, Status: principal.StatusActive, Fields: fields, MemberOf: memberOf}); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.app.Registry().Bind(h.ctx, id.issuer.Name(), id.subject, id.kind, id.node); err != nil {
		h.t.Fatal(err)
	}
	h.issue(id)
	h.ids[id.label] = id
}

// issue has the identity's issuer mint a fresh two-hour credential for it.
func (h *host) issue(id *identity) {
	h.t.Helper()
	issued, err := id.issuer.Issue(h.ctx, h.app.Registry(), principalauthn.IssueRequest{
		Subject: id.subject, Kind: id.kind, Principal: id.node, Sponsor: id.sponsor, ExpiresAt: h.clock.now().Add(2 * time.Hour),
	})
	if err != nil {
		h.t.Fatalf("issue %s: %v", id.label, err)
	}
	id.token, id.credential = issued.Token, issued.Credential
	h.tokens = append(h.tokens, issued.Token)
}

// enroll creates the human's virtual authenticator and admits its credential
// through the trusted offline operator route (not a public method).
func (h *host) enroll(id *identity) {
	h.t.Helper()
	a, err := virtualauthn.New(rpID, confirmOrigin)
	if err != nil {
		h.t.Fatal(err)
	}
	canonical, signature, err := h.operator.Enroll(a, installation, rpID, id.node, h.clock.now())
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.app.Presence().Enroll(h.ctx, canonical, signature); err != nil {
		h.t.Fatalf("enroll %s: %v", id.label, err)
	}
	id.authenticator = a
}

// shutdown closes the listeners, stops renewal, releases the lease and
// closes the store. It does not close the owner term.
func (h *host) shutdown() {
	if h.api != nil {
		h.api.Close()
		h.api = nil
	}
	if h.base != "" {
		// A failed cell can leave a watch stream open. Bound the graceful
		// shutdown: when it ends, the builder closes every remaining
		// connection (Host.Shutdown and NHost.Shutdown fall back to Close).
		ctx, cancel := context.WithTimeout(h.ctx, 10*time.Second)
		if h.n != nil {
			_ = h.n.Shutdown(ctx)
		} else if h.app != nil {
			_ = h.app.Shutdown(ctx)
		}
		cancel()
		h.base = ""
	}
	if h.trusted != nil {
		h.trusted.Close()
		h.trusted = nil
	}
	if h.renew != nil {
		h.renew()
		h.renewed.Wait()
		h.renew = nil
	}
	if h.lease != nil {
		if err := h.lease.Release(h.ctx); err != nil {
			h.t.Error(err)
		}
		h.lease = nil
	}
	if h.raw != nil {
		if err := h.raw.Close(); err != nil {
			h.t.Error(err)
		}
		h.raw = nil
	}
}

func (h *host) close() { h.shutdown() }

// reopen is a clean owner close and a cold restart of the Plug host on the
// same durable store: every host component is rebuilt by v1compose.New and
// the next term opens. Store identity, incarnation, graph head, graph rows
// and protected records must be unchanged; only the owner journal records
// the close and the next start.
func (h *host) reopen(step string) {
	h.t.Helper()
	before := h.digest()
	meta := h.meta()
	if _, err := h.app.Close(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	term := h.term
	h.shutdown()
	h.open()
	h.bind()
	h.start()
	after := h.digest()
	if got := h.meta(); got.StoreID != meta.StoreID || got.Incarnation != meta.Incarnation || got.Head != meta.Head {
		h.t.Fatalf("%s: cold reopen changed store identity or head: %+v -> %+v", step, meta, got)
	}
	if after.Graph != before.Graph || after.Protected != before.Protected || after.Other != before.Other || h.term != term+1 {
		h.t.Fatalf("%s: cold reopen changed durable state or did not open the next term: %+v -> %+v, term %d -> %d", step, before, after, term, h.term)
	}
	h.ev.readback(step, "cold reopen", map[string]any{"termBefore": term, "termAfter": h.term, "digestBefore": before, "digestAfter": after})
}

func (h *host) meta() driver.Meta {
	h.t.Helper()
	m, err := h.raw.Meta(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return m
}

// latestTerm reads the floor registry's current term for evidence.
func (h *host) latestTerm() authorityfloor.TermReceipt {
	h.t.Helper()
	receipt, ok := h.app.Owner().Term()
	if !ok {
		h.t.Fatal("the owner has no open term")
	}
	return receipt
}

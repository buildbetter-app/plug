package v1presence_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Fixture constants. The installation, issuers and relying party are
// disposable and fixture-scoped; the operator key is a fixture-only root.
const (
	installation  = "production"
	audience      = "plug:v1-presence"
	rpID          = "plug.test"
	confirmOrigin = "https://confirm.plug.test"
	project       = "v1p"
	peopleIssuer  = "people_idp"
	buildIssuer   = "build_issuer"
	teamID        = "0000000001"
)

var sourceRef = nodeRef("ontology/v1-presence")

func nodeRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// clock is the controllable host clock shared by the registry, the presence
// service and the issuer rings. It is fixture state, not a production hook.
type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().UTC().Add(c.offset)
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

// identity is one fixture caller. Token is the bearer secret; it is sent only
// in the Authorization header and never written to evidence.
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

func (id *identity) actor() model.PrincipalRef {
	actor, err := principal.ActorFor(id.kind, id.node, id.sponsor)
	if err != nil {
		panic(err)
	}
	return actor
}

// admissionProbe is test-side instrumentation around the real binding-aware
// provider. It delegates every call unchanged and records the admission
// duration and outcome class (never the bearer) so a transient
// authn_unavailable has per-request diagnostics in the evidence.
type admissionProbe struct {
	inner *principalauthn.Provider
	mu    sync.Mutex
	last  admissionSample
}

type admissionSample struct {
	Micros   int64  `json:"micros"`
	Outcome  string `json:"outcome"`
	Deadline string `json:"deadline,omitempty"`
}

func (p *admissionProbe) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	actor, _, err := p.AuthenticateCredential(ctx, token)
	return actor, err
}

func (p *admissionProbe) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, authn.Credential, error) {
	start := time.Now()
	actor, credential, err := p.inner.AuthenticateCredential(ctx, token)
	sample := admissionSample{Micros: time.Since(start).Microseconds(), Outcome: "admitted"}
	if err != nil {
		sample.Outcome = err.Error()
	}
	if ctx.Err() != nil {
		sample.Deadline = ctx.Err().Error()
	}
	p.mu.Lock()
	p.last = sample
	p.mu.Unlock()
	return actor, credential, err
}

func (p *admissionProbe) sample() admissionSample {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// host is one disposable fixed-policy host per engine: the stock
// authzrpc.New composition (fixed CP7 checker, guarded service, loopback
// HTTP JSON) with the binding-aware API-key provider and the step-up
// extension. The issuers, their rings and the operator key are external to
// the Plug host and survive a cold reopen; the store, registry, service,
// extension and composition are rebuilt.
type host struct {
	t        *testing.T
	ctx      context.Context
	e        engine
	ev       *evidence
	clock    *clock
	people   *principalauthn.Issuer
	build    *principalauthn.Issuer
	operator *virtualauthn.Operator

	store    driver.Store
	lease    driver.ActiveLease
	renew    context.CancelFunc
	renewed  sync.WaitGroup
	registry *principal.Registry
	service  *presence.Service
	ext      *stepup.Extension
	provider *principalauthn.Provider
	probe    *admissionProbe
	comp     *authzrpc.Composition
	api      *httptest.Server
	base     authzfixed.Facts
	seq      int
	ids      map[string]*identity
	tokens   []string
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

// newHost opens a fresh store on engine e, installs the protected registry
// (issuers, principal nodes, bindings, issued credentials), enrolls each
// human's virtual authenticator through the offline operator route and binds
// the composition on a loopback listener.
func newHost(t *testing.T, e engine, cell string) *host {
	t.Helper()
	h := &host{t: t, ctx: context.Background(), e: e, clock: &clock{}, ids: map[string]*identity{}}
	h.ev = newEvidence(t, cell, e.name)
	h.people = newIssuer(t, peopleIssuer, map[principal.Kind]string{principal.KindUser: "human", principal.KindAgent: "agent"}, h.clock)
	h.build = newIssuer(t, buildIssuer, map[principal.Kind]string{principal.KindService: "ci_verifier"}, h.clock)
	var err error
	h.operator, err = virtualauthn.NewOperator()
	if err != nil {
		t.Fatal(err)
	}
	h.open()
	t.Cleanup(h.close)
	body, err := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conformance.Seed(h.ctx, h.store, h.lease, driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "system", ID: "v1-presence-ontology-fixture"},
	}, []conformance.FixtureChange{{Ref: sourceRef, Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		t.Fatal(err)
	}
	m := h.meta()
	ns := authz.Namespace{StoreID: string(m.StoreID), Incarnation: m.Incarnation, InstallationID: installation, Authority: nodeRef("authority")}
	h.base = authzfixed.Facts{Namespace: ns,
		Projects: []authzfixed.Project{{Ref: nodeRef(project), Name: project, InstallationID: installation, Active: true}},
		Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: "user:hum-alice"},
			Scope: authz.Scope{Kind: authz.ProjectScope, Ref: nodeRef(project)}, Role: "involved"}},
	}
	h.bind()
	h.installRegistry()
	return h
}

func (h *host) open() {
	h.t.Helper()
	var err error
	h.store, err = h.e.driver.Open(h.ctx, driver.Config{DSN: h.e.dsn})
	if err != nil {
		h.t.Fatal(err)
	}
	h.lease, err = h.store.Lease(h.ctx, "v1-presence", driver.LeaseTTL)
	if err != nil {
		h.t.Fatal(err)
	}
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

// bind (re)builds every host component on the current store: registry,
// binding-aware provider, presence service, step-up extension and the stock
// fixed composition. No test authorizer, rule set or caller source exists.
func (h *host) bind() {
	h.t.Helper()
	var err error
	h.registry, err = principal.NewRegistry(principal.RegistryConfig{Installation: installation, Store: h.store, Lease: h.lease, Now: h.clock.now})
	if err != nil {
		h.t.Fatal(err)
	}
	h.provider, err = principalauthn.NewProvider(principalauthn.ProviderConfig{Issuers: []*principalauthn.Issuer{h.people, h.build}, Resolver: h.registry.AdmissionResolver(), Now: h.clock.now})
	if err != nil {
		h.t.Fatal(err)
	}
	h.probe = &admissionProbe{inner: h.provider}
	h.service, err = presence.NewService(presence.ServiceConfig{
		Installation: installation, Store: h.store, Lease: h.lease,
		RelyingParty: presence.RelyingParty{ID: rpID, Origins: []string{confirmOrigin}, Timeout: presence.MaxLifetime},
		Operators:    h.operator.Trust(), Registry: h.registry,
		Methods: []string{"gate.attest"}, HumanTypes: []string{"human"}, Now: h.clock.now,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.ext, err = stepup.New(stepup.Config{Service: h.service, Registry: h.registry})
	if err != nil {
		h.t.Fatal(err)
	}
	facts, err := authzrpc.NewMutableFacts(h.base)
	if err != nil {
		h.t.Fatal(err)
	}
	h.comp, err = authzrpc.New(h.ctx, authzrpc.Config{
		Store: h.store, Lease: h.lease, Provider: h.probe, Facts: facts,
		Namespace: h.base.Namespace, DefaultProject: project, Hierarchy: true,
		Audit:      service.NewTrackedOntologyAudit(service.StaticOntologySource(sourceRef)),
		Extensions: []authzrpc.HostExtension{h.ext},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.api = httptest.NewServer(h.comp.Handler)
	if addr, ok := h.api.Listener.Addr().(*net.TCPAddr); !ok || !addr.IP.IsLoopback() {
		h.t.Fatal("public route must listen on loopback")
	}
	h.ev.host(h.api.Listener.Addr().String(), h.meta())
}

// installRegistry writes the protected registry through the trusted offline
// host operations: issuer entries, principal nodes, bindings, then genuine
// credentials issued by each issuer ring, then authenticator enrollment.
func (h *host) installRegistry() {
	h.t.Helper()
	for _, issuer := range []*principalauthn.Issuer{h.people, h.build} {
		if _, err := h.registry.PutIssuer(h.ctx, issuer.Entry()); err != nil {
			h.t.Fatal(err)
		}
	}
	alice := model.PrincipalRef{Kind: "user", ID: "user:hum-alice"}
	h.addIdentity(&identity{label: "alice", issuer: h.people, subject: "alice@people", kind: principal.KindUser, node: nodeRef("hum-alice"), nodeType: "human"}, map[string]string{"employment": "current"}, nil)
	h.addIdentity(&identity{label: "bob", issuer: h.people, subject: "bob@people", kind: principal.KindUser, node: nodeRef("hum-bob"), nodeType: "human"}, map[string]string{"employment": "current"}, nil)
	h.addIdentity(&identity{label: "ci", issuer: h.build, subject: "ci-runner", kind: principal.KindService, node: nodeRef("svc-ci"), nodeType: "ci_verifier"}, nil, []model.Ref{nodeRef(teamID)})
	h.addIdentity(&identity{label: "worker", issuer: h.people, subject: "worker-agent", kind: principal.KindAgent, node: nodeRef("agt-worker"), nodeType: "agent", sponsor: &alice}, nil, nil)
	for _, label := range []string{"alice", "bob"} {
		h.enroll(h.ids[label])
	}
}

// addIdentity registers a principal node, binds the issuer subject and has
// the issuer issue a genuine API-key credential recorded in the registry.
func (h *host) addIdentity(id *identity, fields map[string]string, memberOf []model.Ref) {
	h.t.Helper()
	if _, err := h.registry.PutNode(h.ctx, principal.Node{Ref: id.node, Type: id.nodeType, Status: principal.StatusActive, Fields: fields, MemberOf: memberOf}); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.registry.Bind(h.ctx, id.issuer.Name(), id.subject, id.kind, id.node); err != nil {
		h.t.Fatal(err)
	}
	h.issue(id)
	h.ids[id.label] = id
}

// issue has the identity's issuer mint a fresh two-hour credential for it.
func (h *host) issue(id *identity) { h.issueUntil(id, h.clock.now().Add(2*time.Hour)) }

// issueUntil has the identity's issuer mint a credential expiring at expires.
func (h *host) issueUntil(id *identity, expires time.Time) {
	h.t.Helper()
	issued, err := id.issuer.Issue(h.ctx, h.registry, principalauthn.IssueRequest{
		Subject: id.subject, Kind: id.kind, Principal: id.node, Sponsor: id.sponsor, ExpiresAt: expires,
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
	if _, err := h.service.Enroll(h.ctx, canonical, signature); err != nil {
		h.t.Fatalf("enroll %s: %v", id.label, err)
	}
	id.authenticator = a
}

func (h *host) close() {
	if h.api != nil {
		h.api.Close()
		h.api = nil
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
	if h.store != nil {
		if err := h.store.Close(); err != nil {
			h.t.Error(err)
		}
		h.store = nil
	}
}

// reopen is a cold restart of the Plug host on the same durable store. The
// external issuers, rings and operator key persist; every host component is
// rebuilt. Store identity, incarnation and graph head must be unchanged and
// the lease epoch must advance.
func (h *host) reopen(step string) {
	h.t.Helper()
	before := h.meta()
	epoch := h.lease.Epoch()
	digestBefore := h.digest()
	h.close()
	h.open()
	h.bind()
	after := h.meta()
	if !reflect.DeepEqual(before, after) {
		h.t.Fatalf("cold reopen changed identity or head: before=%+v after=%+v", before, after)
	}
	if h.lease.Epoch() <= epoch {
		h.t.Fatalf("cold reopen did not advance the lease epoch: %d -> %d", epoch, h.lease.Epoch())
	}
	digestAfter := h.digest()
	if digestBefore != digestAfter {
		h.t.Fatalf("cold reopen changed durable state: %+v -> %+v", digestBefore, digestAfter)
	}
	h.ev.readback(step, "cold-reopen", map[string]any{"meta": after, "leaseEpochBefore": epoch, "leaseEpochAfter": h.lease.Epoch(), "digest": digestAfter})
}

func (h *host) meta() driver.Meta {
	h.t.Helper()
	m, err := h.store.Meta(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return m
}

// rpcError is the JSON-RPC error envelope.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Code      string         `json:"code"`
		Retryable bool           `json:"retryable"`
		Hint      string         `json:"hint"`
		Details   map[string]any `json:"details"`
	} `json:"data"`
}

// reply is one recorded public wire exchange.
type reply struct {
	Status   int
	Request  []byte
	Response []byte
	Result   json.RawMessage
	Error    *rpcError
	Replayed bool
}

// call sends one JSON-RPC request as the named identity over loopback HTTP.
func (h *host) call(step, who, method string, params map[string]any) reply {
	h.t.Helper()
	id, ok := h.ids[who]
	if !ok {
		h.t.Fatalf("unknown identity %q", who)
	}
	return h.callToken(step, who, id.token, method, params)
}

// callToken sends one JSON-RPC request with an explicit bearer. A retryable
// authn_unavailable (HTTP 503) never reaches a handler; it is recorded with
// its measured admission diagnostics, required to change no durable state,
// and retried a bounded number of times. Every other outcome is returned
// unchanged for exact assertion.
func (h *host) callToken(step, who, token, method string, params map[string]any) reply {
	h.t.Helper()
	for attempt := 1; ; attempt++ {
		before := h.digest()
		r := h.callOnce(step, who, token, method, params, before)
		if r.Status != http.StatusServiceUnavailable || r.Error == nil || r.Error.Data.Code != "authn_unavailable" || !r.Error.Data.Retryable || attempt == 4 {
			return r
		}
		h.conserve(step+"/transient-admission", before)
		h.ev.readback(step, "transient admission unavailable (retryable 503, no handler reached); retried", map[string]any{"attempt": attempt, "admission": h.probe.sample()})
		time.Sleep(25 * time.Millisecond)
	}
}

// callOnce sends one JSON-RPC request. The bearer is sent only in the
// Authorization header; evidence records the request body, the response
// body, the HTTP status and the state digests around it.
func (h *host) callOnce(step, who, token, method string, params map[string]any, before digest) reply {
	h.t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	h.seq++
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": h.seq, "method": method, "params": params})
	if err != nil {
		h.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(h.ctx, http.MethodPost, h.api.URL+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := h.api.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		h.t.Fatal(err)
	}
	after := h.digest()
	r := reply{Status: res.StatusCode, Request: body, Response: raw}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
		Meta   struct {
			Replayed bool `json:"replayed"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		h.t.Fatalf("%s: non-JSON response (HTTP %d): %s", step, res.StatusCode, raw)
	}
	r.Result, r.Error, r.Replayed = envelope.Result, envelope.Error, envelope.Meta.Replayed
	h.credentialFree(step, raw)
	h.ev.wire(step, who, method, r, before, after)
	return r
}

// credentialFree fails if any issued bearer appears in recorded bytes.
func (h *host) credentialFree(step string, data []byte) {
	h.t.Helper()
	for _, token := range h.tokens {
		if token != "" && bytes.Contains(data, []byte(token)) {
			h.t.Fatalf("%s: response discloses a bearer credential", step)
		}
	}
}

// ok requires a JSON-RPC result.
func (h *host) ok(step string, r reply) json.RawMessage {
	h.t.Helper()
	if r.Status != http.StatusOK || r.Error != nil || len(r.Result) == 0 {
		h.t.Fatalf("%s: want success, got HTTP %d %s", step, r.Status, r.Response)
	}
	return r.Result
}

// refusedPresence requires the typed human_presence_required refusal with
// the given class and reason.
func (h *host) refusedPresence(step string, r reply, class presence.Class, reason string) {
	h.t.Helper()
	if r.Status != http.StatusOK || r.Error == nil || r.Error.Data.Code != string(presence.CodeHumanPresenceRequired) ||
		r.Error.Data.Details["class"] != string(class) || r.Error.Data.Details["reason"] != reason || len(r.Result) != 0 {
		h.t.Fatalf("%s: want human_presence_required %s/%s, got HTTP %d %s", step, class, reason, r.Status, r.Response)
	}
}

// refusedCode requires a typed JSON-RPC error code with no result.
func (h *host) refusedCode(step string, r reply, code string) {
	h.t.Helper()
	if r.Error == nil || r.Error.Data.Code != code || len(r.Result) != 0 {
		h.t.Fatalf("%s: want %s, got HTTP %d %s", step, code, r.Status, r.Response)
	}
}

// unauthenticated requires admission refusal with zero authority: HTTP 401,
// typed unauthenticated and no result.
func (h *host) unauthenticated(step string, r reply) {
	h.t.Helper()
	if r.Status != http.StatusUnauthorized || r.Error == nil || r.Error.Data.Code != "unauthenticated" || len(r.Result) != 0 {
		h.t.Fatalf("%s: want HTTP 401 unauthenticated, got HTTP %d %s", step, r.Status, r.Response)
	}
}

// idemKey derives a stable 32-hex idempotency key from a step label.
func idemKey(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:16])
}

package v1host

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Host lifecycle events, as recorded in hosts.jsonl.
const (
	EventOpen   = "open"
	EventReopen = "reopen"
	EventRebind = "rebind"
	EventClose  = "close"
)

const (
	// hostTimeout bounds opening, seeding, binding and closing one host.
	hostTimeout = 2 * time.Minute
	// leaseHolder names the host's storage lease holder.
	leaseHolder = "v1host"
)

// HostConfig is the trusted composition of one host. The zero value is the
// stock fixed CP7 host: the default ontology document as the protected
// source ontology/v1-host, project v1-project, installation "fixed",
// DefaultPrincipals with authnapikey credentials, authzrpc.New with
// Hierarchy and no extension.
//
// The seeding and identity fields (Project through Principals) are fixed at
// OpenHost: a Reopen or Rebind edit that changes them is refused, because a
// host is never re-seeded. Facts runs once, at OpenHost; later authority
// changes go through Host.ReplaceFacts. The composition fields (Ontology
// through TransientAttempts, MountViews included) apply on every bind, so a
// Reopen or Rebind edit may change them; the CloseGrace that ends a bind is
// the one that bind was made with. Every hook is optional.
type HostConfig struct {
	// Project is the one active project and the server's default project.
	Project string
	// InstallationID is the installation of the host namespace.
	InstallationID string
	// Source is the protected ontology source the host seeds; the zero value
	// is {Base: ontology.DefaultDocument()}.
	Source service.OntologySource
	// SourceRef is the protected ontology source record (ontology or
	// ontology/<name>); the zero value is ontology/v1-host.
	SourceRef model.Ref
	// InstallLifecycle seeds lifecycle-policy/v1-host with Lifecycle and
	// installs it as the exact User-close authority.
	InstallLifecycle bool
	// Lifecycle are the exact grants of the lifecycle policy (see
	// CloseGrant); only with InstallLifecycle.
	Lifecycle []authzrpc.LifecycleGrant
	// Records are extra protected records seeded in the same changeset,
	// for example the V1 edition-2 extension document.
	Records []ProtectedRecord
	// Principals are the callers the host issues credentials for; nil is
	// DefaultPrincipals.
	Principals []PrincipalSpec
	// Facts edits the fixed facts (HostFacts) once, at OpenHost.
	Facts func(authzfixed.Facts) authzfixed.Facts

	// Ontology compiles the installed catalog from the pinned readback on
	// every bind; nil is CompileOntology.
	Ontology func(context.Context, OntologyInput) (*service.Ontology, error)
	// MountViews binds view.run and view.explain on every bind: a fresh
	// NewViewsExtension with the host cursor key, ahead of the Extensions.
	MountViews bool
	// Extensions returns fresh host extensions on every bind.
	Extensions func(context.Context, BindContext) ([]authzrpc.HostExtension, error)
	// Issuer creates the credential issuer at OpenHost and at every Reopen;
	// nil is NewAPIKeys. Its credentials are issued after Compose and before
	// the listener serves, so an issuer may use what Compose built.
	Issuer IssuerFactory
	// WrapProvider wraps the issuer's authentication provider (for example
	// the fence's stop admission). It is not applied when the issuer has no
	// provider.
	WrapProvider func(authn.Provider) authn.Provider
	// Configure is the last edit of the authzrpc.Config before Compose.
	Configure func(*authzrpc.Config) error
	// Compose builds the served composition from the final config; nil is
	// authzrpc.New. A constructor that wraps authzrpc.New (the fence owner,
	// or the presence and fence composition) plugs in here. When the issuer
	// has no provider, config.Provider is nil and Compose must install the
	// authentication itself; without Compose such an issuer is refused.
	Compose func(context.Context, BindContext, authzrpc.Config) (Composed, error)
	// Watch mounts a watch transport; nil leaves Host.Watch returning
	// ErrWatchNotMounted.
	Watch WatchMount
	// WrapHandler wraps the public handler outermost (for example the
	// fence's release gate).
	WrapHandler func(http.Handler) http.Handler
	// CloseGrace is how long Close, Reopen and Rebind wait, once
	// Composed.Close returned, for requests still active on the bind (a
	// watch stream that nothing ended) before closing their connections and
	// noting host-unbind-forced; zero or less is DefaultCloseGrace.
	CloseGrace time.Duration
	// TransientAttempts bounds the sends of one call on the host's client
	// (Host.Client) when the server answers a transient time-limit refusal
	// (ClassifyTransient): 0 is DefaultTransientAttempts; 1 sends every call
	// once, for a literal record such as a diagnostic that must see each
	// refusal as it came; at most MaxTransientAttempts. Every send is
	// recorded, and the client resends only after proving the refused
	// attempt changed nothing.
	TransientAttempts int
}

// DefaultCloseGrace is the CloseGrace of a HostConfig that sets none.
const DefaultCloseGrace = 3 * time.Second

// BindContext describes one bind of a host to the hooks. Values are valid
// for the bind; hooks keep what they need. URL is the loopback base URL the
// bind will serve on (the listener exists before any hook runs). Ontology is
// the bind's installed catalog (nil only while the Ontology hook runs).
type BindContext struct {
	Event      string // EventOpen, EventReopen or EventRebind
	Generation int    // 0 at open, n at the nth reopen or rebind
	Engine     Engine
	Store      driver.Store
	Lease      driver.ActiveLease
	Namespace  authz.Namespace
	Project    string
	SourceRef  model.Ref
	CursorKey  []byte
	URL        string
	Ontology   *service.Ontology
	Recorder   *Recorder
	Cell       *Cell
}

// Composed is one served composition. Handler nil serves
// Composition.Handler. ConnContext, when set, is installed on the loopback
// server. Close, when set, runs once the listener has stopped accepting
// connections and before the harness waits for active requests, so the
// close can end what the composition still serves (the fence owner's close
// ends its watch streams); then the lifetime context of the bind is
// cancelled, and the lease is released after the requests finished.
type Composed struct {
	Composition *authzrpc.Composition
	Handler     http.Handler
	ConnContext func(context.Context, net.Conn) context.Context
	Close       func(context.Context) error
}

// composeStock is the default Compose: the stock fixed host.
func composeStock(ctx context.Context, _ BindContext, config authzrpc.Config) (Composed, error) {
	comp, err := authzrpc.New(ctx, config)
	if err != nil {
		return Composed{}, err
	}
	return Composed{Composition: comp, Handler: comp.Handler}, nil
}

// Host is one disposable fixed-policy host on one engine location: a store
// and its lease (renewed in the background every driver.LeaseRenewEvery),
// the protected configuration seeded once, host-issued credentials, and the
// composition served over a loopback httptest server. Every request goes
// through the public HTTP route with the Client; the host itself writes only
// the seeding changeset, its lease and ReplaceFacts' ACL revision.
//
// A Host is driven by one test goroutine at a time.
type Host struct {
	engine       Engine
	rec          *Recorder
	cell         *Cell
	cfg          HostConfig
	fingerprint  string // seeding and identity fields, fixed at open
	configSHA256 string
	cursorKey    []byte
	namespace    authz.Namespace
	facts        authzfixed.Facts
	generation   int
	route        string

	// One store handle (OpenHost or Reopen).
	store       driver.Store
	lease       driver.ActiveLease
	renew       *renewal
	issuer      Issuer
	credentials map[string]*Credential

	bound *binding
}

// binding is one served composition (one bind).
type binding struct {
	cancel   context.CancelFunc
	server   *httptest.Server
	conns    connTracker
	grace    time.Duration
	client   *Client
	composed Composed
	facts    *authzrpc.MutableFacts
	watch    WatchTransport
	ontology *service.Ontology
}

// connTracker counts the listener's connections that carry an active
// request, from the server's connection state hook.
type connTracker struct {
	mu     sync.Mutex
	active map[net.Conn]bool
}

func (c *connTracker) track(conn net.Conn, state http.ConnState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil {
		c.active = map[net.Conn]bool{}
	}
	if state == http.StateActive {
		c.active[conn] = true
	} else {
		delete(c.active, conn)
	}
}

func (c *connTracker) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.active)
}

// OpenHost opens a host on a fresh store at e with NewHost and closes it at
// the end of t. It fails t on any error. Call it from the goroutine of t;
// in a recorder cell, that is the cell's test (Cell.T), so the host spans
// the cell's steps.
func OpenHost(t testing.TB, e Engine, rec *Recorder, cell *Cell, cfg HostConfig) *Host {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), hostTimeout)
	defer cancel()
	h, err := NewHost(ctx, e, rec, cell, cfg)
	if err != nil {
		t.Fatalf("v1host: open a host on %s: %v", e, err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Errorf("v1host: close the host on %s: %v", e, err)
		}
	})
	return h
}

// NewHost opens the store at e and acquires its lease, seeds the protected
// configuration in one changeset by system:v1-configuration (head 0 to 1,
// no receipt), builds the fixed facts, issues a credential per principal
// and serves the composition on loopback. It records the engine identity,
// the host configuration and the bind. The caller closes the host.
func NewHost(ctx context.Context, e Engine, rec *Recorder, cell *Cell, cfg HostConfig) (*Host, error) {
	h, err := newHost(ctx, e, rec, cell, cfg)
	return h, e.scrub(err)
}

func newHost(ctx context.Context, e Engine, rec *Recorder, cell *Cell, cfg HostConfig) (*Host, error) {
	if rec == nil {
		return nil, errors.New("v1host: a host needs a recorder; every public exchange is evidence")
	}
	cfg, err := normalize(cfg)
	if err != nil {
		return nil, err
	}
	if cfg, err = cloneConfig(cfg); err != nil {
		return nil, err
	}
	fingerprint, err := seedFingerprint(cfg)
	if err != nil {
		return nil, err
	}
	if err := rec.addEngine(e); err != nil {
		return nil, err
	}
	key, err := newCursorKey()
	if err != nil {
		return nil, err
	}
	if err := rec.Redactor().AddSecret("host-cursor-key", key); err != nil {
		return nil, err
	}
	h := &Host{engine: e, rec: rec, cell: cell, cfg: cfg, fingerprint: fingerprint, cursorKey: key}
	if err := h.openStore(ctx); err != nil {
		return nil, err
	}
	opened := false
	defer func() {
		if !opened {
			_ = h.closeStore()
		}
	}()
	meta, err := h.store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	h.namespace = hostNamespace(meta, cfg.InstallationID)
	plan, err := planSeed(cfg, h.namespace)
	if err != nil {
		return nil, err
	}
	if _, err := seed(ctx, h.store, h.lease, plan); err != nil {
		return nil, err
	}
	facts := HostFacts(h.namespace, cfg.Project, cfg.Principals)
	if cfg.Facts != nil {
		facts = cfg.Facts(facts)
	}
	if err := facts.Validate(); err != nil {
		return nil, fmt.Errorf("v1host: invalid host facts: %w", err)
	}
	h.facts = cloneFacts(facts)
	identity, err := e.Identity(ctx)
	if err != nil {
		return nil, err
	}
	rec.RecordEngine(cell, identity)
	h.noteConfig(plan.records)
	if err := h.bind(ctx, EventOpen, true); err != nil {
		return nil, err
	}
	opened = true
	return h, nil
}

func newCursorKey() ([]byte, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, fmt.Errorf("v1host: cursor key: %w", err)
	}
	// Hex text: 64 bytes for the >=32-byte signing secret, and registrable
	// as a literal secret so the scan proves it never reaches evidence.
	return []byte(hex.EncodeToString(b[:])), nil
}

// seedFingerprint hashes the seeding and identity fields of a normalized
// config, so edits can be checked against them.
func seedFingerprint(cfg HostConfig) (string, error) {
	type record struct {
		Ref, Kind, SHA256 string
	}
	view := struct {
		Project, InstallationID, SourceRef string
		Source                             service.OntologySource
		InstallLifecycle                   bool
		Lifecycle                          []authzrpc.LifecycleGrant
		Records                            []record
		Principals                         []PrincipalSpec
	}{cfg.Project, cfg.InstallationID, cfg.SourceRef.ID, cfg.Source, cfg.InstallLifecycle, cfg.Lifecycle, nil, cfg.Principals}
	for _, r := range cfg.Records {
		view.Records = append(view.Records, record{r.Ref.ID, r.Kind, sha256Hex(r.Body)})
	}
	data, err := json.Marshal(view)
	if err != nil {
		return "", fmt.Errorf("v1host: fingerprint the host configuration: %w", err)
	}
	return sha256Hex(data), nil
}

// configView is the non-secret description of a host configuration whose
// SHA-256 is hosts.jsonl config_sha256; it is recorded in notes.jsonl.
type configView struct {
	Project           string          `json:"project"`
	InstallationID    string          `json:"installation_id"`
	Seeded            []seededRecord  `json:"seeded"`
	Principals        []PrincipalSpec `json:"principals"`
	Hierarchy         bool            `json:"hierarchy"`
	Hooks             []string        `json:"hooks"`
	TransientAttempts int             `json:"transient_attempts"`
	TransientWindow   string          `json:"transient_window"`
}

// hooks lists the composition hooks in use, sorted.
func (cfg HostConfig) hooks() []string {
	var out []string
	for name, set := range map[string]bool{
		"facts": cfg.Facts != nil, "ontology": cfg.Ontology != nil, "extensions": cfg.Extensions != nil, "mount-views": cfg.MountViews,
		"issuer": cfg.Issuer != nil, "wrap-provider": cfg.WrapProvider != nil, "configure": cfg.Configure != nil,
		"compose": cfg.Compose != nil, "watch": cfg.Watch != nil, "wrap-handler": cfg.WrapHandler != nil,
	} {
		if set {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// noteConfig sets the config digest from the current configuration and
// records the configuration when the digest is new.
func (h *Host) noteConfig(seeded []seededRecord) {
	view := configView{
		Project: h.cfg.Project, InstallationID: h.cfg.InstallationID, Seeded: seeded,
		Principals: h.cfg.Principals, Hierarchy: true, Hooks: h.cfg.hooks(),
		TransientAttempts: h.cfg.TransientAttempts, TransientWindow: fmt.Sprintf("%s <= elapsed < %s", TransientMinElapsed, TransientMaxElapsed),
	}
	if view.Hooks == nil {
		view.Hooks = []string{}
	}
	data, err := json.Marshal(view)
	if err != nil {
		h.rec.report("v1host: encode the host configuration: %v", err)
		return
	}
	digest := sha256Hex(data)
	if digest == h.configSHA256 {
		return
	}
	h.configSHA256 = digest
	h.rec.RecordNote(h.cell, "host-config", struct {
		ConfigSHA256 string `json:"config_sha256"`
		configView
	}{h.configSHA256, view})
}

// nilValue reports whether v is nil or a typed nil.
func nilValue(v any) bool {
	if v == nil {
		return true
	}
	switch r := reflect.ValueOf(v); r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}

func (h *Host) openStore(ctx context.Context) error {
	store, err := h.engine.Open(ctx)
	if err != nil {
		return err
	}
	lease, err := store.Lease(ctx, leaseHolder, driver.LeaseTTL)
	if err != nil {
		_ = store.Close()
		return fmt.Errorf("v1host: acquire the storage lease: %w", err)
	}
	h.store, h.lease = store, lease
	h.renew = startRenewal(lease, h.engine.scrub)
	return nil
}

// bind builds and serves one composition on the open store: a loopback
// listener, the installed catalog from a pinned readback, a new issuer (when
// issue is set), fresh MutableFacts and extensions, the provider, the
// authzrpc.Config with its hooks, the composition, the credentials (when
// issue is set), the watch mount and the handler wrapper. Nothing is served
// before every step succeeded.
func (h *Host) bind(ctx context.Context, event string, issue bool) (err error) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	addr, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		server.Close()
		return fmt.Errorf("v1host: the host listener %s is not loopback", server.Listener.Addr())
	}
	lifetime, cancel := context.WithCancel(context.Background())
	b := &binding{cancel: cancel, server: server}
	defer func() {
		if err != nil {
			server.Close()
			if b.composed.Close != nil {
				closeCtx, stop := context.WithTimeout(context.Background(), hostTimeout)
				_ = b.composed.Close(closeCtx)
				stop()
			}
			cancel()
		}
	}()
	bc := BindContext{
		Event: event, Generation: h.generation, Engine: h.engine, Store: h.store, Lease: h.lease,
		Namespace: h.namespace, Project: h.cfg.Project, SourceRef: h.cfg.SourceRef,
		CursorKey: bytes.Clone(h.cursorKey), URL: "http://" + addr.String(), Recorder: h.rec, Cell: h.cell,
	}
	installed, stored, err := h.installedOntology(ctx)
	if err != nil {
		return err
	}
	bc.Ontology = installed
	issuer := h.issuer
	if issue {
		if issuer, err = h.newIssuer(ctx, bc); err != nil {
			return err
		}
	}
	if nilValue(issuer) {
		return errors.New("v1host: the host has no credential issuer")
	}
	facts, err := authzrpc.NewMutableFacts(h.facts)
	if err != nil {
		return fmt.Errorf("v1host: host facts: %w", err)
	}
	var extensions []authzrpc.HostExtension
	if h.cfg.MountViews {
		extensions = append(extensions, NewViewsExtension(bc.CursorKey))
	}
	if h.cfg.Extensions != nil {
		more, err := h.cfg.Extensions(lifetime, bc)
		if err != nil {
			return fmt.Errorf("v1host: host extensions: %w", err)
		}
		extensions = append(extensions, more...)
	}
	// An issuer without a provider leaves the authentication to Compose (a
	// composer that builds its own provider, such as the presence
	// composition over the principal registry it creates). WrapProvider
	// applies only to a provider the issuer supplies.
	var provider authn.Provider
	if p := issuer.Provider(); !nilValue(p) {
		provider = p
		if h.cfg.WrapProvider != nil {
			provider = h.cfg.WrapProvider(p)
		}
	}
	if nilValue(provider) {
		if h.cfg.Compose == nil {
			return errors.New("v1host: the host has no authentication provider")
		}
		provider = nil
	}
	config := authzrpc.Config{
		CursorKey: bytes.Clone(h.cursorKey), Store: h.store, Lease: h.lease, Provider: provider, Facts: facts,
		Namespace: h.namespace, DefaultProject: h.cfg.Project, Hierarchy: true, Ontology: installed,
		Audit:      service.NewTrackedOntologyAudit(service.StaticOntologySource(h.cfg.SourceRef)),
		Extensions: extensions,
	}
	if h.cfg.InstallLifecycle {
		config.LifecyclePolicy = &authzrpc.LifecyclePolicyConfig{Ref: NodeRef(LifecyclePolicyID)}
	}
	if h.cfg.Configure != nil {
		if err := h.cfg.Configure(&config); err != nil {
			return fmt.Errorf("v1host: configure the composition: %w", err)
		}
	}
	compose := h.cfg.Compose
	if compose == nil {
		compose = composeStock
	}
	if b.composed, err = compose(lifetime, bc, config); err != nil {
		return fmt.Errorf("v1host: compose the host: %w", err)
	}
	if b.composed.Composition == nil {
		return errors.New("v1host: the composition is nil")
	}
	// Credentials are issued after Compose and before the listener serves,
	// so an issuer may use what Compose built for this bind (for example a
	// principal registry whose owner term Compose opened). Every token is
	// registered with the recorder before any request can send it.
	if issue {
		credentials, err := h.issueAll(ctx, issuer)
		if err != nil {
			return err
		}
		h.issuer, h.credentials = issuer, credentials
	}
	handler := b.composed.Handler
	if nilValue(handler) {
		handler = b.composed.Composition.Handler
	}
	if h.cfg.Watch != nil {
		if b.watch, handler, err = h.cfg.Watch(lifetime, bc, b.composed.Composition, handler); err != nil {
			return fmt.Errorf("v1host: mount the watch transport: %w", err)
		}
	}
	if h.cfg.WrapHandler != nil {
		handler = h.cfg.WrapHandler(handler)
	}
	if nilValue(handler) {
		return errors.New("v1host: the public handler is nil")
	}
	b.grace = h.cfg.CloseGrace
	if b.grace <= 0 {
		b.grace = DefaultCloseGrace
	}
	server.Config.Handler = handler
	server.Config.ConnContext = b.composed.ConnContext
	// httptest chains its own connection tracking after this hook.
	server.Config.ConnState = b.conns.track
	server.Start()
	if b.client, err = NewClient(h.rec, server.URL, nil); err != nil {
		return err
	}
	b.client.retry = h.retryPolicy()
	b.facts, b.ontology = facts, installed
	h.bound = b
	h.route = "POST " + b.client.URL()
	h.recordBind(ctx, event, addr.String(), stored, len(extensions), issue)
	return nil
}

// installedOntology reads the protected configuration from a reader pinned
// to the current head, runs the Ontology hook on it and returns the
// catalog and the stored records.
func (h *Host) installedOntology(ctx context.Context) (*service.Ontology, []seededRecord, error) {
	meta, err := h.store.Meta(ctx)
	if err != nil {
		return nil, nil, err
	}
	reader, err := h.store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return nil, nil, fmt.Errorf("v1host: pin a reader for the protected configuration: %w", err)
	}
	defer reader.Close()
	in, stored, err := readProtected(ctx, reader, h.cfg)
	if err != nil {
		return nil, nil, err
	}
	compile := h.cfg.Ontology
	if compile == nil {
		compile = CompileOntology
	}
	installed, err := compile(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	if installed == nil {
		return nil, nil, errors.New("v1host: the Ontology hook returned no catalog")
	}
	return installed, stored, nil
}

// newIssuer creates the issuer of this store handle (at open and at every
// reopen). Its provider, if any, goes into the composition; its credentials
// are issued by issueAll once the composition exists.
func (h *Host) newIssuer(ctx context.Context, bc BindContext) (Issuer, error) {
	factory := h.cfg.Issuer
	if factory == nil {
		factory = NewAPIKeys
	}
	issuer, err := factory(ctx, bc)
	if err != nil {
		return nil, fmt.Errorf("v1host: create the credential issuer: %w", err)
	}
	if nilValue(issuer) {
		return nil, errors.New("v1host: the issuer factory returned no issuer")
	}
	return issuer, nil
}

// issueAll issues one credential per principal, registering every token
// with the recorder's redactor before anything can send it. A credential
// for another role or principal than requested is refused.
func (h *Host) issueAll(ctx context.Context, issuer Issuer) (map[string]*Credential, error) {
	expires := time.Now().Add(CredentialLifetime)
	credentials := map[string]*Credential{}
	for _, spec := range h.Principals() {
		c, err := issuer.Issue(ctx, spec, expires)
		if err != nil {
			return nil, err
		}
		if c == nil || c.token == nil || c.Role != spec.Role || !samePrincipal(c.Principal, spec.Principal) {
			return nil, fmt.Errorf("v1host: the issuer returned a credential for another role or principal than %s", spec.Role)
		}
		h.rec.AddCredential(c)
		credentials[spec.Role] = c
	}
	return credentials, nil
}

func samePrincipal(a, b model.PrincipalRef) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && bytes.Equal(x, y)
}

// bindNote is the notes.jsonl record of one bind.
type bindNote struct {
	Event           string         `json:"event"`
	Generation      int            `json:"generation"`
	Route           string         `json:"route"`
	ListenAddress   string         `json:"listen_address"`
	Head            string         `json:"head"`
	LeaseEpoch      uint64         `json:"lease_epoch"`
	Stored          []seededRecord `json:"stored"`
	LifecyclePolicy bool           `json:"lifecycle_policy"`
	Extensions      int            `json:"extensions"`
	ViewsMounted    bool           `json:"views_mounted"`
	WatchMounted    bool           `json:"watch_mounted"`
	FactsSHA256     string         `json:"facts_sha256"`
	Issued          bool           `json:"credentials_issued"`
	Credentials     []*Credential  `json:"credentials"`
}

func (h *Host) recordBind(ctx context.Context, event, listen string, stored []seededRecord, extensions int, issued bool) {
	head := ""
	if meta, err := h.store.Meta(ctx); err == nil {
		head = meta.Head.String()
	}
	note := bindNote{
		Event: event, Generation: h.generation, Route: h.route, ListenAddress: listen, Head: head,
		LeaseEpoch: h.lease.Epoch(), Stored: stored, LifecyclePolicy: h.cfg.InstallLifecycle,
		Extensions: extensions, ViewsMounted: h.cfg.MountViews, WatchMounted: h.bound.watch != nil,
		FactsSHA256: factsSHA256(h.facts), Issued: issued,
	}
	for _, spec := range h.cfg.Principals {
		note.Credentials = append(note.Credentials, h.credentials[spec.Role])
	}
	h.rec.RecordHost(h.cell, HostRecord{
		Event: event, Generation: h.generation, Route: h.route, ListenAddress: listen, Location: h.engine.Location,
		StoreID: h.namespace.StoreID, Incarnation: h.namespace.Incarnation, ConfigSHA256: h.configSHA256,
	})
	h.rec.RecordNote(h.cell, "host-bind", note)
}

// factsSHA256 hashes the JSON encoding of facts (no secrets: namespace,
// projects, teams, grants and node scopes).
func factsSHA256(f authzfixed.Facts) string {
	data, err := json.Marshal(f)
	if err != nil {
		return ""
	}
	return sha256Hex(data)
}

func cloneFacts(f authzfixed.Facts) authzfixed.Facts {
	out := f
	out.Teams = slices.Clone(f.Teams)
	out.Projects = slices.Clone(f.Projects)
	out.Grants = slices.Clone(f.Grants)
	out.NodeScopes = slices.Clone(f.NodeScopes)
	return out
}

// unbind stops serving the current composition so that the composition's
// own close can end what it serves:
//
//  1. the bind client's idle connections close, keep-alives stop and the
//     listener stops accepting, so no new request arrives;
//  2. Composed.Close runs while requests may still be active, so a stream
//     the composition serves (the fence owner's watch) ends because the
//     composition closed, not because its client gave up;
//  3. the bind's lifetime context is cancelled;
//  4. the server waits for active requests. A request still active after
//     the bind's CloseGrace has its connection closed by the harness, noted
//     as host-unbind-forced, so no stream can hold a transition until the
//     test times out.
func (h *Host) unbind() error {
	b := h.bound
	if b == nil {
		return nil
	}
	h.bound = nil
	if b.client != nil {
		b.client.Close()
	}
	b.server.Config.SetKeepAlivesEnabled(false)
	_ = b.server.Listener.Close()
	var err error
	if b.composed.Close != nil {
		ctx, cancel := context.WithTimeout(context.Background(), hostTimeout)
		err = b.composed.Close(ctx)
		cancel()
	}
	b.cancel()
	forced, active, drainErr := b.drain()
	if forced {
		h.rec.RecordNote(h.cell, "host-unbind-forced", struct {
			Generation  int    `json:"generation"`
			Route       string `json:"route"`
			GraceMS     int64  `json:"grace_ms"`
			Connections int    `json:"active_connections"`
		}{h.generation, h.route, b.grace.Milliseconds(), active})
	}
	return errors.Join(err, drainErr)
}

// drain closes the bind's server, waiting for active requests. When the
// grace runs out first, it closes every client connection (forced), reports
// how many carried an active request, and waits up to hostTimeout for their
// handlers to return.
func (b *binding) drain() (forced bool, active int, err error) {
	closed := make(chan struct{})
	go func() {
		b.server.Close()
		close(closed)
	}()
	grace := time.NewTimer(b.grace)
	defer grace.Stop()
	select {
	case <-closed:
		return false, 0, nil
	case <-grace.C:
	}
	active = b.conns.count()
	b.server.CloseClientConnections()
	limit := time.NewTimer(hostTimeout)
	defer limit.Stop()
	select {
	case <-closed:
		return true, active, nil
	case <-limit.C:
		return true, active, fmt.Errorf("v1host: requests were still active %s after the harness closed their connections", hostTimeout)
	}
}

// closeStore unbinds, stops the lease renewal, releases the lease and
// closes the store.
func (h *Host) closeStore() error {
	errs := []error{h.unbind()}
	if h.renew != nil {
		h.renew.halt()
	}
	if h.lease != nil {
		ctx, cancel := context.WithTimeout(context.Background(), hostTimeout)
		errs = append(errs, h.lease.Release(ctx))
		cancel()
		h.lease = nil
	}
	if h.store != nil {
		errs = append(errs, h.store.Close())
		h.store = nil
	}
	return errors.Join(errs...)
}

// Close stops serving, stops the lease renewal, releases the lease and
// closes the store, and records the close. It is idempotent; Reopen opens
// the host again.
func (h *Host) Close() error {
	if h.store == nil && h.bound == nil {
		return nil
	}
	err := h.engine.scrub(h.closeStore())
	h.rec.RecordHost(h.cell, HostRecord{
		Event: EventClose, Generation: h.generation, Route: h.route, Location: h.engine.Location,
		StoreID: h.namespace.StoreID, Incarnation: h.namespace.Incarnation, ConfigSHA256: h.configSHA256,
	})
	return err
}

// Reopen is a cold restart on the same store location: it closes the host
// (if open), opens a new store handle and lease, checks the store identity,
// never re-seeds, creates a new issuer that re-issues credentials for the
// same principals, and binds the composition again with the same cursor
// key. edits change composition hooks; seeding and identity fields must
// stay equal. It fails t on any error.
func (h *Host) Reopen(t testing.TB, edits ...func(*HostConfig)) {
	t.Helper()
	if err := h.reopen(edits); err != nil {
		t.Fatalf("v1host: reopen the host on %s: %v", h.engine, err)
	}
}

func (h *Host) reopen(edits []func(*HostConfig)) error {
	cfg, err := h.edited(edits)
	if err != nil {
		return err
	}
	if err := h.Close(); err != nil {
		return fmt.Errorf("close before reopening: %w", err)
	}
	h.cfg = cfg
	ctx, cancel := context.WithTimeout(context.Background(), hostTimeout)
	defer cancel()
	if err := h.openStore(ctx); err != nil {
		return h.engine.scrub(err)
	}
	reopened := false
	defer func() {
		if !reopened {
			_ = h.closeStore()
		}
	}()
	meta, err := h.store.Meta(ctx)
	if err != nil {
		return h.engine.scrub(err)
	}
	if string(meta.StoreID) != h.namespace.StoreID || meta.Incarnation != h.namespace.Incarnation {
		return errors.New("v1host: the reopened location holds another store or incarnation")
	}
	if meta.Head.IsZero() {
		return errors.New("v1host: the reopened store is empty; a host is never re-seeded")
	}
	h.generation++
	h.noteConfigIfChanged()
	if err := h.bind(ctx, EventReopen, true); err != nil {
		return h.engine.scrub(err)
	}
	reopened = true
	return nil
}

// Rebind replaces the served composition on the same open store and lease,
// keeping the issuer and credentials: the old listener stops before the new
// composition is built. edits change composition hooks (an Issuer edit takes
// effect at the next Reopen); seeding and identity fields must stay equal.
// It fails t on any error.
func (h *Host) Rebind(t testing.TB, edits ...func(*HostConfig)) {
	t.Helper()
	if err := h.rebind(edits); err != nil {
		t.Fatalf("v1host: rebind the host on %s: %v", h.engine, err)
	}
}

func (h *Host) rebind(edits []func(*HostConfig)) error {
	if h.store == nil {
		return errors.New("v1host: the host is closed; Reopen it")
	}
	cfg, err := h.edited(edits)
	if err != nil {
		return err
	}
	if err := h.unbind(); err != nil {
		return fmt.Errorf("stop the previous composition: %w", err)
	}
	h.cfg = cfg
	h.generation++
	h.noteConfigIfChanged()
	ctx, cancel := context.WithTimeout(context.Background(), hostTimeout)
	defer cancel()
	return h.engine.scrub(h.bind(ctx, EventRebind, false))
}

// edited applies edits to a deep copy of the host configuration and
// refuses changes to the seeding and identity fields. The host's own
// configuration is never touched by an edit, accepted or refused.
func (h *Host) edited(edits []func(*HostConfig)) (HostConfig, error) {
	next, err := cloneConfig(h.cfg)
	if err != nil {
		return HostConfig{}, err
	}
	for _, edit := range edits {
		if edit != nil {
			edit(&next)
		}
	}
	if next, err = normalize(next); err != nil {
		return HostConfig{}, err
	}
	fingerprint, err := seedFingerprint(next)
	if err != nil {
		return HostConfig{}, err
	}
	if fingerprint != h.fingerprint {
		return HostConfig{}, errors.New("v1host: an edit changed the seeding or identity fields (project, installation, source, lifecycle policy, records or principals); a host is never re-seeded")
	}
	return next, nil
}

// cloneConfig deep-copies the data fields of cfg (source, lifecycle
// grants, records and principals), so later changes to the caller's values
// or to an edited copy never reach the host. Hooks are shared.
func cloneConfig(cfg HostConfig) (HostConfig, error) {
	out := cfg
	source, err := service.MarshalOntologySource(cfg.Source)
	if err != nil {
		return HostConfig{}, fmt.Errorf("v1host: copy the ontology source: %w", err)
	}
	if out.Source, err = service.DecodeOntologySource(source); err != nil {
		return HostConfig{}, fmt.Errorf("v1host: copy the ontology source: %w", err)
	}
	if out.Lifecycle, err = cloneJSON(cfg.Lifecycle); err != nil {
		return HostConfig{}, fmt.Errorf("v1host: copy the lifecycle grants: %w", err)
	}
	if out.Principals, err = cloneJSON(cfg.Principals); err != nil {
		return HostConfig{}, fmt.Errorf("v1host: copy the principals: %w", err)
	}
	out.Records = nil
	for _, r := range cfg.Records {
		out.Records = append(out.Records, ProtectedRecord{Ref: r.Ref, Kind: r.Kind, Body: bytes.Clone(r.Body)})
	}
	return out, nil
}

// cloneJSON deep-copies v through its JSON encoding.
func cloneJSON[T any](v T) (T, error) {
	var out T
	data, err := json.Marshal(v)
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(data, &out)
	return out, err
}

// noteConfigIfChanged records the configuration again when edits changed
// the hooks in use.
func (h *Host) noteConfigIfChanged() {
	plan, err := planSeed(h.cfg, h.namespace)
	if err != nil {
		h.rec.report("v1host: describe the host configuration: %v", err)
		return
	}
	h.noteConfig(plan.records)
}

// URL is the base URL of the current bind ("" when closed).
func (h *Host) URL() string {
	if h.bound == nil {
		return ""
	}
	return h.bound.server.URL
}

// Route is the public route of the current or last bind.
func (h *Host) Route() string { return h.route }

// Client is the wire client of the current bind (nil when closed).
func (h *Host) Client() *Client {
	if h.bound == nil {
		return nil
	}
	return h.bound.client
}

// Credential returns the current credential of role. It panics for a role
// the host has no principal for, so a typo never sends an unauthenticated
// request silently.
func (h *Host) Credential(role string) *Credential {
	c, ok := h.credentials[role]
	if !ok {
		panic(fmt.Sprintf("v1host: the host has no credential for role %q", role))
	}
	return c
}

// Principal returns a copy of the principal of role; it panics for an
// unknown role.
func (h *Host) Principal(role string) model.PrincipalRef {
	for _, spec := range h.Principals() {
		if spec.Role == role {
			return spec.Principal
		}
	}
	panic(fmt.Sprintf("v1host: the host has no principal for role %q", role))
}

// Principals returns a copy of the host's principal list.
func (h *Host) Principals() []PrincipalSpec {
	out, err := cloneJSON(h.cfg.Principals)
	if err != nil {
		// The list was validated and copied the same way at open.
		panic(fmt.Sprintf("v1host: copy the principals: %v", err))
	}
	return out
}

// Engine is the host's engine location.
func (h *Host) Engine() Engine { return h.engine }

// Store is the open store handle (nil when closed).
func (h *Host) Store() driver.Store { return h.store }

// Lease is the current storage lease (nil when closed).
func (h *Host) Lease() driver.ActiveLease { return h.lease }

// Namespace is the host's authorization namespace.
func (h *Host) Namespace() authz.Namespace { return h.namespace }

// Project is the host project.
func (h *Host) Project() string { return h.cfg.Project }

// SourceRef is the protected ontology source record.
func (h *Host) SourceRef() model.Ref { return h.cfg.SourceRef }

// Facts returns a copy of the host's current fixed facts.
func (h *Host) Facts() authzfixed.Facts { return cloneFacts(h.facts) }

// Generation is 0 after OpenHost and n after the nth Reopen or Rebind.
func (h *Host) Generation() int { return h.generation }

// Composition is the composition of the current bind (nil when closed).
func (h *Host) Composition() *authzrpc.Composition {
	if h.bound == nil {
		return nil
	}
	return h.bound.composed.Composition
}

// Ontology is the installed catalog of the current bind (nil when closed).
func (h *Host) Ontology() *service.Ontology {
	if h.bound == nil {
		return nil
	}
	return h.bound.ontology
}

// Watch returns the watch transport of the current bind, or
// ErrWatchNotMounted.
func (h *Host) Watch() (WatchTransport, error) {
	if h.bound == nil || h.bound.watch == nil {
		return nil, ErrWatchNotMounted
	}
	return h.bound.watch, nil
}

// retryPolicy is the transient resend policy of the bind's client: nil
// when HostConfig.TransientAttempts is 1.
func (h *Host) retryPolicy() *retryPolicy {
	if h.cfg.TransientAttempts <= 1 {
		return nil
	}
	return &retryPolicy{attempts: h.cfg.TransientAttempts, lo: TransientMinElapsed, hi: TransientMaxElapsed, backoff: transientBackoff, guard: h}
}

// refusalDigest reads a readback digest of the host's store through a
// separate read-only connection, for the client's proof that a refused
// attempt changed nothing. The client records it when it uses it.
func (h *Host) refusalDigest(ctx context.Context) (StoreDigest, error) {
	d, err := h.engine.ReadDigest(ctx)
	return d, h.engine.scrub(err)
}

// refusalLease is the lease status at a refused attempt.
func (h *Host) refusalLease() LeaseStatus { return h.LeaseStatus() }

// Digest reads the labelled readback digest of the host's store through a
// separate read-only connection and records it for the host's cell. It
// fails t on error.
func (h *Host) Digest(t testing.TB, step, phase string) StoreDigest {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), hostTimeout)
	defer cancel()
	d, err := h.engine.ReadDigest(ctx)
	if err != nil {
		t.Fatalf("v1host: readback digest %s/%s: %v", step, phase, err)
	}
	h.rec.RecordDigest(h.cell, step, phase, d)
	return d
}

// ReplaceFacts replaces the host's fixed facts through the bound
// MutableFacts: authzfixed.ValidateRegistryUpdate applies, and the
// replacement commits one ACL revision (head +1, no receipt, no record).
// Later binds use the replaced facts.
func (h *Host) ReplaceFacts(f authzfixed.Facts) error {
	if h.bound == nil {
		return errors.New("v1host: the host is not bound")
	}
	if err := h.bound.facts.Replace(f); err != nil {
		return h.engine.scrub(err)
	}
	h.facts = cloneFacts(f)
	h.rec.RecordNote(h.cell, "facts-replaced", struct {
		Generation  int    `json:"generation"`
		FactsSHA256 string `json:"facts_sha256"`
	}{h.generation, factsSHA256(h.facts)})
	return nil
}

// LeaseStatus is the state of the host's storage lease.
type LeaseStatus struct {
	Epoch      uint64 `json:"epoch"`
	Lost       bool   `json:"lost"`
	LossReason string `json:"loss_reason,omitempty"`
	Renewals   int    `json:"renewals"`
	RenewError string `json:"renew_error,omitempty"`
}

// LeaseStatus reports the current lease: epoch, whether it is lost (with
// the driver's reason when it reports one), background renewals and the
// first renewal error.
func (h *Host) LeaseStatus() LeaseStatus {
	if h.lease == nil {
		return LeaseStatus{}
	}
	s := LeaseStatus{Epoch: h.lease.Epoch()}
	select {
	case <-h.lease.Lost():
		s.Lost = true
	default:
	}
	if reason, ok := h.lease.(interface{ LossReason() string }); ok {
		s.LossReason = reason.LossReason()
	}
	if h.renew != nil {
		s.Renewals, s.RenewError = h.renew.status()
	}
	return s
}

// renewal renews one lease every driver.LeaseRenewEvery until halted or
// the lease is lost (a lost lease is never renewed again). The drivers do
// not renew the 10 s lease themselves.
type renewal struct {
	stop, done chan struct{}
	mu         sync.Mutex
	renewals   int
	err        error
}

func startRenewal(lease driver.ActiveLease, scrub func(error) error) *renewal {
	return startRenewalEvery(lease, scrub, driver.LeaseRenewEvery)
}

// startRenewalEvery is startRenewal with an explicit interval (unit tests).
func startRenewalEvery(lease driver.ActiveLease, scrub func(error) error, every time.Duration) *renewal {
	r := &renewal{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(r.done)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-lease.Lost():
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), every)
				err := lease.Renew(ctx)
				cancel()
				r.mu.Lock()
				r.renewals++
				if err != nil && r.err == nil {
					r.err = scrub(err)
				}
				r.mu.Unlock()
			}
		}
	}()
	return r
}

func (r *renewal) halt() {
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	<-r.done
}

func (r *renewal) status() (int, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.renewals, r.err.Error()
	}
	return r.renewals, ""
}

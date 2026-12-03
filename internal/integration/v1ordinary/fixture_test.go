package v1ordinary_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The V1 fixed-policy host principals and scope. Every write principal comes
// from the API-key provider's authenticated principal; no request carries an
// actor.
const project = "v1-project"

var (
	owner  = model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
	reader = model.PrincipalRef{Kind: "user", ID: "user:v1-reader"}
	author = model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
	worker = model.PrincipalRef{Kind: "agent", ID: "agent:v1-worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
)

var ontologySource = ref("ontology/v1-ordinary")
var lifecyclePolicy = ref("lifecycle-policy/v1-ordinary-user-close")

func ref(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// idRef is the public wire form of an immutable node ID.
func idRef(id string) object { return object{"id": id} }

// hostSpec is the trusted composition installed on one engine. The harness
// takes the installed catalog and the extension list as parameters, so the
// same cells run on the stock CP7 host and on the V1 extension host.
type hostSpec struct {
	// Name labels the composition in evidence.
	Name string
	// Document is the edition-1 base of the protected ontology source record.
	Document ontology.Document
	// Snapshot is the installed catalog: the edition-1 compile of Document
	// plus, on the V1 host, the attached edition-2 layer.
	Snapshot ontology.Snapshot
	// Layer is the attached edition-2 extension layer, nil on the stock host.
	Layer *edition2.Catalog
	// Extensions returns fresh host extensions for one composition. Nil
	// composes the fixed CP7 host alone.
	Extensions func() []authzrpc.HostExtension
}

// fixture is one engine store plus the host composed on it. All workload
// records are written through the public loopback HTTP route; only the
// protected ontology source and lifecycle policy are seeded.
type fixture struct {
	t      *testing.T
	ctx    context.Context
	cell   string
	engine engine
	spec   hostSpec
	sink   *evidence

	store driver.Store
	lease driver.ActiveLease
	diag  *sql.DB
	keys  *authnapikey.Provider
	facts authzfixed.Facts
	app   *authzrpc.Composition
	api   *httptest.Server
	// composed describes the running host (see hostOptions).
	composed hostOptions
	hostName string
	catalog  *wire.Catalog

	sourceBody []byte
	policyBody []byte
	queries    map[receiptScope]bool
	tracked    map[string]bool // checkpoint keys read through the driver
	pgIdentity *pgIdentity

	// lastBefore and lastAfter are the complete states around the latest step.
	lastBefore, lastAfter durableState

	seq        int
	steps      int
	redSteps   []string
	deviations []string
	// notRunChecks are designed checks this host cannot reach on the public
	// wire (see notRun).
	notRunChecks []string

	renewMu   sync.Mutex
	renewStop chan struct{}
	renewDone chan struct{}
	renewErr  error
}

func newFixture(t *testing.T, cell string, e engine, sink *evidence) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	catalog, err := wire.DefaultCatalog()
	if err != nil {
		t.Fatalf("parse public catalog: %v", err)
	}
	f := &fixture{t: t, ctx: ctx, cell: cell, engine: e, spec: installedHost(t), sink: sink, catalog: catalog,
		queries: map[receiptScope]bool{}, tracked: map[string]bool{}}
	f.open()
	t.Cleanup(f.close)
	if e.name == "postgres" {
		identity := attestPostgres(t, e)
		f.pgIdentity = &identity
	}
	f.seed()
	f.keys = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	f.bind(profileFor(cell))
	return f
}

// seed persists only trusted configuration: the protected ontology source
// (edition-1 document) and the exact User-close lifecycle policy.
func (f *fixture) seed() {
	f.t.Helper()
	body, err := service.MarshalOntologySource(service.OntologySource{Base: f.spec.Document})
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := conformance.Seed(f.ctx, f.store, f.lease,
		driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1-ordinary-ontology-fixture"}},
		[]conformance.FixtureChange{{Ref: ontologySource, Kind: "ontology", Op: model.OpCreate, Body: body, ChangedPaths: []string{"base"}}}); err != nil {
		f.t.Fatal(err)
	}
	f.sourceBody = append([]byte(nil), body...)
	m := f.meta()
	ns := authz.Namespace{StoreID: string(m.StoreID), Incarnation: m.Incarnation, InstallationID: "fixed", Authority: ref("authority")}
	f.facts = authzfixed.Facts{
		Namespace: ns,
		Projects:  []authzfixed.Project{{Ref: ref(project), Name: project, InstallationID: "fixed", Active: true}},
		Grants:    []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: owner.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: ref(project)}, Role: "involved"}},
	}
	grants := []authzrpc.LifecycleGrant{
		{Principal: owner, Project: ref(project), Type: "issue", FromStatus: "todo", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
		// Replay needs the current transition's grant too; a receipt is never
		// a reusable permission.
		{Principal: owner, Project: ref(project), Type: "issue", FromStatus: "done", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
	}
	policy, err := json.Marshal(authzrpc.LifecyclePolicy{Namespace: ns, Grants: grants})
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := conformance.Seed(f.ctx, f.store, f.lease,
		driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1-ordinary-authority-fixture"}},
		[]conformance.FixtureChange{{Ref: lifecyclePolicy, Kind: "lifecycle_policy", Op: model.OpCreate, Body: policy}}); err != nil {
		f.t.Fatal(err)
	}
	f.policyBody = policy
}

func (f *fixture) open() {
	f.t.Helper()
	store, err := f.engine.driver.Open(f.ctx, driver.Config{DSN: f.engine.dsn})
	if err != nil {
		f.t.Fatal("open store:", err)
	}
	lease, err := store.Lease(f.ctx, "v1-ordinary-cells", driver.LeaseTTL)
	if err != nil {
		_ = store.Close()
		f.t.Fatal("acquire lease:", err)
	}
	f.store, f.lease = store, lease
	f.diag = f.openDiagnostics()
	f.startRenewal()
}

// openDiagnostics opens the clearly labelled read-only SQL handle used for
// store digests and checkpoint-key readback. It never writes.
func (f *fixture) openDiagnostics() *sql.DB {
	f.t.Helper()
	var dsn string
	switch f.engine.name {
	case "sqlite":
		u := url.URL{Scheme: "file", Path: f.engine.path, RawQuery: "mode=ro"}
		dsn = u.String()
	default:
		dsn = f.engine.dsn
	}
	db, err := sql.Open(f.engine.sqlDriver, dsn)
	if err != nil {
		f.t.Fatal("open diagnostic SQL handle:", err)
	}
	db.SetMaxOpenConns(1)
	return db
}

// startRenewal keeps the 10 s storage lease alive while the host serves a
// cell on a loaded machine. Failures surface at the next request.
func (f *fixture) startRenewal() {
	stop, done := make(chan struct{}), make(chan struct{})
	f.renewStop, f.renewDone = stop, done
	lease := f.lease
	go func() {
		defer close(done)
		ticker := time.NewTicker(driver.LeaseRenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), driver.LeaseRenewEvery)
				err := lease.Renew(ctx)
				cancel()
				if err != nil {
					f.renewMu.Lock()
					if f.renewErr == nil {
						f.renewErr = err
					}
					f.renewMu.Unlock()
				}
			}
		}
	}()
}

func (f *fixture) stopRenewal() {
	if f.renewStop != nil {
		close(f.renewStop)
		<-f.renewDone
		f.renewStop, f.renewDone = nil, nil
	}
}

// renew renews the lease before a request or state read and reports any
// background renewal failure.
func (f *fixture) renew() {
	f.t.Helper()
	f.renewMu.Lock()
	err := f.renewErr
	f.renewMu.Unlock()
	if err != nil {
		f.t.Fatal("background lease renewal failed:", err)
	}
	if err := f.lease.Renew(f.ctx); err != nil {
		f.t.Fatal("renew lease:", err)
	}
}

// hostOptions selects the trusted composition of one host on the store.
type hostOptions struct {
	// Extensions composes spec.Extensions (the V1 extension host).
	Extensions bool
	// Lifecycle installs the exact User-close lifecycle policy.
	Lifecycle bool
	// NoAuthorizer composes Profile N instead of authzrpc.New: the stock
	// no-authorizer ordinary binding (the authn-only apikey.New composition)
	// over the same catalog and V1 layer (bindNoAuthorizer). Extensions and
	// Lifecycle do not apply to it.
	NoAuthorizer bool
}

// Host profiles (owner decision 2026-12-02). Profile I is the V1 host
// without the User-close lifecycle policy: the V1 cells and Q4 and Q5 (claim
// and null) qualify there; Q6 runs there only as the ungrouped countOnly
// total plus the unmarked groupByType refusal, and its grouped count is
// NOT_RUN (O6-fixed-reads/I). Profile L is the same composition plus that
// policy: O2's close alias runs there, and O6's Q5 is recorded literally on
// it. Every evidence line names the profile.
//
// Profile N (owner request 2026-12-02) is the stock no-authorizer ordinary
// binding (the authn-only apikey.New composition) over the same store,
// catalog and V1 edition-2 layer. The /N cells
// create their guarded subjects on Profile I (the permitted author, so every
// sealed duty is the verified author) and then rebind the same store to
// Profile N, where bead.link, bead.unlink and tx.apply patches reach the
// Writer, so the Writer's own protection is shown on the public wire.
var (
	profileI = hostOptions{Extensions: true, Lifecycle: false}
	profileL = hostOptions{Extensions: true, Lifecycle: true}
	profileN = hostOptions{NoAuthorizer: true}
)

// cellProfiles selects the binding profile of each cell; the default is I.
var cellProfiles = map[string]hostOptions{cellO2: profileL, cellO6L: profileL}

func profileFor(cell string) hostOptions {
	if profile, ok := cellProfiles[cell]; ok {
		return profile
	}
	return profileI
}

// profileName is "N" for the no-authorizer binding, "L" with the lifecycle
// policy and "I" without it.
func profileName(options hostOptions) string {
	if options.NoAuthorizer {
		return "N"
	}
	if options.Lifecycle {
		return "L"
	}
	return "I"
}

// bind composes the fixed host on the open store: production authzrpc.New
// with API-key authentication, new MutableFacts, the installed catalog,
// Hierarchy, and optionally the lifecycle policy and spec.Extensions. It
// serves the real handler on a loopback listener.
func (f *fixture) bind(options hostOptions) {
	if options.NoAuthorizer {
		f.bindNoAuthorizer(options)
		return
	}
	f.t.Helper()
	facts, err := authzrpc.NewMutableFacts(f.facts)
	if err != nil {
		f.t.Fatal(err)
	}
	config := authzrpc.Config{
		Store: f.store, Lease: f.lease, Provider: f.keys, Facts: facts,
		Namespace: f.facts.Namespace, DefaultProject: project, Hierarchy: true,
		Ontology: service.NewOntology(f.spec.Snapshot.Effective),
		Audit:    service.NewTrackedOntologyAudit(service.StaticOntologySource(ontologySource)),
	}
	name := "v1-profile-" + profileName(options)
	if options.Extensions && f.spec.Extensions != nil {
		config.Extensions = f.spec.Extensions()
	} else if f.spec.Extensions != nil {
		name = "cp7-alone-profile-" + profileName(options)
	}
	if options.Lifecycle {
		config.LifecyclePolicy = &authzrpc.LifecyclePolicyConfig{Ref: lifecyclePolicy}
	}
	app, err := authzrpc.New(f.ctx, config)
	if err != nil {
		f.t.Fatal("compose fixed host:", err)
	}
	server := httptest.NewServer(app.Handler)
	addr, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		server.Close()
		f.t.Fatalf("host listener must be 127.0.0.1, got %v", server.Listener.Addr())
	}
	f.app, f.api, f.composed, f.hostName = app, server, options, name
	m := f.meta()
	line := object{"cell": f.cell, "engine": f.engine.name, "host": name, "listen": addr.String(), "store_id": m.StoreID,
		"incarnation": m.Incarnation, "head": m.Head, "lease_epoch": f.lease.Epoch(), "extensions": len(config.Extensions),
		"hierarchy": true, "lifecycle_policy": options.Lifecycle, "profile": profileName(options), "ontology_source": ontologySource.ID}
	if f.spec.Layer != nil {
		line["edition2_layer_digest"] = f.spec.Layer.Digest
	}
	if f.pgIdentity != nil {
		line["postgres"] = f.pgIdentity
	}
	f.record("hosts.jsonl", line)
}

// stopHost closes the loopback listener. The store and lease stay open.
func (f *fixture) stopHost() {
	if f.api != nil {
		f.api.Close()
		f.api = nil
	}
	f.app = nil
}

// rebind replaces the running host on the same store, for example the O3
// CP7-alone control. The first host is stopped before the second is built.
func (f *fixture) rebind(options hostOptions) {
	f.t.Helper()
	f.stopHost()
	f.bind(options)
}

func (f *fixture) closeStore() {
	f.stopRenewal()
	if f.diag != nil {
		if err := f.diag.Close(); err != nil {
			f.t.Error(err)
		}
		f.diag = nil
	}
	if f.lease != nil {
		if err := f.lease.Release(context.Background()); err != nil {
			f.t.Error(err)
		}
		f.lease = nil
	}
	if f.store != nil {
		if err := f.store.Close(); err != nil {
			f.t.Error(err)
		}
		f.store = nil
	}
}

func (f *fixture) close() {
	f.stopHost()
	f.closeStore()
}

// reopen closes the host, lease and store, reopens the same SQLite file or
// PostgreSQL database, rebuilds the host with the same configuration, and
// requires the complete durable state and SQL digest to be unchanged with a
// strictly larger lease epoch.
func (f *fixture) reopen(step string) {
	f.t.Helper()
	options := f.composed
	before := f.state()
	epoch := f.lease.Epoch()
	f.close()
	f.open()
	if f.engine.name == "postgres" {
		identity := attestPostgres(f.t, f.engine)
		if f.pgIdentity == nil || identity.SystemIdentifier != f.pgIdentity.SystemIdentifier || identity.Database != f.pgIdentity.Database {
			f.t.Fatal("physical reopen changed the PostgreSQL fixture identity")
		}
	}
	f.bind(options)
	after := f.state()
	f.recordDigests(step, "cold-reopen", before, after)
	f.sameState(step, before, after)
	if f.lease.Epoch() <= epoch {
		f.t.Fatalf("cold reopen did not advance the host lease epoch: %d -> %d", epoch, f.lease.Epoch())
	}
	f.record("steps.jsonl", object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": step, "kind": "cold-reopen",
		"lease_epoch_before": epoch, "lease_epoch_after": f.lease.Epoch(), "head": after.Meta.Head, "verdict": "PASS"})
}

func (f *fixture) meta() driver.Meta {
	f.t.Helper()
	m, err := f.store.Meta(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

// reader opens a pinned driver reader at the current head. Direct reads are
// readback or diagnostics only and are labelled as such in evidence.
func (f *fixture) reader() driver.Reader {
	f.t.Helper()
	m := f.meta()
	r, err := f.store.Read(f.ctx, driver.View{Incarnation: m.Incarnation, At: &m.Head})
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// deviate records a documented departure from the binding design's cell
// shape in the cell result and the step log. A deviation is never a PASS:
// its step verdict is DEVIATION and runCell refuses PASS for the cell.
func (f *fixture) deviate(step, reason string) {
	f.deviations = append(f.deviations, reason)
	f.record("steps.jsonl", object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": step, "kind": "deviation", "reason": reason, "verdict": "DEVIATION"})
}

// notRun records a designed check this host cannot reach through the public
// route, with the reason and the unit coverage that exercises it instead. It
// appears in the cell result's not_run list and as a NOT_RUN step line, so a
// passing cell never reads as proof of it.
func (f *fixture) notRun(check, reason, coverage string) {
	f.notRunChecks = append(f.notRunChecks, check+": "+reason+" (covered by "+coverage+")")
	f.record("steps.jsonl", object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": check, "kind": "not-run",
		"reason": reason, "coverage": coverage, "verdict": "NOT_RUN"})
}

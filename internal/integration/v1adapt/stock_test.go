package v1adapt_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The stock Profile I host of the v1ordinary cells: the same principals,
// project, protected records and permit tuples. Every write principal comes
// from the API-key provider's authenticated principal; no request carries an
// actor.
const project = "v1-project"

var (
	owner  = model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
	author = model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
	// approver and ciService hold the attest tuples. AD2 asks the authority
	// about them directly; no cell authenticates them on the stock host.
	approver  = model.PrincipalRef{Kind: "user", ID: "user:v1-approver"}
	ciService = model.PrincipalRef{Kind: "service", ID: "service:v1-ci"}
)

var ontologySource = ref("ontology/v1-adapt")
var lifecyclePolicy = ref("lifecycle-policy/v1-adapt-user-close")

func ref(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// Reviewed digests of the embedded V1 extension document, written here and
// never read back from the compiler or adapter under test. They equal the
// edition-2 golden values (internal/core/ontology/edition2/compile_test.go)
// and the v1ordinary pins.
const (
	v1ExtensionLayerDigest     = "4bd53219b91b93869e076a66e9dd23dd0f466c7004130c282c2a62397d365b81"
	v1DeployReviewPolicyDigest = "b9a6bd743228fa512367b18411112dc4ee2ea00575ddb1705a0d707624dbdf33"
)

// Fixture-authored V1 values. The keys come from the embedded extension
// document.
const (
	typeRelease = edition2.V1ReleaseType
	typeReview  = edition2.V1ReviewType
)

// expectedStatementClasses is every (statement, issuer) of deploy_review,
// sorted.
var expectedStatementClasses = []gatestate.StatementClass{
	{Statement: "approve", Issuer: "people_idp"},
	{Statement: "ci_fail", Issuer: "build_issuer"},
	{Statement: "ci_pass", Issuer: "build_issuer"},
}

// hostSpec is the trusted composition installed on one engine.
type hostSpec struct {
	// Name labels the composition in evidence.
	Name string
	// Document is the edition-1 base of the protected ontology source record.
	Document ontology.Document
	// Snapshot is the installed catalog: the edition-1 compile of Document
	// plus the attached edition-2 layer.
	Snapshot ontology.Snapshot
	// Layer is the attached edition-2 extension layer.
	Layer *edition2.Catalog
	// Extensions returns fresh host extensions for one Profile I composition.
	Extensions func() []authzrpc.HostExtension
}

// installedHost is the v1ordinary Profile I composition: the edition-2 V1
// extension layer compiled from the embedded document, attached over the
// stock edition-1 catalog merged with its structural projection, and the V1
// ordinary host extension carrying exactly the v1ordinary permit tuples, with
// no obligation hook. The protected ontology source holds the merged
// edition-1 document; the edition-2 document is host-configured.
func installedHost(t *testing.T) hostSpec {
	t.Helper()
	layer, err := edition2.Compile(edition2.V1ExtensionDocument())
	if err != nil {
		t.Fatalf("compile the V1 extension document: %v", err)
	}
	if layer.Digest != v1ExtensionLayerDigest {
		t.Fatalf("V1 extension layer digest %s, want the reviewed %s", layer.Digest, v1ExtensionLayerDigest)
	}
	document, err := ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)
	if err != nil {
		t.Fatalf("merge the edition-2 projection: %v", err)
	}
	snapshot, problems := ontology.Compile(document, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("compile the merged edition-1 catalog: %+v", problems)
	}
	snapshot, problems = snapshot.WithEdition2(layer)
	if len(problems) != 0 {
		t.Fatalf("attach the edition-2 layer: %+v", problems)
	}
	return hostSpec{
		Name: "v1-extension", Document: document, Snapshot: snapshot, Layer: layer,
		Extensions: func() []authzrpc.HostExtension {
			return []authzrpc.HostExtension{&authzrpc.V1OrdinaryExtension{Permits: v1Permits()}}
		},
	}
}

// Permit principals of the tuples.
var (
	permitAuthor   = authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}}
	permitApprover = authzpermits.Principal{Kind: "user", ID: "user:v1-approver"}
	permitCI       = authzpermits.Principal{Kind: "service", ID: "service:v1-ci"}
)

// v1Permits are the v1ordinary Profile I tuples, fixture-authored: the
// author may create brief, release and review and dispatch brief/publish and
// release/deploy in v1-project; the approver may attest approve as
// people_idp and the CI service ci_pass and ci_fail as build_issuer on a
// review gate. Nothing else is granted.
func v1Permits() []authzpermits.Tuple {
	scope := ref(project)
	return []authzpermits.Tuple{
		{Principal: permitAuthor, Action: authz.Create, Type: edition2.V1BriefType, Project: scope},
		{Principal: permitAuthor, Action: authz.Create, Type: edition2.V1ReleaseType, Project: scope},
		{Principal: permitAuthor, Action: authz.Create, Type: edition2.V1ReviewType, Project: scope},
		{Principal: permitAuthor, Action: authz.Transition, Type: edition2.V1BriefType, Project: scope, TransitionAction: edition2.V1PublishAction},
		{Principal: permitAuthor, Action: authz.Transition, Type: edition2.V1ReleaseType, Project: scope, TransitionAction: edition2.V1DeployAction},
		{Principal: permitApprover, Action: authz.Attest, Type: edition2.V1ReviewType, Project: scope, Statement: edition2.V1ApproveStatement, Issuer: edition2.V1HumanIssuer},
		{Principal: permitCI, Action: authz.Attest, Type: edition2.V1ReviewType, Project: scope, Statement: edition2.V1PassStatement, Issuer: edition2.V1BuildIssuer},
		{Principal: permitCI, Action: authz.Attest, Type: edition2.V1ReviewType, Project: scope, Statement: edition2.V1FailStatement, Issuer: edition2.V1BuildIssuer},
	}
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
	// factsSource is the running host's facts source, the very value given to
	// authzrpc.Config.Facts.
	factsSource *authzrpc.MutableFacts
	// ontology is the running host's ontology, the very value given to
	// authzrpc.Config.Ontology.
	ontology *service.Ontology
	app      *authzrpc.Composition
	api      *httptest.Server
	// full is the V1 full host of the AD3 and AD4 cells (fullhost_test.go);
	// nil on the stock host.
	full *fullHost
	// labelPrefix prefixes each step name to label the AD4 wrapper's calls.
	labelPrefix string
	composed    hostOptions
	hostName    string
	// hosts lists every host composition bound on the store, in order.
	hosts   []string
	catalog *wire.Catalog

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
	// routes are the route labels of every step the cell ran.
	routes map[string]bool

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
		queries: map[receiptScope]bool{}, tracked: map[string]bool{}, routes: map[string]bool{}}
	f.open()
	t.Cleanup(f.close)
	if e.name == "postgres" {
		identity := attestPostgres(t, e)
		f.pgIdentity = &identity
	}
	f.seed()
	f.keys = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	f.bind(profileI)
	return f
}

// seed persists only trusted configuration: the protected ontology source
// (edition-1 document) and the exact User-close lifecycle policy record of
// the v1ordinary store. Profile I does not install that policy; the record
// keeps the store shape of the v1ordinary cells.
func (f *fixture) seed() {
	f.t.Helper()
	f.seedSource("fixed")
	f.seedPolicy()
}

// seedSource persists the protected ontology source (the merged edition-1
// projection of the V1 layer, the body v1compose verifies) and fixes the
// authority facts: the namespace of installation, the active project and
// the owner's involved grant.
func (f *fixture) seedSource(installation string) {
	f.t.Helper()
	body, err := service.MarshalOntologySource(service.OntologySource{Base: f.spec.Document})
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := conformance.Seed(f.ctx, f.store, f.lease,
		driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1-adapt-ontology-fixture"}},
		[]conformance.FixtureChange{{Ref: ontologySource, Kind: "ontology", Op: model.OpCreate, Body: body, ChangedPaths: []string{"base"}}}); err != nil {
		f.t.Fatal(err)
	}
	f.sourceBody = append([]byte(nil), body...)
	m := f.meta()
	ns := authz.Namespace{StoreID: string(m.StoreID), Incarnation: m.Incarnation, InstallationID: installation, Authority: ref("authority")}
	f.facts = authzfixed.Facts{
		Namespace: ns,
		Projects:  []authzfixed.Project{{Ref: ref(project), Name: project, InstallationID: installation, Active: true}},
		Grants:    []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: owner.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: ref(project)}, Role: "involved"}},
	}
}

// seedPolicy persists the exact User-close lifecycle policy record of the
// v1ordinary store for the namespace seedSource fixed.
func (f *fixture) seedPolicy() {
	f.t.Helper()
	ns := f.facts.Namespace
	grants := []authzrpc.LifecycleGrant{
		{Principal: owner, Project: ref(project), Type: "issue", FromStatus: "todo", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
		{Principal: owner, Project: ref(project), Type: "issue", FromStatus: "done", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
	}
	policy, err := json.Marshal(authzrpc.LifecyclePolicy{Namespace: ns, Grants: grants})
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := conformance.Seed(f.ctx, f.store, f.lease,
		driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1-adapt-authority-fixture"}},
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
	lease, err := store.Lease(f.ctx, "v1-adapt-cells", driver.LeaseTTL)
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
	// Extensions composes spec.Extensions: the V1 ordinary extension with
	// the explicit permit tuples (Profile I). False composes the fixed CP7
	// host alone with the same configuration.
	Extensions bool
}

// Profile I is the v1ordinary V1 host without the User-close lifecycle
// policy. CP7 alone is the same composition on the same store without the
// V1 extension, so no permit rule set is installed.
var (
	profileI = hostOptions{Extensions: true}
	cp7Alone = hostOptions{Extensions: false}
)

func hostLabel(options hostOptions) string {
	if options.Extensions {
		return "v1-profile-I"
	}
	return "cp7-alone"
}

// bind composes the fixed host on the open store: production authzrpc.New
// with API-key authentication, new MutableFacts, the installed catalog,
// Hierarchy, and on Profile I spec.Extensions. It serves the real handler on
// a loopback listener and records the host, including how many rule sets
// the checker's typed chain and the base chain copy carry.
func (f *fixture) bind(options hostOptions) {
	f.t.Helper()
	facts, err := authzrpc.NewMutableFacts(f.facts)
	if err != nil {
		f.t.Fatal(err)
	}
	ontologyValue := service.NewOntology(f.spec.Snapshot.Effective)
	config := authzrpc.Config{
		Store: f.store, Lease: f.lease, Provider: f.keys, Facts: facts,
		Namespace: f.facts.Namespace, DefaultProject: project, Hierarchy: true,
		Ontology: ontologyValue,
		Audit:    service.NewTrackedOntologyAudit(service.StaticOntologySource(ontologySource)),
	}
	if options.Extensions {
		config.Extensions = f.spec.Extensions()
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
	name := hostLabel(options)
	f.app, f.api, f.composed, f.hostName = app, server, options, name
	f.factsSource, f.ontology = facts, ontologyValue
	f.hosts = append(f.hosts, name)
	m := f.meta()
	line := object{"cell": f.cell, "engine": f.engine.name, "host": name, "listen": addr.String(), "store_id": m.StoreID,
		"incarnation": m.Incarnation, "head": m.Head, "lease_epoch": f.lease.Epoch(), "extensions": len(config.Extensions),
		"hierarchy": true, "lifecycle_policy": false, "ontology_source": ontologySource.ID,
		"edition2_layer_digest": f.spec.Layer.Digest, "namespace": app.Namespace,
		"typed_chain_rule_sets": len(app.Checker.Chain().Rules), "base_chain_rule_sets": len(app.Chain.Rules)}
	if options.Extensions {
		line["permit_tuples"] = len(v1Permits())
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

// rebind replaces the running host on the same store, for example the AD2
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

func nodeRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// artifactDigest is a fixture-authored create-only workload value.
func artifactDigest(label string) string {
	return "sha256:" + sha256Hex([]byte("v1-adapt artifact "+label))
}

// gateName is the host-derived canonical name of the generated gate:
// "<relation> <action> gate for <subject id>".
func gateName(subject string) string { return "review_gate deploy gate for " + subject }

func releaseFields(digest string) object {
	return object{"type": typeRelease, "fields": object{"artifact_digest": digest}}
}

// guarded is one committed guarded create: the subject and its generated gate.
type guarded struct {
	Subject, Gate string
	Digest        string
	Reply         reply
	Commit        model.Commit
	Change        model.Changeset
}

// createRelease performs one guarded create by the author through the public
// bead.create route and checks the committed shape.
func (f *fixture) createRelease(step, digest, k string) guarded {
	f.t.Helper()
	r := f.step(call{step: step, by: author, method: "bead.create", params: releaseFields(digest), key: k}, want{outcome: writes, anyEvents: true})
	return f.guardedCreate(r, digest, f.lastAfter)
}

// guardedCreate checks a fresh guarded create commit: exactly one public
// result (the subject; generated ops are private), and a changeset holding
// exactly the subject and one generated review record, with canonical
// create events (and at most one link event) for those two records only.
func (f *fixture) guardedCreate(r reply, digest string, after durableState) guarded {
	f.t.Helper()
	c := f.commitOf(r, 1)
	subject := c.Results[0].Ref.ID
	var change model.Changeset
	for _, cs := range after.Changesets {
		if cs.Revision == c.Revision {
			change = cs
		}
	}
	if change.Revision != c.Revision {
		f.t.Fatalf("%s: no changeset at revision %s", r.step, c.Revision)
	}
	ids := map[string]bool{}
	for _, ch := range change.Changes {
		ids[ch.Ref.ID] = true
	}
	gate := ""
	for id := range ids {
		if id != subject {
			gate = id
		}
	}
	if len(ids) != 2 || !ids[subject] || gate == "" {
		f.t.Fatalf("%s: guarded create changeset must hold exactly the subject and one gate record, got %d records", r.step, len(ids))
	}
	subjectRow, ok1 := after.record(subject)
	gateRow, ok2 := after.record(gate)
	if !ok1 || !ok2 {
		f.t.Fatalf("%s: guarded create records are missing", r.step)
	}
	subjectDoc, err := pipeline.DecodeDocument(subjectRow.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	gateDoc, err := pipeline.DecodeDocument(gateRow.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	if subjectDoc.Type != typeRelease || subjectDoc.Project != project || subjectDoc.Fields["artifact_digest"] != digest || subjectDoc.Fields["status"] != "staged" {
		f.t.Fatalf("%s: subject image differs: type=%s project=%s status=%v", r.step, subjectDoc.Type, subjectDoc.Project, subjectDoc.Fields["status"])
	}
	if gateDoc.Type != typeReview || gateDoc.Project != project || gateDoc.Fields["status"] != "pending" || gateDoc.Fields["title"] != gateName(subject) {
		f.t.Fatalf("%s: generated gate image differs: type=%s project=%s status=%v title=%v", r.step, gateDoc.Type, gateDoc.Project, gateDoc.Fields["status"], gateDoc.Fields["title"])
	}
	links := []string{}
	for _, link := range subjectDoc.Links {
		links = append(links, link.Kind+">"+link.To.ID)
	}
	if !reflect.DeepEqual(links, []string{"review_gate>" + gate}) {
		f.t.Fatalf("%s: subject links %v, want exactly review_gate to the generated gate", r.step, links)
	}
	created, linked := map[string]int{}, 0
	for _, event := range change.Events {
		switch event.Type {
		case model.EventBeadCreated:
			created[event.Resource.Ref.ID]++
		case model.EventBeadLinked:
			linked++
			if event.Resource.Ref.ID != subject {
				f.t.Fatalf("%s: link event on %s", r.step, event.Resource.Ref.ID)
			}
		default:
			f.t.Fatalf("%s: unexpected guarded create event %s", r.step, event.Type)
		}
	}
	if len(created) != 2 || created[subject] != 1 || created[gate] != 1 || linked > 1 {
		f.t.Fatalf("%s: guarded create events created=%v linked=%d", r.step, created, linked)
	}
	return guarded{Subject: subject, Gate: gate, Digest: digest, Reply: r, Commit: c, Change: change}
}

// requireNewGateKeys requires that the latest step added exactly the sealed
// instance and subject index checkpoint keys of g (diagnostic SQL readback):
// no presence, ceremony or other checkpoint key.
func (f *fixture) requireNewGateKeys(step string, g guarded, before, after durableState) {
	f.t.Helper()
	instanceKey, err := gatestate.InstanceKey(nodeRef(g.Gate))
	if err != nil {
		f.t.Fatal(err)
	}
	subjectKey, err := gatestate.SubjectKey(nodeRef(g.Subject))
	if err != nil {
		f.t.Fatal(err)
	}
	want := []string{instanceKey, subjectKey}
	sort.Strings(want)
	got := newCheckpoints(before, after)
	f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": step, "label": "diagnostic: checkpoint keys added by the guarded create (SQL)", "keys": got})
	if !reflect.DeepEqual(got, want) {
		f.t.Fatalf("%s: guarded create added checkpoint keys %v, want exactly the instance and subject index %v", step, got, want)
	}
	f.tracked[instanceKey], f.tracked[subjectKey] = true, true
}

// sealedInstance reads the sealed gate state of g through gatestate.Reader
// (labelled readback of the checkpoint plane) and checks every sealed member
// against fixture-authored values.
func (f *fixture) sealedInstance(step string, g guarded) gatestate.Instance {
	f.t.Helper()
	reader, err := gatestate.NewReader(f.store)
	if err != nil {
		f.t.Fatal(err)
	}
	instance, observations, found, err := reader.InstanceForSubject(f.ctx, nodeRef(g.Subject), edition2.V1DeployAction)
	if err != nil || !found {
		f.t.Fatalf("%s: sealed instance for the subject: found=%v err=%v", step, found, err)
	}
	index, _, found, err := reader.Subject(f.ctx, nodeRef(g.Subject))
	if err != nil || !found {
		f.t.Fatalf("%s: subject index: found=%v err=%v", step, found, err)
	}
	direct, _, found, err := reader.Instance(f.ctx, nodeRef(g.Gate))
	if err != nil || !found || !reflect.DeepEqual(direct, instance) {
		f.t.Fatalf("%s: instance by gate differs from instance by subject: found=%v err=%v", step, found, err)
	}
	instanceKey, _ := gatestate.InstanceKey(nodeRef(g.Gate))
	checkpoints := f.store.(driver.CheckpointStore)
	raw, err := checkpoints.LoadCheckpoint(f.ctx, instanceKey)
	if err != nil {
		f.t.Fatal(err)
	}
	f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": step,
		"label":    "readback: sealed gate instance and subject index (checkpoint plane, gatestate.Reader)",
		"instance": instance, "subject_index": index, "observations": observations, "instance_payload_sha256": sha256Hex(raw.Payload)})

	if instance.Subject.ID != g.Subject || !instance.Subject.Branch.IsZero() || instance.Gate.ID != g.Gate || !instance.Gate.Branch.IsZero() {
		f.t.Fatalf("%s: instance binds subject %s and gate %s", step, instance.Subject.ID, instance.Gate.ID)
	}
	if instance.Action != "deploy" || instance.Policy != "deploy_review" || instance.Epoch != 1 {
		f.t.Fatalf("%s: instance action=%q policy=%q epoch=%d", step, instance.Action, instance.Policy, instance.Epoch)
	}
	if instance.CreationRevision.String() != g.Commit.Revision.String() {
		f.t.Fatalf("%s: creation revision %s, want the create commit %s", step, instance.CreationRevision, g.Commit.Revision)
	}
	// The sealed policy digest must be the reviewed deploy_review digest of
	// the V1 document (a fixture constant) and, as a consistency check, the
	// digest of the layer installed on this host.
	if instance.PolicyDigest != v1DeployReviewPolicyDigest {
		f.t.Fatalf("%s: policy digest %q, want the reviewed deploy_review digest %s", step, instance.PolicyDigest, v1DeployReviewPolicyDigest)
	}
	if policy, ok := f.spec.Layer.Policy("deploy_review"); !ok || policy.Digest != instance.PolicyDigest {
		f.t.Fatalf("%s: the installed layer's deploy_review digest differs from the sealed %s", step, instance.PolicyDigest)
	}
	if len(instance.Duties) != 1 {
		f.t.Fatalf("%s: instance has %d duties, want one", step, len(instance.Duties))
	}
	duty := instance.Duties[0]
	sponsor := model.PrincipalRef{Kind: "user", ID: owner.ID}
	actorOK := duty.Actor.Kind == "agent" && duty.Actor.ID == author.ID && len(duty.Actor.Caveats) == 0 &&
		(duty.Actor.Sponsor == nil || reflect.DeepEqual(*duty.Actor.Sponsor, sponsor))
	if duty.Name != "guarded_subject_author" || !actorOK || duty.Sponsor == nil || !reflect.DeepEqual(*duty.Sponsor, sponsor) || !duty.SponsorPresent {
		f.t.Fatalf("%s: duty %+v, want guarded_subject_author by agent:v1-author sponsored by user:v1-owner", step, duty)
	}
	if !reflect.DeepEqual(instance.WorkloadInputs, map[string]any{"artifact_digest": g.Digest}) {
		f.t.Fatalf("%s: workload inputs %v, want the sealed artifact digest", step, instance.WorkloadInputs)
	}
	if !reflect.DeepEqual(instance.StatementClasses, expectedStatementClasses) {
		f.t.Fatalf("%s: statement classes %+v, want %+v", step, instance.StatementClasses, expectedStatementClasses)
	}
	canonical, commitment := workloadCommitment(instance)
	if instance.WorkloadCommitment != commitment {
		f.t.Fatalf("%s: workload commitment %s, want sha256(%s) = %s", step, instance.WorkloadCommitment, canonical, commitment)
	}
	if len(index.Bindings) != 1 || index.Subject.ID != g.Subject || index.Bindings[0].Action != "deploy" || index.Bindings[0].Gate.ID != g.Gate || index.Bindings[0].Epoch != 1 {
		f.t.Fatalf("%s: subject index %+v, want one deploy binding to the gate at epoch 1", step, index)
	}
	// Zero consumed ceremonies: the sealed payload decodes strictly as an
	// instance and names no presence or ceremony member.
	for _, word := range []string{"ceremon", "presence", "consum"} {
		if bytes.Contains(bytes.ToLower(raw.Payload), []byte(word)) {
			f.t.Fatalf("%s: sealed instance payload names %q", step, word)
		}
	}
	return instance
}

// workloadCommitment recomputes the sealed workload commitment
// independently, as the binding design defines it: lowercase hex SHA-256 of
// the canonical JSON of {subject, action, gate, policy, policyDigest, epoch,
// duties, workload}. The members are the instance's sealed values after
// sealedInstance verified each against its fixture-authored expectation (the
// policy digest against the reviewed constant), so only the commitment rule
// is under test.
func workloadCommitment(i gatestate.Instance) (string, string) {
	canonical, err := json.Marshal(struct {
		Subject      model.Ref        `json:"subject"`
		Action       string           `json:"action"`
		Gate         model.Ref        `json:"gate"`
		Policy       string           `json:"policy"`
		PolicyDigest string           `json:"policyDigest"`
		Epoch        uint64           `json:"epoch"`
		Duties       []gatestate.Duty `json:"duties"`
		Workload     map[string]any   `json:"workload"`
	}{i.Subject, i.Action, i.Gate, i.Policy, i.PolicyDigest, i.Epoch, i.Duties, i.WorkloadInputs})
	if err != nil {
		return err.Error(), ""
	}
	sum := sha256.Sum256(canonical)
	return string(canonical), hex.EncodeToString(sum[:])
}

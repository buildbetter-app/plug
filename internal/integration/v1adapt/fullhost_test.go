package v1adapt_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	ownerhost "github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/v1attestcompose"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The V1 full host of the AD3 and AD4 cells (owner update of 2026-12-03,
// item 4): profile I built by the owner's production builder v1compose.New,
// with V1.Attest set to v1attestcompose.Attestation{Facts}.Attest, a method
// value of exactly the type v1compose.Attestation, with no glue. The builder
// composes the principal registry, the binding-aware provider, presence
// step-up, the V1 ordinary extension with the permits and the returned
// obligation hook, the gate.attest extension and the fence owner.
const (
	// fullInstallation names the installation of the registry, the
	// presence service and the owner. Every deploy_review statement admits
	// only installation production.
	fullInstallation = "production"
	fullOwnerID      = "v1-adapt-owner"
	fullAudience     = "plug:v1-adapt"
	fullRPID         = "plug.test"
	fullOrigin       = "https://confirm.plug.test"
	fullFloorName    = "v1-adapt-floor"
	fullHostLabel    = "v1-full-profile-I"
)

// fullIdentity is one registry principal of the full host. token is its
// bearer, issued once at provisioning; it is sent only in the
// Authorization header and never recorded.
type fullIdentity struct {
	label         string
	principal     model.PrincipalRef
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

// fullHost is the composed V1 full host of one cell and engine.
type fullHost struct {
	app    *v1compose.Host
	record *publication.Recorder
	// store is the host store: the raw store (AD3) or the strict wrapper
	// (AD4). Readback always uses the fixture's raw store.
	store   driver.Store
	wrapper *instrStore
	// facts is the host's authority facts source, given to both
	// authzrpc.Config.Facts and the Attestation.
	facts       *authzrpc.MutableFacts
	attestation v1attestcompose.Attestation
	// ids are the provisioned identities by principal ID.
	ids  map[string]*fullIdentity
	term uint64
}

// newFullFixture composes the V1 full host on the raw store (AD3).
func newFullFixture(t *testing.T, cell string, e engine, sink *evidence) *fixture {
	t.Helper()
	return buildFullFixture(t, cell, e, sink, false)
}

// newStrictFullFixture composes the V1 full host on the strict
// instrumented store wrapper (AD4): every host component, from composition
// on, uses the wrapper.
func newStrictFullFixture(t *testing.T, cell string, e engine, sink *evidence) *fixture {
	t.Helper()
	return buildFullFixture(t, cell, e, sink, true)
}

func buildFullFixture(t *testing.T, cell string, e engine, sink *evidence, strict bool) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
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
	// Trusted configuration before any host exists, on the raw store: the
	// protected V1 ontology source and the authority facts. Profile I has
	// no lifecycle policy record.
	f.seedSource(fullInstallation)
	f.bindFull(strict)
	return f
}

// bindFull composes the V1 full host with the production builder, serves
// the owner's HTTP server on a loopback listener, opens the owner term and
// provisions the registry principals through the trusted offline host
// operations.
func (f *fixture) bindFull(strict bool) {
	f.t.Helper()
	h := &fullHost{record: &publication.Recorder{}, store: f.store, ids: map[string]*fullIdentity{}}
	if strict {
		h.wrapper = newInstrStore(f.t, f.store)
		h.store = h.wrapper
	}
	facts, err := authzrpc.NewMutableFacts(f.facts)
	if err != nil {
		f.t.Fatal(err)
	}
	h.facts = facts
	h.attestation = v1attestcompose.Attestation{Facts: facts}
	floor, verifier := f.startFloor(h.record)
	people := newFullIssuer(f.t, edition2.V1HumanIssuer, map[principal.Kind]string{principal.KindUser: "human", principal.KindAgent: "agent"})
	build := newFullIssuer(f.t, edition2.V1BuildIssuer, map[principal.Kind]string{principal.KindService: "ci_verifier"})
	operator, err := virtualauthn.NewOperator()
	if err != nil {
		f.t.Fatal(err)
	}
	config := v1compose.Config{
		Host: authzrpc.Config{
			Store: h.store, Lease: f.lease, Facts: facts, Namespace: f.facts.Namespace, DefaultProject: project, Hierarchy: true,
		},
		V1: &v1compose.V1{
			Profile: v1compose.ProfileI, OntologyRef: ontologySource, Permits: v1Permits(),
			// The constructor under test, assigned with no glue.
			Attest: h.attestation.Attest,
		},
		Installation: fullInstallation, Owner: fullOwnerID, Floor: floor, Verifier: verifier,
		Issuers:      []*principalauthn.Issuer{people, build},
		RelyingParty: presence.RelyingParty{ID: fullRPID, Origins: []string{fullOrigin}, Timeout: presence.MaxLifetime},
		Operators:    operator.Trust(),
		Methods:      []string{gateattest.Method}, HumanTypes: []string{"human"},
		Tracer: h.record, FloorTimeout: 5 * time.Second,
	}
	h.phase("compose")
	app, err := v1compose.New(f.ctx, config)
	if err != nil {
		f.t.Fatal("compose the V1 full host:", err)
	}
	h.app = app
	server := httptest.NewUnstartedServer(nil)
	server.Config = app.HTTPServer()
	server.Start()
	addr, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		server.Close()
		f.t.Fatalf("host listener must be 127.0.0.1, got %v", server.Listener.Addr())
	}
	f.api, f.full, f.factsSource, f.hostName = server, h, facts, fullHostLabel
	f.hosts = append(f.hosts, fullHostLabel)
	// The listener closes before the floor registry and the store.
	f.t.Cleanup(f.stopHost)

	h.phase("start")
	f.renew()
	term, err := app.Start(f.ctx)
	if err != nil {
		f.t.Fatal("open the owner term:", err)
	}
	h.term = term.Term

	h.phase("provision")
	f.provisionFull(people, build, operator)
	h.phase("ready")

	m := f.meta()
	line := object{"cell": f.cell, "engine": f.engine.name, "host": fullHostLabel, "listen": addr.String(), "store_id": m.StoreID,
		"incarnation": m.Incarnation, "head": m.Head, "lease_epoch": f.lease.Epoch(), "builder": "v1compose.New",
		"profile": app.Profile(), "layer_digest": app.Layer().Layer.Digest, "installation": fullInstallation, "owner": fullOwnerID,
		"term": h.term, "attest": "V1.Attest = v1attestcompose.Attestation{Facts: <the host's MutableFacts>}.Attest (no glue)",
		"strict_store_wrapper": strict, "ontology_source": ontologySource.ID, "namespace": f.facts.Namespace,
		"permit_tuples": len(v1Permits()), "lifecycle_policy": false, "floor_registry": "in-process authorityfloor.Serve on loopback"}
	if f.pgIdentity != nil {
		line["postgres"] = f.pgIdentity
	}
	f.record("hosts.jsonl", line)
}

// phase labels the store-level calls that follow on the strict wrapper.
func (h *fullHost) phase(label string) {
	if h.wrapper != nil {
		h.wrapper.setLabel(label)
	}
}

// startFloor serves an in-process external term and floor registry on a
// loopback listener, with its own SQLite file outside the store directory,
// and returns the owner's client and verifier.
func (f *fixture) startFloor(tracer publication.Tracer) (authorityfloor.API, authorityfloor.Verifier) {
	f.t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	registry, err := authorityfloor.OpenRegistry(f.ctx, authorityfloor.RegistryConfig{
		Path:   filepath.Join(f.t.TempDir(), "floor", "registry.db"),
		Signer: authorityfloor.Signer{Registry: fullFloorName, Key: private},
	})
	if err != nil {
		f.t.Fatal("open the floor registry:", err)
	}
	f.t.Cleanup(func() { _ = registry.Close() })
	capability := make([]byte, 32)
	if _, err := rand.Read(capability); err != nil {
		f.t.Fatal(err)
	}
	served, err := authorityfloor.Serve(registry, "127.0.0.1:0", map[string][]byte{fullInstallation: capability})
	if err != nil {
		f.t.Fatal("serve the floor registry:", err)
	}
	f.t.Cleanup(func() { _ = served.Close() })
	verifier := authorityfloor.Verifier{Registry: fullFloorName, Key: public}
	client, err := authorityfloor.NewClient(authorityfloor.ClientConfig{
		Addr: served.Addr(), Keys: map[string][]byte{fullInstallation: capability}, Verifier: verifier, Timeout: 5 * time.Second, Tracer: tracer,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return client, verifier
}

// newFullIssuer builds one disposable credential issuer with its own API-key
// ring and Ed25519 signing key.
func newFullIssuer(t *testing.T, name string, kinds map[principal.Kind]string) *principalauthn.Issuer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := principalauthn.NewIssuer(principalauthn.IssuerConfig{
		Name: name, Audience: fullAudience, Kinds: kinds, SigningKey: key,
		Ring:       authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }}),
		MaxCeiling: principal.Ceiling{Actions: []string{"read", "attest", "write"}, Resources: []string{"*"}, Scopes: []string{"*"}, Delegation: []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

// provisionFull writes the protected registry through the trusted offline
// host operations (each a fenced protected commit): both issuers, then for
// the owner, the approver, the author (an agent sponsored by the owner) and
// the CI service a principal node, a binding and one genuine credential
// issued by the identity's issuer. The approver enrolls a virtual
// authenticator through the operator route. The bearers stay in memory.
func (f *fixture) provisionFull(people, build *principalauthn.Issuer, operator *virtualauthn.Operator) {
	f.t.Helper()
	h := f.full
	registry := h.app.Registry()
	for _, issuer := range []*principalauthn.Issuer{people, build} {
		if _, err := registry.PutIssuer(f.ctx, issuer.Entry()); err != nil {
			f.t.Fatal("put issuer:", err)
		}
	}
	sponsor := owner
	identities := []*fullIdentity{
		{label: "owner", principal: owner, issuer: people, subject: "v1-owner", kind: principal.KindUser, node: ref("v1-owner"), nodeType: "human"},
		{label: "approver", principal: approver, issuer: people, subject: "v1-approver", kind: principal.KindUser, node: ref("v1-approver"), nodeType: "human"},
		{label: "author", principal: author, issuer: people, subject: "v1-author", kind: principal.KindAgent, node: ref("v1-author"), nodeType: "agent", sponsor: &sponsor},
		{label: "ci", principal: ciService, issuer: build, subject: "v1-ci", kind: principal.KindService, node: ref("v1-ci"), nodeType: "ci_verifier"},
	}
	lines := []object{}
	for _, id := range identities {
		actor, err := principal.ActorFor(id.kind, id.node, id.sponsor)
		if err != nil || !reflect.DeepEqual(actor, id.principal) {
			f.t.Fatalf("fixture principal %s is not the registry actor %+v (%v)", id.principal.ID, actor, err)
		}
		if _, err := registry.PutNode(f.ctx, principal.Node{Ref: id.node, Type: id.nodeType, Status: principal.StatusActive}); err != nil {
			f.t.Fatalf("put node %s: %v", id.label, err)
		}
		if _, err := registry.Bind(f.ctx, id.issuer.Name(), id.subject, id.kind, id.node); err != nil {
			f.t.Fatalf("bind %s: %v", id.label, err)
		}
		issued, err := id.issuer.Issue(f.ctx, registry, principalauthn.IssueRequest{
			Subject: id.subject, Kind: id.kind, Principal: id.node, Sponsor: id.sponsor, ExpiresAt: time.Now().Add(2 * time.Hour),
		})
		if err != nil {
			f.t.Fatalf("issue %s: %v", id.label, err)
		}
		id.token, id.credential = issued.Token, issued.Credential
		h.ids[id.principal.ID] = id
		lines = append(lines, object{"label": id.label, "principal": id.principal, "issuer": id.issuer.Name(), "subject": id.subject,
			"kind": id.kind, "node": id.node.ID, "type": id.nodeType, "credential_id": issued.Credential.ID,
			"credential_generation": issued.Credential.Generation, "expires_at": issued.Credential.ExpiresAt,
			"token_sha256": sha256Hex([]byte(issued.Token))})
	}
	authenticator, err := virtualauthn.New(fullRPID, fullOrigin)
	if err != nil {
		f.t.Fatal(err)
	}
	canonical, signature, err := operator.Enroll(authenticator, fullInstallation, fullRPID, ref("v1-approver"), time.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := h.app.Presence().Enroll(f.ctx, canonical, signature); err != nil {
		f.t.Fatal("enroll the approver's authenticator:", err)
	}
	h.ids[approver.ID].authenticator = authenticator
	f.record("registry.jsonl", object{"cell": f.cell, "engine": f.engine.name, "label": "trusted provisioning (registry host operations)",
		"issuers": []string{people.Name(), build.Name()}, "principals": lines,
		"approver_authenticator": object{"credential_id": authenticator.CredentialID(), "rp_id": fullRPID, "origin": fullOrigin}})
}

// dispatchSince returns the request identity of the owner's RPC dispatch
// events recorded after mark, and how many there were.
func (h *fullHost) dispatchSince(mark uint64) (string, int) {
	nonce, n := "", 0
	for _, event := range h.record.Since(mark) {
		if event.Source == ownerhost.SourceOwner && event.Kind == ownerhost.EventDispatch && event.Route == ownerhost.RouteRPC {
			nonce, n = event.Stream, n+1
		}
	}
	return nonce, n
}

// fenceEvents returns the fence decisions the recorder holds for one
// request identity, in order.
func (h *fullHost) fenceEvents(request string) []publication.Event {
	var out []publication.Event
	if request == "" {
		return out
	}
	for _, event := range h.record.Events() {
		if event.Source == publication.SourceFence && event.Stream == request {
			out = append(out, event)
		}
	}
	return out
}

// eventKinds lists the kinds of events.
func eventKinds(events []publication.Event) []string {
	out := []string{}
	for _, event := range events {
		out = append(out, event.Kind)
	}
	return out
}

// loadCheckpoint is labelled readback of one checkpoint through the raw
// store, outside any host component and outside the AD4 wrapper.
func (f *fixture) loadCheckpoint(key string) driver.Checkpoint {
	f.t.Helper()
	checkpoints, ok := f.store.(driver.CheckpointStore)
	if !ok {
		f.t.Fatal("store must expose the checkpoint plane")
	}
	cp, err := checkpoints.LoadCheckpoint(f.ctx, key)
	if err != nil {
		f.t.Fatalf("load checkpoint %s: %v", key, err)
	}
	return cp
}

// challengeReadback decodes one step-up challenge through the raw store.
func (f *fixture) challengeReadback(challengeID string) (presence.Challenge, uint64) {
	f.t.Helper()
	cp := f.loadCheckpoint(presence.ChallengeKey(challengeID))
	if cp.Generation == 0 {
		return presence.Challenge{}, 0
	}
	var challenge presence.Challenge
	if err := principal.DecodeAs(cp.Payload, presence.ChallengeRecordKind, &challenge); err != nil {
		f.t.Fatalf("decode challenge: %v", err)
	}
	return challenge, cp.Generation
}

// checkpointChanges returns every checkpoint key whose generation the step
// changed (SQL readback), as key -> new generation in decimal; "" marks a
// removed key. SQLite stores the generation as zero-padded text and
// PostgreSQL as a number, so both are compared in decimal.
func checkpointChanges(before, after durableState) map[string]string {
	out := map[string]string{}
	for key, generation := range after.SQL.Checkpoints {
		if decimalGeneration(before.SQL.Checkpoints[key]) != decimalGeneration(generation) {
			out[key] = decimalGeneration(generation)
		}
	}
	for key := range before.SQL.Checkpoints {
		if _, ok := after.SQL.Checkpoints[key]; !ok {
			out[key] = ""
		}
	}
	return out
}

// decimalGeneration spells a diagnostic checkpoint generation in decimal
// ("" stays "" for an absent key; text that is not a number is kept as is,
// so it can never equal a decimal generation by accident).
func decimalGeneration(text string) string {
	if text == "" {
		return ""
	}
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return "unparsed:" + text
	}
	return strconv.FormatUint(n, 10)
}

// receiptTables are the engines' receipt tables: the only table besides
// checkpoints a checkpoint-plane write with an idempotency receipt changes.
var receiptTables = map[string]string{"sqlite": "replays", "postgres": "receipts"}

// changedTables lists the SQL tables whose digest a step changed.
func changedTables(before, after durableState) []string {
	out := []string{}
	for name, digest := range after.SQL.Tables {
		if before.SQL.Tables[name] != digest {
			out = append(out, name)
		}
	}
	for name := range before.SQL.Tables {
		if _, ok := after.SQL.Tables[name]; !ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// requireGraphUnchanged requires that a step changed nothing but the
// checkpoint plane and, when receipt is set, its own receipt: the head,
// every record, version, changeset, derived row and lock observation stay
// identical, and only the listed SQL tables changed.
func (f *fixture) requireGraphUnchanged(step string, before, after durableState, receipt bool) {
	f.t.Helper()
	for _, part := range stateDiffs(before, after) {
		switch {
		case part == "checkpoints":
		case part == "receipts" && receipt:
		case strings.HasPrefix(part, "sql tables "):
		default:
			f.t.Fatalf("%s: changed %s, want only the checkpoint plane (and the step's receipt: %t)", step, part, receipt)
		}
	}
	allowed := map[string]bool{"checkpoints": true}
	if receipt {
		allowed[receiptTables[f.engine.name]] = true
	}
	for _, name := range changedTables(before, after) {
		if !allowed[name] {
			f.t.Fatalf("%s: SQL table %s changed, want only %v", step, name, sortedKeys(allowed))
		}
	}
}

// errTrailing refuses a JSON value followed by more data.
var errTrailing = errors.New("trailing data after the JSON value")

// strictJSON decodes raw into out, refusing unknown members and trailing
// data.
func strictJSON(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errTrailing
	}
	return nil
}

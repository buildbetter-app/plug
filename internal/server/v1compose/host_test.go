package v1compose_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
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
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

const unitInstallation = "v1compose-unit"

type unitHost struct {
	ctx    context.Context
	store  driver.Store
	lease  driver.ActiveLease
	floor  authorityfloor.API
	verify authorityfloor.Verifier
	people *principalauthn.Issuer
	record *publication.Recorder
}

// newUnitHost opens a SQLite store with a stock ontology source and an
// in-process loopback floor registry outside the store directory.
func newUnitHost(t *testing.T) *unitHost {
	t.Helper()
	ctx := context.Background()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "host.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "v1compose-host", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	seedOntology(t, ctx, store, lease, "ontology/plain", service.OntologySource{Base: ontology.DefaultDocument()})
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := authorityfloor.OpenRegistry(ctx, authorityfloor.RegistryConfig{
		Path: filepath.Join(t.TempDir(), "floor", "registry.db"), Signer: authorityfloor.Signer{Registry: "v1compose-unit-floor", Key: private},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	capability := make([]byte, 32)
	if _, err := rand.Read(capability); err != nil {
		t.Fatal(err)
	}
	served, err := authorityfloor.Serve(registry, "127.0.0.1:0", map[string][]byte{unitInstallation: capability})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = served.Close() })
	verify := authorityfloor.Verifier{Registry: "v1compose-unit-floor", Key: public}
	floor, err := authorityfloor.NewClient(authorityfloor.ClientConfig{Addr: served.Addr(), Keys: map[string][]byte{unitInstallation: capability}, Verifier: verify, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	people, err := principalauthn.NewIssuer(principalauthn.IssuerConfig{
		Name: "people_idp", Audience: "plug.v1compose.unit", Kinds: map[principal.Kind]string{principal.KindUser: "human"},
		MaxCeiling: principal.Ceiling{Actions: []string{"*"}, Resources: []string{"*"}, Scopes: []string{"*"}},
		Ring:       authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }, Now: time.Now}),
		SigningKey: signing,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &unitHost{ctx: ctx, store: store, lease: lease, floor: floor, verify: verify, people: people, record: &publication.Recorder{}}
}

func seedOntology(t *testing.T, ctx context.Context, store driver.Store, lease driver.ActiveLease, id string, source service.OntologySource) {
	t.Helper()
	body, err := service.MarshalOntologySource(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1compose-ontology-fixture"}},
		[]conformance.FixtureChange{{Ref: model.RefByID(id, model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		t.Fatal(err)
	}
}

func (u *unitHost) config(t *testing.T) v1compose.Config {
	t.Helper()
	meta, err := u.store.Meta(u.ctx)
	if err != nil {
		t.Fatal(err)
	}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: unitInstallation, Authority: model.RefByID("authority", model.Natural64(0))}
	facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{Namespace: ns})
	if err != nil {
		t.Fatal(err)
	}
	return v1compose.Config{
		Host:         authzrpc.Config{Store: u.store, Lease: u.lease, Facts: facts, Namespace: ns},
		Installation: unitInstallation, Owner: "owner-unit",
		Floor: u.floor, Verifier: u.verify,
		Issuers:      []*principalauthn.Issuer{u.people},
		RelyingParty: presence.RelyingParty{ID: "plug.test", Origins: []string{"https://confirm.plug.test"}},
		Methods:      []string{"gate.attest"}, HumanTypes: []string{"human"},
		Tracer: u.record,
	}
}

func TestNewComposesAFencedOwnerHostAndGatesProtectedWrites(t *testing.T) {
	u := newUnitHost(t)
	host, err := v1compose.New(u.ctx, u.config(t))
	if err != nil {
		t.Fatal(err)
	}
	// Before the term opens, dispatch is refused and so is every protected
	// write: the gate never publishes outside a serving fence.
	if host.Fence().Serving() {
		t.Fatal("the fence serves before Start")
	}
	_, err = host.Registry().PutIssuer(u.ctx, u.people.Entry())
	if !errors.Is(err, publication.ErrNotServing) {
		t.Fatalf("registry write before Start: %v", err)
	}
	term, err := host.Start(u.ctx)
	if err != nil || term.Term == 0 || !host.Fence().Serving() {
		t.Fatalf("start: %+v (%v)", term, err)
	}
	mark := u.record.Mark()
	if _, err := host.Registry().PutIssuer(u.ctx, u.people.Entry()); err != nil {
		t.Fatal(err)
	}
	var begun, committed int
	for _, event := range u.record.Since(mark) {
		switch {
		case event.Kind == publication.EventCommitBegin && event.Method == v1compose.MethodRegistryCommit:
			begun++
		case event.Kind == publication.EventCommitted:
			committed++
		}
	}
	if begun != 1 || committed != 1 {
		t.Fatalf("protected registry write: commit_begin %d, committed %d", begun, committed)
	}
	// The composed admission provider keeps the issuer-verified credential
	// through the owner's stop guards.
	stopped, err := owner.NewStopProvider(host.Provider(), host.Fence(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stopped.(authn.CredentialProvider); !ok {
		t.Fatal("the owner's stop provider dropped authn.CredentialProvider")
	}
	if host.StepUp().Seam() == nil || host.StepUp().Lookup() == nil || host.Owner() == nil || host.Handler() == nil || host.TrustedHandler() == nil {
		t.Fatal("missing host handles")
	}
	if _, err := host.Close(u.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Registry().PutIssuer(u.ctx, u.people.Entry()); !errors.Is(err, publication.ErrNotServing) {
		t.Fatalf("registry write after Close: %v", err)
	}
	// A cold reopen rebuilds the host from its configuration on the same
	// store and opens the next term.
	reopened, err := v1compose.New(u.ctx, host.Config())
	if err != nil {
		t.Fatal(err)
	}
	next, err := reopened.Start(u.ctx)
	if err != nil || next.Term != term.Term+1 {
		t.Fatalf("reopen: term %d after %d (%v)", next.Term, term.Term, err)
	}
	if _, err := reopened.Close(u.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestNewRefusesACoveredStoreBeforeAnyWrite(t *testing.T) {
	u := newUnitHost(t)
	revision := model.Natural64(1)
	seedOntology(t, u.ctx, u.store, u.lease, "ontology/covered", service.OntologySource{Base: ontology.DefaultDocument(), CoverageRevision: &revision})
	before, err := u.store.Meta(u.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v1compose.New(u.ctx, u.config(t)); !errors.Is(err, stepup.ErrCoveredStore) {
		t.Fatalf("covered store: %v", err)
	}
	after, err := u.store.Meta(u.ctx)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := u.store.(driver.CheckpointStore).LoadCheckpoint(u.ctx, "plug.v1.owner/"+unitInstallation)
	if err != nil {
		t.Fatal(err)
	}
	if before.Head != after.Head || journal.Generation != 0 || len(u.record.Events()) != 0 {
		t.Fatalf("the refusal wrote: head %v -> %v, journal generation %d, events %d", before.Head, after.Head, journal.Generation, len(u.record.Events()))
	}
}

func TestNewRefusesAmbiguousComposition(t *testing.T) {
	u := newUnitHost(t)
	cases := map[string]func(*v1compose.Config){
		"provider set": func(c *v1compose.Config) {
			c.Host.Provider = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }, Now: time.Now})
		},
		"fence set": func(c *v1compose.Config) {
			fence, err := publication.New(publication.Config{})
			if err != nil {
				t.Fatal(err)
			}
			c.Host.Fence = fence
		},
		"no issuers":      func(c *v1compose.Config) { c.Issuers = nil },
		"no installation": func(c *v1compose.Config) { c.Installation = "" },
		"no owner":        func(c *v1compose.Config) { c.Owner = "" },
		"no store":        func(c *v1compose.Config) { c.Host.Store = nil },
	}
	for name, mutate := range cases {
		config := u.config(t)
		mutate(&config)
		if _, err := v1compose.New(u.ctx, config); err == nil || !strings.Contains(err.Error(), "v1compose") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

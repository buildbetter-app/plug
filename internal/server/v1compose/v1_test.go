package v1compose_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

var (
	v1SourceRef = model.RefByID("ontology/v1-unit", model.Natural64(0))
	v1PolicyRef = model.RefByID("lifecycle-policy/v1-unit", model.Natural64(0))
)

// seedV1 seeds the protected V1 ontology source (the merged edition-1
// projection) next to the unit host's stock source.
func (u *unitHost) seedV1(t *testing.T) {
	t.Helper()
	source, err := v1compose.V1OntologySource()
	if err != nil {
		t.Fatal(err)
	}
	seedOntology(t, u.ctx, u.store, u.lease, v1SourceRef.ID, source)
}

// seedPolicy seeds a User-close lifecycle policy record for namespace.
func (u *unitHost) seedPolicy(t *testing.T, namespace authz.Namespace) {
	t.Helper()
	u.seedPolicyAt(t, v1PolicyRef, namespace, userCloseGrant(model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}))
}

// userCloseGrant is the User-close grant for principal on v1-project.
func userCloseGrant(principal model.PrincipalRef) authzrpc.LifecycleGrant {
	return authzrpc.LifecycleGrant{
		Principal: principal, Project: model.RefByID("v1-project", model.Natural64(0)), Type: "issue", FromStatus: "todo", ToStatus: "done",
		Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow,
	}
}

// seedPolicyAt seeds a lifecycle policy record holding grants at ref.
func (u *unitHost) seedPolicyAt(t *testing.T, ref model.Ref, namespace authz.Namespace, grants ...authzrpc.LifecycleGrant) {
	t.Helper()
	body, err := json.Marshal(authzrpc.LifecyclePolicy{Namespace: namespace, Grants: grants})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(u.ctx, u.store, u.lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1compose-policy-fixture"}},
		[]conformance.FixtureChange{{Ref: ref, Kind: "lifecycle_policy", Op: model.OpCreate, Body: body}}); err != nil {
		t.Fatal(err)
	}
}

func unitPermits() []authzpermits.Tuple {
	owner := authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}
	return authzrpc.V1OrdinaryPermits(authzrpc.V1OrdinaryPrincipals{
		Project:  model.RefByID("v1-project", model.Natural64(0)),
		Author:   authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &owner},
		Approver: authzpermits.Principal{Kind: "user", ID: "user:v1-approver"},
		CI:       authzpermits.Principal{Kind: "service", ID: "service:v1-ci"},
	})
}

// orderProbe is an attestation extension that records what was already
// bound when it bound.
type orderProbe struct {
	bound []string
	fence bool
}

func (p *orderProbe) BindHost(_ context.Context, b *authzrpc.HostBinding) error {
	for _, desc := range b.Registry.Descriptors() {
		p.bound = append(p.bound, desc.Name)
	}
	p.fence = b.Fence != nil
	return nil
}

func TestNewV1ProfileIComposesTheOrdinaryLayerAndAttestation(t *testing.T) {
	u := newUnitHost(t)
	u.seedV1(t)
	probe := &orderProbe{}
	var parts v1compose.AttestParts
	calls := 0
	config := u.config(t)
	config.V1 = &v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: v1SourceRef, Permits: unitPermits(),
		Attest: func(_ context.Context, p v1compose.AttestParts) ([]authzrpc.HostExtension, gatestate.ObligationHook, error) {
			calls++
			parts = p
			return []authzrpc.HostExtension{probe}, gatestate.RefuseObligations{}, nil
		}}
	host, err := v1compose.New(u.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if host.Profile() != v1compose.ProfileI || host.Layer() == nil || host.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest {
		t.Fatalf("profile %q, layer %+v", host.Profile(), host.Layer())
	}
	if calls != 1 || parts.StepUp == nil || parts.Registry != host.Registry() || parts.Store != u.store || parts.Lease != u.lease ||
		parts.Gate == nil || parts.Installation != unitInstallation || parts.Namespace != config.Host.Namespace {
		t.Fatalf("attestation composer: %d calls, parts %+v", calls, parts)
	}
	// The attestation extension binds after presence and the V1 ordinary
	// extension: the step-up routes and node.transition already exist, and
	// it sees the owner's fence.
	joined := strings.Join(probe.bound, ",")
	for _, method := range []string{"auth.stepUp.begin", "auth.stepUp.complete", service.NodeTransitionMethod} {
		if !strings.Contains(joined, method) {
			t.Fatalf("%s was not bound before the attestation extension: %s", method, joined)
		}
	}
	if !probe.fence {
		t.Fatal("the attestation extension did not see the owner's fence")
	}
	if host.Store() != u.store || host.Lease() != u.lease || len(host.Issuers()) != 1 {
		t.Fatal("missing store, lease or issuer handles")
	}
	if _, err := host.Reopen(u.ctx, u.store, u.lease); err == nil {
		t.Fatal("a reopen before the term closed was accepted")
	}
	if _, err := host.Start(u.ctx); err != nil {
		t.Fatal(err)
	}
	base, err := host.Serve()
	if err != nil || !strings.HasPrefix(base, "http://127.0.0.1:") || host.WatchURL() != base+"/watch/v1" {
		t.Fatalf("serve: %q %q (%v)", base, host.WatchURL(), err)
	}
	if err := host.Shutdown(u.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Close(u.ctx); err != nil {
		t.Fatal(err)
	}
	reopened, err := host.Reopen(u.ctx, u.store, u.lease)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("the reopen did not recompose the attestation (%d calls)", calls)
	}
	if term, err := reopened.Start(u.ctx); err != nil || term.Term != 2 {
		t.Fatalf("reopened term %d (%v)", term.Term, err)
	}
	if _, err := reopened.Close(u.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestNewV1ProfileLRequiresItsPolicy(t *testing.T) {
	u := newUnitHost(t)
	u.seedV1(t)
	config := u.config(t)
	config.V1 = &v1compose.V1{Profile: v1compose.ProfileL, OntologyRef: v1SourceRef, Permits: unitPermits(), LifecyclePolicy: v1PolicyRef}
	if _, err := v1compose.New(u.ctx, config); !errors.Is(err, v1compose.ErrLifecyclePolicy) {
		t.Fatalf("missing policy: %v", err)
	}
	u.seedPolicy(t, config.Host.Namespace)
	host, err := v1compose.New(u.ctx, config)
	if err != nil || host.Profile() != v1compose.ProfileL {
		t.Fatalf("profile L: %v", err)
	}
}

// TestNewV1ProfileLBindsTheCheckerNamespace leaves the installation and
// authority of the host namespace unset. The CP7 checker defaults them, so
// the lifecycle policy check and the attestation parts must use the bound
// namespace, not the raw configured one; a grant the runtime would refuse is
// refused at composition.
func TestNewV1ProfileLBindsTheCheckerNamespace(t *testing.T) {
	u := newUnitHost(t)
	u.seedV1(t)
	meta, err := u.store.Meta(u.ctx)
	if err != nil {
		t.Fatal(err)
	}
	bound := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}
	facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{Namespace: bound})
	if err != nil {
		t.Fatal(err)
	}
	config := u.config(t)
	config.Host.Facts, config.Host.Namespace = facts, authz.Namespace{StoreID: bound.StoreID}
	var parts v1compose.AttestParts
	attest := func(_ context.Context, p v1compose.AttestParts) ([]authzrpc.HostExtension, gatestate.ObligationHook, error) {
		parts = p
		return nil, nil, nil
	}
	invalid := model.RefByID("lifecycle-policy/v1-invalid", model.Natural64(0))
	agent := userCloseGrant(model.PrincipalRef{Kind: "agent", ID: "agent:v1-worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}})
	u.seedPolicyAt(t, invalid, bound, agent)
	config.V1 = &v1compose.V1{Profile: v1compose.ProfileL, OntologyRef: v1SourceRef, Permits: unitPermits(), LifecyclePolicy: invalid, Attest: attest}
	if _, err := v1compose.New(u.ctx, config); !errors.Is(err, v1compose.ErrLifecyclePolicy) {
		t.Fatalf("a policy granting an agent: %v", err)
	}
	u.seedPolicy(t, bound)
	config.V1.LifecyclePolicy = v1PolicyRef
	host, err := v1compose.New(u.ctx, config)
	if err != nil || host.Profile() != v1compose.ProfileL {
		t.Fatalf("profile L on the defaulted namespace: %v", err)
	}
	if parts.Namespace != bound {
		t.Fatalf("attestation namespace %+v, want the bound %+v", parts.Namespace, bound)
	}
}

func TestNewV1RefusesAnAmbiguousOrForeignComposition(t *testing.T) {
	u := newUnitHost(t)
	u.seedV1(t)
	other := u.config(t).Host.Namespace
	other.InstallationID = "another-installation"
	u.seedPolicy(t, other)
	stock := model.RefByID("ontology/plain", model.Natural64(0))
	// The V1 source at an ID outside the protected ontology names: the
	// tracked audit would refuse every audited write, so composition does.
	source, err := v1compose.V1OntologySource()
	if err != nil {
		t.Fatal(err)
	}
	unprotected := model.RefByID("catalog/v1-unit", model.Natural64(0))
	seedOntology(t, u.ctx, u.store, u.lease, unprotected.ID, source)
	cases := map[string]struct {
		v1     v1compose.V1
		mutate func(*v1compose.Config)
		want   error
	}{
		"profile N is not an owner profile": {v1: v1compose.V1{Profile: v1compose.ProfileN, OntologyRef: v1SourceRef}},
		"profile L without a policy":        {v1: v1compose.V1{Profile: v1compose.ProfileL, OntologyRef: v1SourceRef}},
		"profile I with a policy":           {v1: v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: v1SourceRef, LifecyclePolicy: v1PolicyRef}},
		"a caller ontology": {v1: v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: v1SourceRef},
			mutate: func(c *v1compose.Config) { c.Host.Ontology = service.NewOntology(nil) }},
		"a missing source":       {v1: v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: model.RefByID("ontology/absent", model.Natural64(0))}, want: v1compose.ErrOntologySource},
		"the stock catalog only": {v1: v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: stock}, want: v1compose.ErrOntologySource},
		"an unprotected source":  {v1: v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: unprotected}, want: v1compose.ErrOntologySource},
		"a namespace of another store": {v1: v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: v1SourceRef},
			mutate: func(c *v1compose.Config) { c.Host.Namespace.StoreID = "another-store" }},
		"a foreign policy": {v1: v1compose.V1{Profile: v1compose.ProfileL, OntologyRef: v1SourceRef, LifecyclePolicy: v1PolicyRef}, want: v1compose.ErrLifecyclePolicy},
		"a failing attestation": {v1: v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: v1SourceRef,
			Attest: func(context.Context, v1compose.AttestParts) ([]authzrpc.HostExtension, gatestate.ObligationHook, error) {
				return nil, nil, errors.New("attest adapters unavailable")
			}}},
		"a session bridge": {v1: v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: v1SourceRef},
			mutate: func(c *v1compose.Config) {
				c.Host.HTTP.SessionBridge = func(ctx context.Context, _ model.PrincipalRef, _, _ string) (context.Context, error) { return ctx, nil }
			}},
	}
	for name, c := range cases {
		config := u.config(t)
		v1 := c.v1
		config.V1 = &v1
		if c.mutate != nil {
			c.mutate(&config)
		}
		_, err := v1compose.New(u.ctx, config)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The stock document at the V1 ref would also be refused: the merged
	// projection is not the stock catalog.
	stockSource := service.OntologySource{Base: ontology.DefaultDocument()}
	v1Source, err := v1compose.V1OntologySource()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := service.MarshalOntologySource(stockSource)
	b, _ := service.MarshalOntologySource(v1Source)
	if string(a) == string(b) {
		t.Fatal("the V1 projection equals the stock catalog")
	}
}

// TestNewProfileNRefusesAnOpenOwnerTerm composes profile N around one owner
// term of profile I on the same store: before the term (no owner journal),
// while it is open (refused: an owner may be serving the store), and after
// it closes.
func TestNewProfileNRefusesAnOpenOwnerTerm(t *testing.T) {
	u := newUnitHost(t)
	u.seedV1(t)
	config := u.config(t)
	config.V1 = &v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: v1SourceRef, Permits: unitPermits()}
	host, err := v1compose.New(u.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	nconfig := v1compose.NConfig{Store: u.store, Lease: u.lease, Installation: unitInstallation, OntologyRef: v1SourceRef,
		Issuers: config.Issuers, DefaultProject: "v1-project"}
	if n, err := v1compose.NewProfileN(u.ctx, nconfig); err != nil || n.Stops() != 0 {
		t.Fatalf("profile N before any owner term: %v", err)
	}
	if _, err := host.Start(u.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := v1compose.NewProfileN(u.ctx, nconfig); !errors.Is(err, v1compose.ErrOwnerTermOpen) {
		t.Fatalf("profile N while the owner term is open: %v", err)
	}
	if _, err := host.Close(u.ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := v1compose.NewProfileN(u.ctx, nconfig); err != nil || n.Stops() != 0 {
		t.Fatalf("profile N after the term closed: %v", err)
	}
}

func TestNewProfileNIsReadOnlyForTheRegistryAndServes(t *testing.T) {
	u := newUnitHost(t)
	u.seedV1(t)
	config := v1compose.NConfig{Store: u.store, Lease: u.lease, Installation: unitInstallation, OntologyRef: v1SourceRef,
		Issuers: u.config(t).Issuers, DefaultProject: "v1-project"}
	n, err := v1compose.NewProfileN(u.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if n.Profile() != v1compose.ProfileN || n.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest {
		t.Fatalf("profile %q", n.Profile())
	}
	if _, err := n.Registry().PutIssuer(u.ctx, u.people.Entry()); !errors.Is(err, v1compose.ErrReadOnlyRegistry) {
		t.Fatalf("profile N registry write: %v", err)
	}
	if cp, err := u.store.(driver.CheckpointStore).LoadCheckpoint(u.ctx, principal.IssuerKey(unitInstallation, u.people.Name())); err != nil || cp.Generation != 0 {
		t.Fatalf("the refused write published: generation %d (%v)", cp.Generation, err)
	}
	base, err := n.Serve()
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, base+httpjson.Path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"bead.ready","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous request on profile N: HTTP %d", res.StatusCode)
	}
	if err := n.Shutdown(u.ctx); err != nil {
		t.Fatal(err)
	}
	bad := config
	bad.OntologyRef = model.RefByID("ontology/plain", model.Natural64(0))
	if _, err := v1compose.NewProfileN(u.ctx, bad); !errors.Is(err, v1compose.ErrOntologySource) {
		t.Fatalf("profile N on the stock catalog: %v", err)
	}
	none := config
	none.Issuers = nil
	if _, err := v1compose.NewProfileN(u.ctx, none); err == nil {
		t.Fatal("profile N without issuers was accepted")
	}
}

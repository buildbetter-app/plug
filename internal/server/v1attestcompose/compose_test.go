package v1attestcompose

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// v1SourceRef is the protected ontology source record of the V1 full host.
var v1SourceRef = model.RefByID("ontology/v1-adapt-unit", model.Natural64(0))

// composeDeps are the explicit dependencies of one composer on store: the
// presence leaf's real principal registry and presence service (through
// the step-up extension, as a host builds them), the host's authority facts
// and one clock.
type composeDeps struct {
	store     driver.Store
	lease     driver.ActiveLease
	clock     *unitClock
	stepup    *stepup.Extension
	facts     *authzrpc.MutableFacts
	namespace authz.Namespace
	config    Config
}

func newComposeDeps(t *testing.T, store driver.Store) *composeDeps {
	t.Helper()
	lease := unitLease(t, store)
	clock := newUnitClock()
	registry, err := principal.NewRegistry(principal.RegistryConfig{Installation: unitInstallation, Store: store, Lease: lease, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	operator, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := presence.NewService(presence.ServiceConfig{
		Installation: unitInstallation, Store: store, Lease: lease,
		RelyingParty: presence.RelyingParty{ID: unitRPID, Origins: []string{unitOrigin}},
		Operators:    presence.OperatorTrust{Keys: []ed25519.PublicKey{operator}},
		Registry:     registry, Methods: []string{gateattest.Method}, HumanTypes: []string{"human"}, Now: clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	ext, err := stepup.New(stepup.Config{Service: service, Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	authority := unitAuthorityFacts(t, store)
	facts, err := authzrpc.NewMutableFacts(authority)
	if err != nil {
		t.Fatal(err)
	}
	layer := freshV1Layer(t)
	return &composeDeps{store: store, lease: lease, clock: clock, stepup: ext, facts: facts, namespace: authority.Namespace, config: Config{
		Store: store, Lookup: ext.Lookup(), Seam: ext.Seam(),
		Policies: PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: V1PolicyPins()},
		Facts:    facts, Clock: clock.Now,
	}}
}

// bindingCapture is a host extension that keeps the binding it was given.
type bindingCapture struct{ binding *authzrpc.HostBinding }

func (c *bindingCapture) BindHost(_ context.Context, b *authzrpc.HostBinding) error {
	c.binding = b
	return nil
}

// fencedHost composes the production authzrpc host on the dependencies'
// store with the V1 edition-2 layer and, when fence is set, a publication
// fence, as an owner host passes it to its extensions. extensions bind
// after the V1 ordinary extension (with the composer's hook) and step-up.
func (d *composeDeps) fencedHost(t *testing.T, composer *Composer, fence *publication.Fence, extensions ...authzrpc.HostExtension) (*authzrpc.Composition, error) {
	t.Helper()
	layer, err := v1compose.CompileV1Layer()
	if err != nil {
		t.Fatal(err)
	}
	return authzrpc.New(context.Background(), authzrpc.Config{
		Store: d.store, Lease: d.lease, Facts: d.facts, Namespace: d.namespace, DefaultProject: unitProject,
		Provider: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }}),
		Ontology: service.NewOntology(layer.Snapshot.Effective), Fence: fence,
		Extensions: append([]authzrpc.HostExtension{
			&authzrpc.V1OrdinaryExtension{Permits: unitPermits(), Obligations: composer.ObligationHook()}, d.stepup,
		}, extensions...),
	})
}

func TestNewRefusesAMissingDependency(t *testing.T) {
	store := openUnitSQLite(t)
	d := newComposeDeps(t, store)
	if _, err := New(context.Background(), d.config); err != nil {
		t.Fatal("the complete configuration was refused:", err)
	}
	var nilStore *tripwireStore
	var nilRegistry *principal.Registry
	var nilService *presence.Service
	var nilFacts *authzrpc.MutableFacts
	cases := map[string]struct {
		mutate func(*Config)
		want   string
		is     error
	}{
		"no store":            {mutate: func(c *Config) { c.Store = nil }, want: "missing dependencies: Store"},
		"typed nil store":     {mutate: func(c *Config) { c.Store = nilStore }, want: "missing dependencies: Store"},
		"no lookup":           {mutate: func(c *Config) { c.Lookup = nil }, want: "missing dependencies: Lookup"},
		"typed nil lookup":    {mutate: func(c *Config) { c.Lookup = nilRegistry }, want: "missing dependencies: Lookup"},
		"no seam":             {mutate: func(c *Config) { c.Seam = nil }, want: "missing dependencies: Seam"},
		"typed nil seam":      {mutate: func(c *Config) { c.Seam = nilService }, want: "missing dependencies: Seam"},
		"no facts":            {mutate: func(c *Config) { c.Facts = nil }, want: "missing dependencies: Facts"},
		"typed nil facts":     {mutate: func(c *Config) { c.Facts = nilFacts }, want: "missing dependencies: Facts"},
		"no clock":            {mutate: func(c *Config) { c.Clock = nil }, want: "missing dependencies: Clock"},
		"nothing at all":      {mutate: func(c *Config) { *c = Config{} }, want: "missing dependencies: Store, Lookup, Seam, Facts, Clock"},
		"no policy source":    {mutate: func(c *Config) { c.Policies = PolicySource{} }, is: ErrPolicyMismatch},
		"no checkpoint plane": {mutate: func(c *Config) { c.Store = plainStore{store} }, is: driver.ErrUnsupported},
	}
	for name, c := range cases {
		config := d.config
		c.mutate(&config)
		composer, err := New(context.Background(), config)
		if err == nil || composer != nil || (c.want != "" && !strings.Contains(err.Error(), c.want)) || (c.is != nil && !errors.Is(err, c.is)) {
			t.Fatalf("%s: New = %v, want %q %v", name, err, c.want, c.is)
		}
	}
	if _, err := New(nil, d.config); err == nil {
		t.Fatal("a nil context was accepted")
	}
	tampered := d.config
	tampered.Policies.Pins = map[string]string{edition2.V1DeployPolicy: strings.Repeat("0", 64)}
	if _, err := New(context.Background(), tampered); !errors.Is(err, ErrPolicyMismatch) {
		t.Fatalf("a wrong pin = %v, want ErrPolicyMismatch", err)
	}
	if _, _, err := (Attestation{}).Attest(context.Background(), v1compose.AttestParts{}); err == nil {
		t.Fatal("parts without the step-up extension were accepted")
	}
	parts := v1compose.AttestParts{StepUp: d.stepup, Store: store, Lease: d.lease, Installation: unitInstallation, Now: d.clock.Now}
	if _, _, err := (Attestation{}).Attest(context.Background(), parts); err == nil || !strings.Contains(err.Error(), "missing dependencies: Facts") {
		t.Fatalf("an attestation without the host's facts source = %v", err)
	}
	// Each call builds its own composer: a new extension and a new hook.
	attestation := Attestation{Facts: d.facts}
	var hooks []gatestate.ObligationHook
	var extensions []authzrpc.HostExtension
	for range 2 {
		built, hook, err := attestation.Attest(context.Background(), parts)
		if err != nil {
			t.Fatal(err)
		}
		if len(built) != 1 {
			t.Fatalf("Attest returned %d extensions, want the gate.attest extension only", len(built))
		}
		if _, ok := built[0].(*authzrpc.AttestExtension); !ok {
			t.Fatalf("Attest returned %T, want *authzrpc.AttestExtension", built[0])
		}
		if _, ok := hook.(*ObligationHook); !ok {
			t.Fatalf("Attest returned hook %T, want *ObligationHook", hook)
		}
		hooks, extensions = append(hooks, hook), append(extensions, built[0])
	}
	if hooks[0] == hooks[1] || extensions[0] == extensions[1] {
		t.Fatal("two Attest calls shared a hook or an extension")
	}
	parts.Store = nil
	if _, _, err := attestation.Attest(context.Background(), parts); err == nil || !strings.Contains(err.Error(), "missing dependencies: Store") {
		t.Fatalf("parts without the host store = %v", err)
	}
}

func TestComposerOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		store := open(t)
		d := newComposeDeps(t, store)
		composer, err := New(context.Background(), d.config)
		if err != nil {
			t.Fatal(err)
		}
		if composer.ObligationHook() == nil || composer.ObligationHook() != composer.ObligationHook() {
			t.Fatal("the composer has no single obligation hook")
		}
		var _ gatestate.ObligationHook = composer.ObligationHook()
		if digest, ok := composer.Policies().Digest(edition2.V1DeployPolicy); !ok || digest != V1DeployReviewDigest {
			t.Fatalf("served deploy_review digest %q, want %s", digest, V1DeployReviewDigest)
		}

		// Each Extension call returns a new unbound extension.
		first, err := composer.Extension()
		if err != nil {
			t.Fatal(err)
		}
		second, err := composer.Extension()
		if err != nil {
			t.Fatal(err)
		}
		if first == nil || second == nil || first == second || first.Writer() != nil {
			t.Fatal("Extension must return a new, unbound extension per call")
		}

		// On a host with the owner's fence the extension binds: the factory
		// composes every port and the writer is built and routed.
		fence, err := publication.New(publication.Config{})
		if err != nil {
			t.Fatal(err)
		}
		capture := &bindingCapture{}
		if _, err := d.fencedHost(t, composer, fence, capture, first); err != nil {
			t.Fatal("compose a fenced host with the gate.attest extension:", err)
		}
		if first.Writer() == nil {
			t.Fatal("the gate.attest extension bound without a writer")
		}
		bound := capture.binding
		ports, err := composer.Ports(bound)
		if err != nil {
			t.Fatal(err)
		}
		if err := ports.Validate(); err != nil {
			t.Fatal(err)
		}
		if ports.Principals != gateattest.Principals(composer.principals) || ports.Presence != gateattest.Presence(composer.presence) ||
			ports.Instances != gateattest.Instances(composer.instances) || ports.Policies != gateattest.Policies(composer.policies) ||
			ports.Storage != gateattest.Storage(composer.storage) {
			t.Fatal("the ports do not share the composer's adapters with the obligation hook")
		}
		if adapter, ok := ports.Fence.(*Fence); !ok || adapter.fence != fence {
			t.Fatal("the fence port is not the host's fence")
		}
		if _, ok := ports.Authority.(*Authority); !ok {
			t.Fatal("the authority port is not the chain adapter")
		}
		if _, ok := ports.GateNode.(gateattest.RecordGateNode); !ok {
			t.Fatal("the gate node port is not the attestation track's record gate node")
		}

		// Every refusal of Ports.
		other := open(t)
		bare := *bound
		bare.Ontology = service.NewOntology(nil)
		for name, c := range map[string]struct {
			mutate func(*authzrpc.HostBinding)
			want   error
		}{
			"no checker":         {mutate: func(b *authzrpc.HostBinding) { b.Checker = nil }},
			"no lease":           {mutate: func(b *authzrpc.HostBinding) { b.Lease = nil }},
			"no ontology":        {mutate: func(b *authzrpc.HostBinding) { b.Ontology = nil }},
			"another store":      {mutate: func(b *authzrpc.HostBinding) { b.Store = other }, want: ErrStoreMismatch},
			"no fence":           {mutate: func(b *authzrpc.HostBinding) { b.Fence = nil }, want: ErrNoFence},
			"no edition-2 layer": {mutate: func(b *authzrpc.HostBinding) { b.Ontology = bare.Ontology }, want: ErrPolicyMismatch},
			"another namespace":  {mutate: func(b *authzrpc.HostBinding) { b.Namespace.InstallationID = "another-installation" }},
			"a wrapped store":    {mutate: func(b *authzrpc.HostBinding) { b.Store = plainStore{store} }, want: ErrStoreMismatch},
		} {
			binding := *bound
			c.mutate(&binding)
			if _, err := composer.Ports(&binding); err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("%s: Ports = %v, want %v", name, err, c.want)
			}
		}
		if _, err := composer.Ports(nil); err == nil {
			t.Fatal("a nil binding was accepted")
		}
		var unbuilt *Composer
		if _, err := unbuilt.Ports(bound); err == nil {
			t.Fatal("a nil composer composed ports")
		}
		if _, err := unbuilt.Extension(); err == nil {
			t.Fatal("a nil composer returned an extension")
		}

		// A stock host has no fence, so the extension cannot bind there.
		if _, err := d.fencedHost(t, composer, nil, second); !errors.Is(err, ErrNoFence) {
			t.Fatalf("a host without the owner's fence = %v, want ErrNoFence", err)
		}
		if second.Writer() != nil {
			t.Fatal("the refused extension kept a writer")
		}
	})
}

// methodsProbe is a caller extension of the V1 full host. It records, at
// each build, the methods bound before it and whether it saw the owner's
// fence.
type methodsProbe struct {
	mu     sync.Mutex
	builds [][]string
	fenced []bool
}

func (p *methodsProbe) BindHost(_ context.Context, b *authzrpc.HostBinding) error {
	var names []string
	for _, desc := range b.Registry.Descriptors() {
		names = append(names, desc.Name)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.builds = append(p.builds, names)
	p.fenced = append(p.fenced, b.Fence != nil)
	return nil
}

// fullHostConfig is the trusted configuration of one V1 full host
// (profile I) on store, as the owner's builder takes it: the protected V1
// ontology source seeded as a labelled fixture, an in-process loopback floor
// registry outside the store, one credential issuer, the host's authority
// facts and the step-up relying party. It returns the facts source the
// attestation must share with the host.
func fullHostConfig(t *testing.T, store driver.Store, lease driver.ActiveLease) (v1compose.Config, *authzrpc.MutableFacts) {
	t.Helper()
	ctx := context.Background()
	source, err := v1compose.V1OntologySource()
	if err != nil {
		t.Fatal(err)
	}
	body, err := service.MarshalOntologySource(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1attestcompose-ontology-fixture"}},
		[]conformance.FixtureChange{{Ref: v1SourceRef, Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		t.Fatal("seed the V1 ontology source:", err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := authorityfloor.OpenRegistry(ctx, authorityfloor.RegistryConfig{
		Path: filepath.Join(t.TempDir(), "floor", "registry.db"), Signer: authorityfloor.Signer{Registry: "v1attestcompose-unit-floor", Key: private},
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
	verify := authorityfloor.Verifier{Registry: "v1attestcompose-unit-floor", Key: public}
	floor, err := authorityfloor.NewClient(authorityfloor.ClientConfig{Addr: served.Addr(), Keys: map[string][]byte{unitInstallation: capability}, Verifier: verify, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	people, err := principalauthn.NewIssuer(principalauthn.IssuerConfig{
		Name: unitPeopleIssuer, Audience: "plug:" + unitInstallation, Kinds: map[principal.Kind]string{principal.KindUser: "human"},
		MaxCeiling: principal.Ceiling{Actions: []string{"*"}, Resources: []string{"*"}, Scopes: []string{"*"}},
		Ring:       authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }, Now: time.Now}),
		SigningKey: signing,
	})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: unitInstallation, Authority: unitRef("authority")}
	facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{Namespace: ns})
	if err != nil {
		t.Fatal(err)
	}
	return v1compose.Config{
		Host:         authzrpc.Config{Store: store, Lease: lease, Facts: facts, Namespace: ns},
		Installation: unitInstallation, Owner: "owner-unit", Floor: floor, Verifier: verify,
		Issuers:      []*principalauthn.Issuer{people},
		RelyingParty: presence.RelyingParty{ID: unitRPID, Origins: []string{unitOrigin}},
		Methods:      []string{gateattest.Method}, HumanTypes: []string{"human"},
		Tracer: &publication.Recorder{},
	}, facts
}

// TestAttestationComposesTheV1FullHostOnBothEngines builds the owner's V1
// full host (v1compose.New, profile I) with V1.Attest set to
// Attestation.Attest, with no glue. The gate.attest route is bound after
// presence and the V1 ordinary extension and before the caller's
// extensions, on the owner's fence; a cold reopen composes it again.
func TestAttestationComposesTheV1FullHostOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		ctx := context.Background()
		store := open(t)
		lease := unitLease(t, store)
		config, facts := fullHostConfig(t, store, lease)
		probe := &methodsProbe{}
		config.Host.Extensions = []authzrpc.HostExtension{probe}
		config.V1 = &v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: v1SourceRef, Permits: unitPermits(),
			Attest: Attestation{Facts: facts}.Attest}
		host, err := v1compose.New(ctx, config)
		if err != nil {
			t.Fatal("compose the V1 full host with the attestation:", err)
		}
		if _, err := host.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := host.Close(ctx); err != nil {
			t.Fatal(err)
		}
		// A cold reopen calls Attest again; reusing the first extension
		// would fail, because each extension binds exactly one host.
		reopened, err := host.Reopen(ctx, store, lease)
		if err != nil {
			t.Fatal("reopen the V1 full host:", err)
		}
		if _, err := reopened.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := reopened.Close(ctx); err != nil {
			t.Fatal(err)
		}
		probe.mu.Lock()
		defer probe.mu.Unlock()
		if len(probe.builds) != 2 {
			t.Fatalf("the caller extension bound %d times, want 2 builds", len(probe.builds))
		}
		for i, names := range probe.builds {
			for _, method := range []string{gateattest.Method, "node.transition", stepup.MethodBegin, stepup.MethodComplete} {
				if !slices.Contains(names, method) {
					t.Fatalf("build %d: %s was not bound before the caller's extensions: %v", i+1, method, names)
				}
			}
			if !probe.fenced[i] {
				t.Fatalf("build %d: the host had no owner fence", i+1)
			}
		}
	})
}

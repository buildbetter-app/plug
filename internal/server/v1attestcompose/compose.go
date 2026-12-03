package v1attestcompose

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ErrStoreMismatch refuses a host whose store is not the composer's store.
// Every adapter of one composer reads and guards one store; the gate.attest
// writer and node.transition must commit on that same store.
var ErrStoreMismatch = errors.New("v1attestcompose: the host store is not the composer's store")

// Config is the explicit, trusted state of one composer. One composer
// serves exactly one host and its store. Every member is chosen by trusted
// composition code; nothing comes from a request.
type Config struct {
	// Store is the host store, the value given to authzrpc.Config.Store.
	Store driver.Store
	// Lookup is the host's protected principal registry,
	// stepup.Extension.Lookup().
	Lookup principal.Lookup
	// Seam is the host's presence consumption seam, stepup.Extension.Seam().
	Seam presence.Seam
	// Policies is the edition-2 layer the host attaches, the document it was
	// compiled from and the reviewed pins (V1PolicyPins for the V1 document).
	Policies PolicySource
	// Facts is the host's authority facts source, the very value given to
	// authzrpc.Config.Facts.
	Facts authzrpc.FactsSource
	// Caller is the host's caller source, the very value given to
	// authzrpc.Config.Caller. Nil selects the checker's default.
	Caller authzrpc.CallerSource
	// Clock is the one clock of the host: the presence service, the
	// principal registry and the issuers must read the same clock.
	Clock gateattest.Clock
}

// Composer holds the gate.attest port adapters of one host. Construction
// builds every adapter that needs no host binding: storage, instances,
// principals, presence, policies and the obligation hook. Ports adds the
// adapters that need the bound host (authority, fence, gate node) when the
// gate.attest extension binds.
type Composer struct {
	store      driver.Store
	facts      authzrpc.FactsSource
	caller     authzrpc.CallerSource
	clock      gateattest.Clock
	unmarked   bool
	storage    *gateattest.CheckpointStorage
	instances  *Instances
	principals *Principals
	presence   *Presence
	policies   *Policies
	hook       *ObligationHook
}

// The method value c.Ports is the attest extension's ports factory.
var _ authzrpc.AttestPortsFactory = (*Composer)(nil).Ports

// New builds a composer from explicit dependencies. Any missing dependency
// is refused, including a typed nil behind an interface. It reads the store
// once, before any transaction, to refuse a store that carries a scope
// migration marker (ErrMarkedAuthority). It fails with ErrPolicyMismatch
// when the policy source does not verify (see NewPolicies).
func New(ctx context.Context, config Config) (*Composer, error) {
	if ctx == nil {
		return nil, errors.New("v1attestcompose: a context is required")
	}
	var missing []string
	for _, dependency := range []struct {
		name  string
		value any
	}{
		{"Store", config.Store}, {"Lookup", config.Lookup}, {"Seam", config.Seam}, {"Facts", config.Facts}, {"Clock", config.Clock},
	} {
		if nilDependency(dependency.value) {
			missing = append(missing, dependency.name)
		}
	}
	if len(missing) != 0 {
		return nil, fmt.Errorf("v1attestcompose: missing dependencies: %s", strings.Join(missing, ", "))
	}
	storage, err := gateattest.NewCheckpointStorage(config.Store)
	if err != nil {
		return nil, fmt.Errorf("v1attestcompose: %w", err)
	}
	instances, err := NewInstances(config.Store)
	if err != nil {
		return nil, err
	}
	principals, err := NewPrincipals(config.Lookup)
	if err != nil {
		return nil, err
	}
	presence, err := NewPresence(config.Store, config.Seam)
	if err != nil {
		return nil, err
	}
	policies, err := NewPolicies(config.Policies)
	if err != nil {
		return nil, err
	}
	unmarked, err := unmarkedAuthority(ctx, config.Store)
	if err != nil {
		return nil, err
	}
	if !unmarked {
		return nil, ErrMarkedAuthority
	}
	// The consumer resolves the sealed policy through the same Policies
	// adapter the writer's ports use, so both judge a decision under one policy.
	consumer, err := gateattest.NewDecisionConsumer(gateattest.ConsumerPorts{
		Storage: storage, Instances: instances, Principals: principals, Policies: policies, Clock: config.Clock,
	})
	if err != nil {
		return nil, fmt.Errorf("v1attestcompose: %w", err)
	}
	hook, err := NewObligationHook(consumer)
	if err != nil {
		return nil, err
	}
	return &Composer{
		store: config.Store, facts: config.Facts, caller: config.Caller, clock: config.Clock, unmarked: unmarked,
		storage: storage, instances: instances, principals: principals, presence: presence, policies: policies, hook: hook,
	}, nil
}

func (c *Composer) ready() error {
	if c == nil || nilDependency(c.store) || c.hook == nil || c.policies == nil {
		return errors.New("v1attestcompose: the composer is not constructed")
	}
	return nil
}

// ObligationHook returns the composer's obligation hook. A host installs it
// as authzrpc.V1OrdinaryExtension.Obligations, which binds it to every
// node.transition call. It is complete when New returns: it needs only the
// store, the principal registry and the clock, so it does not wait for the
// gate.attest extension to bind.
func (c *Composer) ObligationHook() *ObligationHook {
	if c == nil {
		return nil
	}
	return c.hook
}

// Policies returns the verified attestation policies the composer serves.
func (c *Composer) Policies() *Policies {
	if c == nil {
		return nil
	}
	return c.policies
}

// Ports composes the complete gate.attest port set for the bound host b. It
// is the authzrpc.AttestPortsFactory of the gate.attest extension, which
// calls it once from BindHost. It reads nothing. It refuses a binding
// without a checker, lease or ontology; a host store that is not the
// composer's store (ErrStoreMismatch); a host without the owner's
// publication fence (ErrNoFence: only an owner host has one); and a host
// whose installed edition-2 layer is not the layer the policies were
// verified against (ErrPolicyMismatch).
//
// The writer and the obligation hook share one Instances, Principals and
// Storage adapter.
func (c *Composer) Ports(b *authzrpc.HostBinding) (gateattest.Ports, error) {
	if err := c.ready(); err != nil {
		return gateattest.Ports{}, err
	}
	if b == nil || b.Checker == nil || nilDependency(b.Lease) || b.Ontology == nil {
		return gateattest.Ports{}, errors.New("v1attestcompose: the gate.attest ports need the host checker, lease and ontology")
	}
	if !sameStore(b.Store, c.store) {
		return gateattest.Ports{}, ErrStoreMismatch
	}
	if b.Fence == nil {
		return gateattest.Ports{}, ErrNoFence
	}
	layer := b.Ontology.Edition2("")
	if layer == nil {
		return gateattest.Ports{}, fmt.Errorf("%w: the host has no edition-2 layer installed; the composer serves layer %s", ErrPolicyMismatch, c.policies.LayerDigest())
	}
	if layer.Digest != c.policies.LayerDigest() {
		return gateattest.Ports{}, fmt.Errorf("%w: the host's installed edition-2 layer is %s, but the composer serves layer %s", ErrPolicyMismatch, layer.Digest, c.policies.LayerDigest())
	}
	authority, err := newAuthority(b.Checker, c.facts, c.caller, b.Namespace, b.Lease, c.unmarked)
	if err != nil {
		return gateattest.Ports{}, err
	}
	fence, err := NewFence(b.Fence)
	if err != nil {
		return gateattest.Ports{}, err
	}
	ports := gateattest.Ports{
		Principals: c.principals, Presence: c.presence, Authority: authority, Fence: fence,
		Instances: c.instances, Policies: c.policies, GateNode: gateattest.RecordGateNode{SortKey: b.Ontology.ReadySortKey},
		Storage: c.storage, Clock: c.clock,
	}
	if err := ports.Validate(); err != nil {
		return gateattest.Ports{}, err
	}
	return ports, nil
}

// Extension returns a new, unbound gate.attest host extension wired with
// this composer's adapters: authzrpc.NewAttestExtension(c.Ports). Each value
// binds exactly one host; the extension calls Ports from BindHost and
// builds the writer on the host's store and lease.
func (c *Composer) Extension() (*authzrpc.AttestExtension, error) {
	if err := c.ready(); err != nil {
		return nil, err
	}
	return authzrpc.NewAttestExtension(c.Ports)
}

// Attestation composes gate.attest on the V1 full host built by
// internal/server/v1compose. It holds the two host values that
// v1compose.AttestParts does not carry. Set
//
//	V1.Attest = v1attestcompose.Attestation{Facts: facts, Caller: caller}.Attest
//
// where facts and caller are the very values of Config.Host.Facts and
// Config.Host.Caller (nil: the checker's default).
type Attestation struct {
	// Facts is the host's authority facts source (Config.Host.Facts).
	Facts authzrpc.FactsSource
	// Caller is the host's caller source (Config.Host.Caller).
	Caller authzrpc.CallerSource
}

// Attest has exactly the type of v1compose.V1.Attest.
var _ v1compose.Attestation = Attestation{}.Attest

// Attest builds a new composer for one build of a V1 host and returns the
// gate.attest extension and the obligation hook. v1compose.New calls it
// once per build, after the step-up extension exists and before the owner
// composes the host; Host.Reopen calls it again on the reopened store. Each
// call builds new adapters, a new plan table and a new extension, and
// nothing is kept between calls, so it is safe to call more than once.
//
// The composer uses parts.Store, the registry and presence seam of
// parts.StepUp, parts.Now (nil: time.Now) as its one clock, and the
// digest-pinned V1 edition-2 document, compiled here and verified against
// the reviewed policy pins. When the extension binds, Ports checks that the
// host installed the same layer and has the owner's fence.
//
// v1compose binds the returned extension after the V1 ordinary extension
// and before the caller's extensions, and installs the returned hook as
// authzrpc.V1OrdinaryExtension.Obligations. The hook does not need late
// binding: it is backed by the decision consumer, which needs only the
// store, the registry and the clock. parts.Gate is not used: the gate.attest
// writer commits through HostBinding.Fence, which Ports receives.
func (a Attestation) Attest(ctx context.Context, parts v1compose.AttestParts) ([]authzrpc.HostExtension, gatestate.ObligationHook, error) {
	if parts.StepUp == nil {
		return nil, nil, errors.New("v1attestcompose: the attestation parts need the step-up extension")
	}
	clock := parts.Now
	if clock == nil {
		clock = time.Now
	}
	document := edition2.V1ExtensionDocument()
	layer, err := edition2.Compile(document)
	if err != nil {
		return nil, nil, fmt.Errorf("v1attestcompose: compile the V1 extension document: %w", err)
	}
	composer, err := New(ctx, Config{
		Store: parts.Store, Lookup: parts.StepUp.Lookup(), Seam: parts.StepUp.Seam(),
		Policies: PolicySource{Layer: layer, Document: document, Pins: V1PolicyPins()},
		Facts:    a.Facts, Caller: a.Caller, Clock: clock,
	})
	if err != nil {
		return nil, nil, err
	}
	extension, err := composer.Extension()
	if err != nil {
		return nil, nil, err
	}
	return []authzrpc.HostExtension{extension}, composer.ObligationHook(), nil
}

// sameStore reports whether a and b are the same store value. Values of a
// type that cannot be compared are never the same store.
func sameStore(a, b driver.Store) bool {
	if nilDependency(a) || nilDependency(b) {
		return false
	}
	typ := reflect.TypeOf(a)
	return typ == reflect.TypeOf(b) && typ.Comparable() && a == b
}

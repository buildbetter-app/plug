package v1compose

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Config is trusted composition-root state for one V1 owner host. With V1
// set it is the full V1 host of profile I or L; without it, the presence and
// fence composition alone. Every field is chosen by trusted composition code;
// RPC callers select none of it.
type Config struct {
	// Host is the fixed CP7 composition: Store, Lease, Facts, Namespace,
	// DefaultProject, Hierarchy and any further extensions (appended after
	// the step-up, V1 ordinary and attestation extensions). Host.Store and
	// Host.Lease stay owned by the caller. Host.Provider and Host.Fence must
	// be unset: the builder composes the binding-aware provider, and the
	// owner creates the fence. With V1 set, Host.Ontology, Host.Audit,
	// Host.HistoricalOntology and Host.LifecyclePolicy must be unset too: the
	// builder installs the V1 layer and the profile's policy.
	Host authzrpc.Config
	// V1 selects the full V1 host (profiles I and L): the V1 edition-2
	// layer over the protected ontology source, the V1 ordinary extension
	// with its explicit permits and obligation hook, the optional
	// attestation composer and, for profile L, the lifecycle policy.
	V1 *V1
	// Installation names the installation served by the owner, the
	// protected principal registry and the presence service.
	Installation string
	// Owner and Lineage are the owner binding (Lineage defaults to the
	// store's StoreID at Start).
	Owner   string
	Lineage string
	// Floor is the external term and floor registry client and Verifier its
	// operator-pinned result verifier.
	Floor    authorityfloor.API
	Verifier authorityfloor.Verifier
	// Issuers are the credential issuers admitted by the binding-aware
	// provider, tried in order.
	Issuers []*principalauthn.Issuer
	// RelyingParty, Operators, Methods and HumanTypes configure the step-up
	// presence service.
	RelyingParty presence.RelyingParty
	Operators    presence.OperatorTrust
	Methods      []string
	HumanTypes   []string
	// Now is the host clock and Random the entropy source; nil selects
	// time.Now and crypto/rand.
	Now    func() time.Time
	Random io.Reader
	// Fence bounds the owner's publication fence (zero values select the K2
	// defaults), Tracer receives fence, store and floor evidence events, and
	// Hooks are the owner's trusted evidence callbacks.
	Fence        publication.Config
	Tracer       publication.Tracer
	Hooks        owner.Hooks
	FloorTimeout time.Duration
	DrainTimeout time.Duration
	// IssuerStops verify trusted issuer stop notices (fixture-only in V1).
	// Each issuer is scoped to the credential issuer namespaces it may stop.
	IssuerStops map[string]owner.IssuerConfig
}

// Host is one composed V1 owner host: the fixed CP7 checker and guarded
// service, the presence step-up extension with its principal registry,
// issuers and binding-aware provider, and the fence owner with its term,
// release fence, identity.stop, stop provider and watch transport.
//
// Dispatch is refused with lease_not_held until Start opens the term. Every
// protected principal and presence commit takes the fence's exclusive side
// through CommitGate, and is refused (ErrNotServing) before Start and after
// Close.
type Host struct {
	config   Config
	owner    *owner.Owner
	registry *principal.Registry
	provider *principalauthn.Provider
	presence *presence.Service
	stepup   *stepup.Extension
	slot     *fenceSlot
	layer    *V1Layer
	serving  *served
}

// New composes one host on config.Host.Store and config.Host.Lease. It
// refuses a covered store (stepup.ErrCoveredStore) before constructing any
// component, so no principal, presence or owner journal checkpoint can be
// written there. Host.Start opens the term; protected registry writes and
// enrollment must follow Start.
func New(ctx context.Context, config Config) (*Host, error) {
	if ctx == nil {
		return nil, errors.New("v1compose: a context is required")
	}
	if config.Host.Store == nil || config.Host.Lease == nil {
		return nil, errors.New("v1compose: store and lease are required")
	}
	if config.Host.Provider != nil {
		return nil, errors.New("v1compose: Host.Provider must be unset; the builder composes the binding-aware provider")
	}
	if config.Host.Fence != nil {
		return nil, errors.New("v1compose: Host.Fence must be unset; the owner creates the fence")
	}
	if config.Installation == "" || config.Owner == "" {
		return nil, errors.New("v1compose: installation and owner are required")
	}
	if len(config.Issuers) == 0 {
		return nil, errors.New("v1compose: at least one credential issuer is required")
	}
	// The owner's watch binds its session in the owner's request context; a
	// session bridge inside the transport would replace it, so an owner host
	// must not set one (fence handoff). A custom caller source needs its own
	// read-policy generation, or the owner's watch cannot bind.
	if config.Host.HTTP.SessionBridge != nil {
		return nil, errors.New("v1compose: an owner host must not set Host.HTTP.SessionBridge")
	}
	if config.Host.Caller != nil && config.Host.ReadPolicyGeneration == nil {
		return nil, errors.New("v1compose: Host.Caller needs Host.ReadPolicyGeneration for the owner's watch")
	}
	// Covered-store ordering: refuse before any component exists, so no
	// registry write, enrollment or owner journal publication can reach a
	// store whose checkpoint inventory would break.
	if err := stepup.RefuseCoveredStore(ctx, config.Host.Store); err != nil {
		return nil, err
	}
	var layer *V1Layer
	var namespace authz.Namespace
	if config.V1 != nil {
		compiled, bound, err := prepareV1(ctx, config)
		if err != nil {
			return nil, err
		}
		layer, namespace = &compiled, bound
	}
	slot := &fenceSlot{}
	registry, err := principal.NewRegistry(principal.RegistryConfig{
		Installation: config.Installation, Store: config.Host.Store, Lease: config.Host.Lease,
		Now: config.Now, Gate: slot.gate(MethodRegistryCommit),
	})
	if err != nil {
		return nil, err
	}
	provider, err := principalauthn.NewProvider(principalauthn.ProviderConfig{
		Issuers: config.Issuers, Resolver: registry.AdmissionResolver(), Now: config.Now,
	})
	if err != nil {
		return nil, err
	}
	// The owner wraps this provider with its stop guards through
	// authn.Guard (owner.NewStopProvider), which keeps
	// authn.CredentialProvider; the builder must not wrap it again.
	var _ authn.CredentialProvider = provider
	service, err := presence.NewService(presence.ServiceConfig{
		Installation: config.Installation, Store: config.Host.Store, Lease: config.Host.Lease,
		RelyingParty: config.RelyingParty, Operators: config.Operators, Registry: registry,
		Methods: config.Methods, HumanTypes: config.HumanTypes, Now: config.Now, Random: config.Random,
		Gate: slot.gate(MethodPresenceCommit),
	})
	if err != nil {
		return nil, err
	}
	ext, err := stepup.New(stepup.Config{Service: service, Registry: registry})
	if err != nil {
		return nil, err
	}
	host := config.Host
	host.Provider = provider
	// The fence binder runs before the step-up extension so the protected
	// commit gate is bound to exactly this host's fence before any route
	// exists. The V1 ordinary extension follows presence (it installs the
	// permits on the typed chain), then attestation, then the caller's own
	// extensions.
	extensions := []authzrpc.HostExtension{slot, ext}
	if config.V1 != nil {
		v1, err := bindV1(ctx, config, &host, *layer, AttestParts{
			StepUp: ext, Registry: registry, Store: config.Host.Store, Lease: config.Host.Lease,
			Installation: config.Installation, Namespace: namespace, Gate: slot.gate, Now: config.Now,
		})
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, v1...)
	}
	host.Extensions = append(extensions, config.Host.Extensions...)
	o, err := owner.New(ctx, owner.Config{
		Host: host, Registry: config.Floor, Verifier: config.Verifier,
		Binding: owner.Binding{Installation: config.Installation, Lineage: config.Lineage, Owner: config.Owner},
		Fence:   config.Fence, Tracer: config.Tracer, FloorTimeout: config.FloorTimeout, DrainTimeout: config.DrainTimeout,
		Issuers: config.IssuerStops, Hooks: config.Hooks, Clock: config.Now,
	})
	if err != nil {
		return nil, err
	}
	if bound := slot.get(); bound == nil || bound != o.Fence() {
		return nil, errors.New("v1compose: the protected commit gate is not bound to the owner's fence")
	}
	return &Host{config: config, owner: o, registry: registry, provider: provider, presence: service, stepup: ext, slot: slot, layer: layer}, nil
}

// prepareV1 validates the V1 configuration, compiles the digest-pinned layer,
// verifies the protected records it depends on and returns the namespace the
// CP7 checker will bind (boundNamespace). It reads only.
func prepareV1(ctx context.Context, config Config) (V1Layer, authz.Namespace, error) {
	v1 := config.V1
	switch v1.Profile {
	case ProfileI:
		if v1.LifecyclePolicy != (model.Ref{}) {
			return V1Layer{}, authz.Namespace{}, errors.New("v1compose: profile I has no lifecycle policy")
		}
	case ProfileL:
		if v1.LifecyclePolicy == (model.Ref{}) {
			return V1Layer{}, authz.Namespace{}, errors.New("v1compose: profile L requires the User-close lifecycle policy")
		}
	default:
		return V1Layer{}, authz.Namespace{}, fmt.Errorf("v1compose: profile %q is not an owner host profile", v1.Profile)
	}
	if config.Host.Ontology != nil || config.Host.Audit != nil || config.Host.HistoricalOntology != nil || config.Host.LifecyclePolicy != nil {
		return V1Layer{}, authz.Namespace{}, errors.New("v1compose: Host.Ontology, Audit, HistoricalOntology and LifecyclePolicy must be unset with V1; the builder installs the V1 layer")
	}
	layer, err := CompileV1Layer()
	if err != nil {
		return V1Layer{}, authz.Namespace{}, err
	}
	if err := verifyOntologySource(ctx, config.Host.Store, v1.OntologyRef, layer); err != nil {
		return V1Layer{}, authz.Namespace{}, err
	}
	namespace, err := boundNamespace(ctx, config.Host.Store, config.Host.Namespace)
	if err != nil {
		return V1Layer{}, authz.Namespace{}, err
	}
	if v1.Profile == ProfileL {
		if err := verifyLifecyclePolicy(ctx, config.Host.Store, v1.LifecyclePolicy, namespace); err != nil {
			return V1Layer{}, authz.Namespace{}, err
		}
	}
	return layer, namespace, nil
}

// bindV1 installs the V1 layer on host (a fresh service ontology every build,
// because a lifecycle policy binds an observer into it), the profile's
// policy, and returns the V1 ordinary extension followed by the attestation
// extensions.
func bindV1(ctx context.Context, config Config, host *authzrpc.Config, layer V1Layer, parts AttestParts) ([]authzrpc.HostExtension, error) {
	v1 := config.V1
	host.Ontology = service.NewOntology(layer.Snapshot.Effective)
	host.Audit = service.NewTrackedOntologyAudit(service.StaticOntologySource(v1.OntologyRef))
	if v1.Profile == ProfileL {
		host.LifecyclePolicy = &authzrpc.LifecyclePolicyConfig{Ref: v1.LifecyclePolicy}
	}
	var attest []authzrpc.HostExtension
	var hook gatestate.ObligationHook
	if v1.Attest != nil {
		extensions, obligations, err := v1.Attest(ctx, parts)
		if err != nil {
			return nil, fmt.Errorf("v1compose: attestation composition: %w", err)
		}
		attest, hook = extensions, obligations
	}
	ordinary := &authzrpc.V1OrdinaryExtension{Permits: append([]authzpermits.Tuple(nil), v1.Permits...), Obligations: hook}
	return append([]authzrpc.HostExtension{ordinary}, attest...), nil
}

// Config returns the composition used, so a harness can rebuild the host on
// a reopened store (a cold reopen) with only Host.Store and Host.Lease
// replaced. Caller-supplied Host.Extensions are reused as given: an
// extension that binds to exactly one host (an owner.Watch, or any extension
// that keeps host state) must be replaced before the rebuild. The V1
// ordinary extension, the V1 ontology and the attestation composition are
// rebuilt by New every time.
func (h *Host) Config() Config { return h.config }

// Reopen composes the same configuration on a reopened store and lease (a
// cold reopen). The previous host must already be closed (Close) and its
// listener shut down; the store's protected records, the floor registry and
// the issuers carry over.
func (h *Host) Reopen(ctx context.Context, store driver.Store, lease driver.ActiveLease) (*Host, error) {
	if h.owner.Fence().Status().Phase != publication.PhaseClosed {
		return nil, errors.New("v1compose: close the previous term before a cold reopen")
	}
	config := h.config
	config.Host.Store, config.Host.Lease = store, lease
	return New(ctx, config)
}

// Profile reports the V1 profile, or "" for the presence and fence
// composition alone.
func (h *Host) Profile() Profile {
	if h.config.V1 == nil {
		return ""
	}
	return h.config.V1.Profile
}

// Layer returns the compiled V1 layer, or nil without V1.
func (h *Host) Layer() *V1Layer { return h.layer }

// Store and Lease return the host's store and lease (caller-owned).
func (h *Host) Store() driver.Store       { return h.config.Host.Store }
func (h *Host) Lease() driver.ActiveLease { return h.config.Host.Lease }

// Issuers returns the credential issuers the provider admits.
func (h *Host) Issuers() []*principalauthn.Issuer {
	return append([]*principalauthn.Issuer(nil), h.config.Issuers...)
}

// Serve listens on a loopback port and serves the owner's HTTP server (its
// public handler with bounded timeouts and connection binding). It returns
// the base URL; the JSON-RPC route is BaseURL()+httpjson.Path and the watch
// route WatchURL().
func (h *Host) Serve() (string, error) {
	if h.serving != nil {
		return "", errors.New("v1compose: the host is already served")
	}
	serving, err := serve(h.HTTPServer())
	if err != nil {
		return "", err
	}
	h.serving = serving
	return serving.url, nil
}

// BaseURL is the served loopback base URL ("" before Serve).
func (h *Host) BaseURL() string {
	if h.serving == nil {
		return ""
	}
	return h.serving.url
}

// WatchURL is the owner's watch stream endpoint ("" before Serve).
func (h *Host) WatchURL() string {
	if h.serving == nil {
		return ""
	}
	return h.serving.url + owner.WatchPath
}

// Shutdown stops the served listener (Close closes the term). It waits for
// in-flight requests and open watch streams until ctx ends, then closes every
// remaining connection; close the term first, or pass a bounded ctx, when
// streams may be open.
func (h *Host) Shutdown(ctx context.Context) error {
	if h.serving == nil {
		return nil
	}
	err := h.serving.shutdown(ctx)
	h.serving = nil
	return err
}

// Start opens the owner term (external term open, journal entry, fence open
// with the durable stops). The caller renews the lease.
func (h *Host) Start(ctx context.Context) (authorityfloor.TermReceipt, error) {
	return h.owner.Start(ctx)
}

// Close closes the term cleanly (drain, floor reconciliation, term close,
// journal close, fence close). The store, lease and listeners stay with the
// caller.
func (h *Host) Close(ctx context.Context) (authorityfloor.TermReceipt, error) {
	return h.owner.Close(ctx)
}

// Recover clears an admission latch after the owner verified its durable
// journal against the external floor.
func (h *Host) Recover(ctx context.Context) error { return h.owner.Recover(ctx) }

// Owner returns the fence owner.
func (h *Host) Owner() *owner.Owner { return h.owner }

// Fence returns the owner's publication fence.
func (h *Host) Fence() *publication.Fence { return h.owner.Fence() }

// Registry returns the protected principal registry (trusted offline host
// operations).
func (h *Host) Registry() *principal.Registry { return h.registry }

// Presence returns the presence service (trusted offline enrollment and the
// consumption seam).
func (h *Host) Presence() *presence.Service { return h.presence }

// StepUp returns the step-up extension; its Seam and Lookup serve protected
// writers bound on the same host.
func (h *Host) StepUp() *stepup.Extension { return h.stepup }

// Provider returns the binding-aware admission provider before the owner's
// stop guards wrap it.
func (h *Host) Provider() *principalauthn.Provider { return h.provider }

// Handler is the public owner route set (JSON-RPC, health, stop status and
// watch). Serving the composition's own handler instead would bypass the
// fence, the stop keys and the commit check.
func (h *Host) Handler() http.Handler { return h.owner.Handler() }

// TrustedHandler is the trusted owner route set (issuer stop notices).
func (h *Host) TrustedHandler() http.Handler { return h.owner.TrustedHandler() }

// HTTPServer returns an http.Server with the owner's handler, bounded
// timeouts and connection binding.
func (h *Host) HTTPServer() *http.Server { return h.owner.HTTPServer() }

// fenceSlot binds the protected commit gate to the fence of the host being
// built. authzrpc passes the owner's fence to extensions through
// HostBinding.Fence; the slot runs before the step-up extension and refuses
// an unfenced host, so presence never runs without the owner's fence.
type fenceSlot struct {
	mu    sync.Mutex
	fence *publication.Fence
}

var _ authzrpc.HostExtension = (*fenceSlot)(nil)

// BindHost implements authzrpc.HostExtension.
func (s *fenceSlot) BindHost(_ context.Context, binding *authzrpc.HostBinding) error {
	if binding == nil || binding.Fence == nil {
		return errors.New("v1compose: presence requires a fenced owner host")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fence != nil {
		return errors.New("v1compose: the protected commit gate is already bound to a host")
	}
	s.fence = binding.Fence
	return nil
}

func (s *fenceSlot) get() *publication.Fence {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fence
}

// gate returns the protected commit gate for method. It refuses with
// ErrNoFence until the slot is bound, so no protected write can publish
// outside the fence.
func (s *fenceSlot) gate(method string) principal.CommitGate {
	return func(ctx context.Context) (context.Context, func(error), error) {
		fence := s.get()
		if fence == nil {
			return nil, nil, ErrNoFence
		}
		gate, err := CommitGate(fence, method)
		if err != nil {
			return nil, nil, fmt.Errorf("v1compose: %w", err)
		}
		return gate(ctx)
	}
}

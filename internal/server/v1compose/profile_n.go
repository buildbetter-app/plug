package v1compose

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ErrReadOnlyRegistry refuses a principal registry write on profile N: it has
// no owner fence, so protected registry state is written only on an owner
// host (profile I or L) of the same store.
var ErrReadOnlyRegistry = errors.New("v1compose: profile N has no owner fence; protected registry writes are refused")

// NConfig is trusted composition-root state for one profile N host.
type NConfig struct {
	// Store and Lease are the caller's store and lease. NewProfileN refuses
	// a store whose owner journal records a term that was not closed.
	Store driver.Store
	Lease driver.ActiveLease
	// Installation names the protected principal registry to resolve
	// credentials from.
	Installation string
	// OntologyRef names the protected ontology source; it must hold exactly
	// V1OntologySource.
	OntologyRef model.Ref
	// Issuers are the credential issuers admitted by the binding-aware
	// provider. Credentials are issued on an owner host of the same store.
	Issuers []*principalauthn.Issuer
	// DefaultProject is the default project of the RPC server.
	DefaultProject string
	// Now is the admission clock; nil selects time.Now.
	Now func() time.Time
}

// NHost is one profile N host: the stock no-authorizer ordinary binding
// (pipeline.Writer with no authorizer, service.Service bound by
// rpc.BindService, rpc.New in authenticated mode) with the V1 catalog,
// edition-2 layer and ontology audit, and the binding-aware provider over the
// store's protected principal registry, read only, guarded by the owner's
// durable keyed stops (owner.StopGuards over the stops recorded in the owner
// journal), so a credential stopped on an owner host stays refused. There is
// no authorizer, no V1 extension, no presence route, no owner term and no
// fence: every refusal comes from the Writer's own protection, which holds
// under any authorizer because authorization only narrows. As with any
// authn-only composition, admission refuses scoped principals (agents); users
// and services remain.
type NHost struct {
	config   NConfig
	layer    V1Layer
	handler  http.Handler
	registry *principal.Registry
	provider *principalauthn.Provider
	serving  *served
	stops    int
}

// NewProfileN composes profile N on config.Store and config.Lease. It
// refuses a covered store, a protected ontology source that is not the V1
// catalog, and a store whose owner journal records an open term (or cannot be
// read), before constructing anything.
func NewProfileN(ctx context.Context, config NConfig) (*NHost, error) {
	if ctx == nil {
		return nil, errors.New("v1compose: a context is required")
	}
	if config.Store == nil || config.Lease == nil || config.Installation == "" || len(config.Issuers) == 0 {
		return nil, errors.New("v1compose: profile N needs a store, lease, installation and at least one issuer")
	}
	if err := stepup.RefuseCoveredStore(ctx, config.Store); err != nil {
		return nil, err
	}
	layer, err := CompileV1Layer()
	if err != nil {
		return nil, err
	}
	if err := verifyOntologySource(ctx, config.Store, config.OntologyRef, layer); err != nil {
		return nil, err
	}
	stops, err := loadOwnerState(ctx, config.Store, config.Installation)
	if err != nil {
		return nil, err
	}
	installed := service.NewOntology(layer.Snapshot.Effective)
	writer := pipeline.New(config.Store, config.Lease,
		pipeline.WithOntology(installed),
		pipeline.WithOntologyAudit(service.NewTrackedOntologyAudit(service.StaticOntologySource(config.OntologyRef))),
	)
	domain := service.New(config.Store, config.Lease, writer, service.WithOntology(installed))
	routes, err := rpc.NewRegistry()
	if err != nil {
		return nil, err
	}
	if err := rpc.BindService(routes, domain); err != nil {
		return nil, err
	}
	meta, err := config.Store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	server, err := rpc.New(routes, rpc.Config{Incarnation: meta.Incarnation, OntologyRevision: model.Natural64(1), DefaultProject: config.DefaultProject, AuthMode: "authenticated"})
	if err != nil {
		return nil, err
	}
	registry, err := principal.NewRegistry(principal.RegistryConfig{
		Installation: config.Installation, Store: config.Store, Lease: config.Lease, Now: config.Now, Gate: refuseRegistryWrites,
	})
	if err != nil {
		return nil, err
	}
	provider, err := principalauthn.NewProvider(principalauthn.ProviderConfig{Issuers: config.Issuers, Resolver: registry.AdmissionResolver(), Now: config.Now})
	if err != nil {
		return nil, err
	}
	guards, err := owner.StopGuards(stops, nil)
	if err != nil {
		return nil, err
	}
	admission, err := authn.New(authn.Config{Provider: authn.Guard(provider, guards)})
	if err != nil {
		return nil, err
	}
	handler, err := httpjson.New(server, admission, httpjson.Config{})
	if err != nil {
		return nil, err
	}
	return &NHost{config: config, layer: layer, handler: handler, registry: registry, provider: provider, stops: len(stops)}, nil
}

// Stops reports how many durable keyed stops profile N enforces.
func (n *NHost) Stops() int { return n.stops }

// refuseRegistryWrites is profile N's commit gate: protected registry writes
// are refused before any commit.
func refuseRegistryWrites(context.Context) (context.Context, func(error), error) {
	return nil, nil, ErrReadOnlyRegistry
}

// Profile reports ProfileN.
func (n *NHost) Profile() Profile { return ProfileN }

// Handler is the host's HTTP JSON handler.
func (n *NHost) Handler() http.Handler { return n.handler }

// Registry returns the read-only protected principal registry.
func (n *NHost) Registry() *principal.Registry { return n.registry }

// Layer returns the compiled V1 layer.
func (n *NHost) Layer() V1Layer { return n.layer }

// Store and Lease return the host's store and lease (caller-owned).
func (n *NHost) Store() driver.Store       { return n.config.Store }
func (n *NHost) Lease() driver.ActiveLease { return n.config.Lease }

// Serve listens on a loopback port and serves the handler; it returns the
// base URL (the JSON-RPC route is BaseURL()+httpjson.Path).
func (n *NHost) Serve() (string, error) {
	if n.serving != nil {
		return "", errors.New("v1compose: the host is already served")
	}
	serving, err := serve(&http.Server{Handler: n.handler, ReadHeaderTimeout: 10 * time.Second})
	if err != nil {
		return "", err
	}
	n.serving = serving
	return serving.url, nil
}

// BaseURL is the served loopback base URL ("" before Serve).
func (n *NHost) BaseURL() string {
	if n.serving == nil {
		return ""
	}
	return n.serving.url
}

// Shutdown stops the served listener. It waits for in-flight requests until
// ctx ends, then closes every remaining connection.
func (n *NHost) Shutdown(ctx context.Context) error {
	if n.serving == nil {
		return nil
	}
	err := n.serving.shutdown(ctx)
	n.serving = nil
	return err
}

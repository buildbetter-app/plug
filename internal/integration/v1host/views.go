package v1host

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/core/viewops"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/viewrpc"
)

// ViewMethods are the catalog methods the views extension binds, in
// registration order.
func ViewMethods() []string { return []string{"view.run", "view.explain"} }

// minViewCursorKey is viewrpc's minimum cursor signing key length.
const minViewCursorKey = 32

// ViewsConfig configures one views extension. CursorKey is required: pass
// the host cursor key (BindContext.CursorKey), so view cursors survive a
// Reopen like the bead.ready cursors signed with the same key. The other
// fields are optional.
type ViewsConfig struct {
	// CursorKey signs view.run cursors; at least 32 bytes.
	CursorKey []byte
	// OntologySource, when set, validates view rows against the protected
	// ontology source on the pinned content reader. Nil keeps the V0 CP7
	// composition: rows are read with the historical field contract.
	OntologySource service.OntologySourceLocator
	// Views resolves saved definitions for view.run viewId and
	// view.explain. Nil leaves saved views unconfigured: such requests are
	// refused not_found.
	Views viewops.ViewReader
}

// ViewsExtension binds the read-only view methods view.run and
// view.explain on the fixed composition, the V0 CP7 Q6 grouped-count
// operation. Reads go through viewops over the composition's store and
// lease with the composition's own read authority: AuthorizeRead is the
// guarded service's bead.get (GuardedService.Get), AuthorizeReadBatch is
// GuardedService.AuthorizeReadBatch (the count and type-summary path), and
// parent references are projected through the fixed checker
// (viewrpc.NewParentProjectionConfig). There is no permit-all path: a view
// row is visible only if bead.get would return it to the same principal.
//
// An instance is single-use: its first BindHost registers both methods
// into the composition's registry through viewrpc.BindWithConfig, and every
// later BindHost on the same instance is refused, because the view service
// it built is bound to that composition's store and lease.
// HostConfig.Extensions returns fresh instances on every bind, and
// HostConfig.MountViews creates one per bind. A registry that already binds
// view.run or view.explain refuses the methods (viewrpc reports the
// duplicate handler) without registering either.
type ViewsExtension struct {
	config ViewsConfig

	mu      sync.Mutex
	used    bool
	service *viewops.Service
}

var _ authzrpc.HostExtension = (*ViewsExtension)(nil)

// NewViewsExtension returns an unbound views extension signing view
// cursors with cursorKey (the host cursor key).
func NewViewsExtension(cursorKey []byte) *ViewsExtension {
	return NewViewsExtensionWith(ViewsConfig{CursorKey: cursorKey})
}

// NewViewsExtensionWith returns an unbound views extension with config.
// The cursor key is copied; it is checked when the extension binds.
func NewViewsExtensionWith(config ViewsConfig) *ViewsExtension {
	config.CursorKey = append([]byte(nil), config.CursorKey...)
	return &ViewsExtension{config: config}
}

// BindHost builds the view service on the composition and registers
// view.run and view.explain. See ViewsExtension.
func (v *ViewsExtension) BindHost(_ context.Context, b *authzrpc.HostBinding) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.used {
		return errors.New("v1host: this views extension was already bound once; bind a fresh instance on every composition")
	}
	v.used = true
	if b == nil || nilValue(b.Store) || nilValue(b.Lease) || b.Service == nil || b.Checker == nil || b.Registry == nil {
		return errors.New("v1host: the views extension needs the composition's store, lease, guarded service, checker and registry")
	}
	if len(v.config.CursorKey) < minViewCursorKey {
		return fmt.Errorf("v1host: the views extension needs a cursor key of at least %d bytes; pass the host cursor key", minViewCursorKey)
	}
	parents, err := viewrpc.NewParentProjectionConfig(b.Checker)
	if err != nil {
		return fmt.Errorf("v1host: views parent projection: %w", err)
	}
	guarded := b.Service
	views, err := viewops.New(b.Store, b.Lease, viewops.Config{
		OntologyRevision: model.Natural64(1),
		// The ordinary read seam: the candidate is visible exactly when the
		// guarded bead.get admits the principal (forbidden or not_found
		// hides it; any other error fails the view closed).
		AuthorizeRead: func(ctx context.Context, by model.PrincipalRef, resource model.ResourceRef, _ string) error {
			_, err := guarded.Get(ctx, by, service.GetRequest{ID: resource.Ref})
			return err
		},
		AuthorizeReadBatch: guarded.AuthorizeReadBatch,
		ParentProjection:   parents,
		OntologySource:     v.config.OntologySource,
		Views:              v.config.Views,
	})
	if err != nil {
		return fmt.Errorf("v1host: create the view service: %w", err)
	}
	if err := viewrpc.BindWithConfig(b.Registry, views, viewrpc.Config{CursorKey: v.config.CursorKey}); err != nil {
		return fmt.Errorf("v1host: bind %v: %w", ViewMethods(), err)
	}
	v.service = views
	return nil
}

// Bound reports whether the extension bound successfully. The view
// service itself is not exposed: cells read views only through the public
// route.
func (v *ViewsExtension) Bound() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.service != nil
}

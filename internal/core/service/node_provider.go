package service

import (
	"context"
	"errors"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

type nodeReferenceCaller struct {
	project, agent string
	mu             sync.Mutex
	provider       *workflowplugin.Provider
	head           driver.CoreSnapshotExpectation
	lookup         workflowplugin.ActiveItemLookup
}
type nodeReferenceCallerKey struct{}

// WithNodeReferenceCaller starts a single RPC's provider observation and
// supplies the effective project and anonymous agent label to its owner check.
// It conveys no principal and must not be retained across requests.
func WithNodeReferenceCaller(ctx context.Context, project, agent string) context.Context {
	return context.WithValue(ctx, nodeReferenceCallerKey{}, &nodeReferenceCaller{project: project, agent: agent})
}

// MarkedNodeRequest reports whether RPC selected the migrated catalog.
func MarkedNodeRequest(ctx context.Context) bool {
	_, marked := ctx.Value(nodeReferenceCallerKey{}).(*nodeReferenceCaller)
	return marked
}

func (c *nodeReferenceCaller) providerLookup(ctx context.Context, p *workflowplugin.Provider, head driver.CoreSnapshotExpectation) (workflowplugin.ActiveItemLookup, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lookup != nil {
		if c.provider != p || c.head != head {
			return nil, driver.ErrCheckpointConflict
		}
		return c.lookup, nil
	}
	lookup, err := p.ReadActiveItemLookupAt(ctx, head)
	if err != nil {
		return nil, err
	}
	c.provider, c.head, c.lookup = p, head, lookup
	return lookup, nil
}

func (s *Service) resolveProviderNode(ctx context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref, historical bool) error {
	provider := s.workflowProvider()
	if provider == nil {
		return failure("not_found", "node was not found")
	}
	caller, _ := ctx.Value(nodeReferenceCallerKey{}).(*nodeReferenceCaller)
	if caller == nil {
		caller = new(nodeReferenceCaller)
	}
	project := caller.project
	if scope := model.ScopeFromContext(ctx); project == "" && scope != nil {
		var err error
		project, err = s.ScopeWorkflowProject(ctx, by, *scope)
		if err != nil {
			return err
		}
		if project == "" {
			project = scope.ID
		}
	}
	view := current.Snapshot()
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return mapped(err)
	}
	if view.At == nil || !view.Branch.IsZero() || meta.Incarnation != view.Incarnation || *view.At != meta.Head {
		return failure("write_conflict", "workflow node snapshot binding changed")
	}
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: view.Incarnation, Head: *view.At}
	lookup, err := caller.providerLookup(ctx, provider, head)
	if errors.Is(err, driver.ErrUnsupported) {
		return failure(model.CodeUnsupported, "the workflow provider has no joint snapshot reader")
	}
	if errors.Is(err, driver.ErrCheckpointConflict) {
		return failure("write_conflict", "workflow node snapshot binding changed")
	}
	if err != nil {
		return mapped(err)
	}
	if err := lookup(ctx, by, ref, workflowMeta(by, "bead.get", project, caller.agent)); err != nil {
		return mapped(err)
	}
	if historical {
		return failure(model.CodeUnsupported, "workflow items have no historical node reference view")
	}
	return s.admit(ctx, by)
}

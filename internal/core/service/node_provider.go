package service

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type nodeReferenceCaller struct{ project, agent string }
type nodeReferenceCallerKey struct{}

// WithNodeReferenceCaller carries the RPC's effective project and anonymous
// agent label to the provider's existing owner check. It conveys no principal.
func WithNodeReferenceCaller(ctx context.Context, project, agent string) context.Context {
	return context.WithValue(ctx, nodeReferenceCallerKey{}, nodeReferenceCaller{project, agent})
}

func (s *Service) resolveProviderNode(ctx context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref, historical bool) error {
	provider := s.workflowProvider()
	if provider == nil {
		return failure("not_found", "node was not found")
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
	caller, _ := ctx.Value(nodeReferenceCallerKey{}).(nodeReferenceCaller)
	err = provider.ResolveActiveItemAt(ctx, by, ref, workflowMeta(by, "bead.get", caller.project, caller.agent), head)
	if errors.Is(err, driver.ErrUnsupported) {
		return failure(model.CodeUnsupported, "the workflow provider has no joint snapshot reader")
	}
	if errors.Is(err, driver.ErrCheckpointConflict) {
		return failure("write_conflict", "workflow node snapshot binding changed")
	}
	if err != nil {
		return mapped(err)
	}
	if historical {
		return failure(model.CodeUnsupported, "workflow items have no historical node reference view")
	}
	return s.admit(ctx, by)
}

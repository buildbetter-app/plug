package authzrpc

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// GateList uses the existing bead read boundary before the selected gate
// limit. Inaccessible gates never consume slots, and read failures propagate.
func (s *GuardedService) GateList(ctx context.Context, by model.PrincipalRef, req service.GateListRequest) (service.BeadPage, error) {
	ctx, err := withScopeAuthority(ctx, req.Scope)
	if err != nil {
		return service.BeadPage{}, err
	}
	delegate, ok := s.delegate.(interface {
		GateListWithFilter(context.Context, model.PrincipalRef, service.GateListRequest, service.GateVisibility) (service.BeadPage, error)
	})
	if !ok {
		return service.BeadPage{}, &model.Error{Data: model.ErrorData{Code: "method_not_found"}}
	}
	reader, snapshot, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return service.BeadPage{}, err
	}
	defer closeReader()
	if scope := model.ScopeFromContext(ctx); scope != nil {
		req.Project, err = s.ResolveScopeOverlay(ctx, by, reader, *scope)
		if err != nil {
			return service.BeadPage{}, err
		}
		if req.Project == "" {
			req.Project = scope.ID
		}
	}
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return service.BeadPage{}, authzError(err)
	}
	authority, err := s.checker.load(ctx, snapshot, caller)
	if err != nil {
		return service.BeadPage{}, authzError(err)
	}
	binding, err := s.checker.readAuthorityBinding(ctx, caller, authority, snapshot)
	if err != nil {
		return service.BeadPage{}, err
	}
	page, err := delegate.GateListWithFilter(ctx, by, req, func(ctx context.Context, _ driver.Reader, bead *service.Bead) (bool, error) {
		ref := model.RefByID(bead.ID, model.Natural64(0))
		if req.Scope != nil && bead.Kind == "workflow.item" {
			// The provider already checked ownership in the pinned image.
			// Policy uses the selected scope and verifies the physical route.
			allowed, err := s.workflowMemberRead(ctx, caller, authority, ref, bead.Project, req.Project, "bead.get")
			if err != nil || !allowed {
				return false, err
			}
			if !s.sourceRuntimeInstalled() {
				allowed, err := s.checker.hierarchyRead(ctx, caller, authority, ref)
				if err != nil || !allowed {
					return false, err
				}
			}
			return true, s.projectRelations(ctx, caller, authority, bead)
		}
		result, err := s.Get(ctx, by, service.GetRequest{ID: ref, Project: req.Project, Agent: req.Agent})
		if err != nil {
			var typed *model.Error
			if errors.As(err, &typed) && typed.Data.Code == "not_found" {
				return false, nil
			}
			return false, err
		}
		bead.Parent = result.Bead.Parent
		bead.ParentHidden = result.Bead.ParentHidden
		bead.Links = result.Bead.Links
		return true, nil
	})
	if err != nil {
		return service.BeadPage{}, err
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return service.BeadPage{}, err
	}
	return page, nil
}

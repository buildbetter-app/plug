package authzrpc

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

var _ service.HistoryReader = (*GuardedService)(nil)

// guardedHistory uses current authority for the owner and every local link
// in the historical image. The domain service owns memory lifetime checks.
func guardedHistory[T any](ctx context.Context, s *GuardedService, by model.PrincipalRef, ref model.Ref, read func(service.HistoryReader, service.HistoryBeadProjection) (T, error)) (T, error) {
	var zero T
	if err := ref.Validate(); err != nil {
		return zero, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "invalid history reference"}}
	}
	current, snapshot, closeReader, err := s.currentAsOf(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer closeReader()
	reader, ok := s.delegate.(service.HistoryReader)
	if !ok {
		return zero, &model.Error{Data: model.ErrorData{Code: "unsupported", Hint: "history reader unavailable"}}
	}
	rows, err := current.Get(ctx, []model.Ref{ref})
	if err != nil {
		return zero, err
	}
	if len(rows) == 1 && rows[0].Kind == "memory" {
		return read(reader, nil)
	}
	// Missing and non-bead rows still traverse the same read decision.
	decision, err := s.checker.BindAuthorization(ctx, snapshot, by, authz.Read, authz.Bead, "bead.get")
	if err != nil {
		return zero, err
	}
	allowed, err := decision.Check(ctx, []model.Ref{ref})
	if err != nil {
		return zero, err
	}
	if !allowed[0] || len(rows) != 1 || rows[0].Kind != "bead" {
		return zero, notFound()
	}
	caller, authority := decision.request.Request().Caller, decision.slice
	binding, err := s.checker.readAuthorityBinding(ctx, caller, authority, snapshot)
	if err != nil {
		return zero, err
	}
	result, err := read(reader, func(body map[string]any) error {
		return s.projectHistoryRelations(ctx, caller, authority, body)
	})
	if err != nil {
		return zero, err
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return zero, err
	}
	return result, nil
}

// projectHistoryRelations edits only the parent and links on this response.
// Opaque external endpoints are outside the local node namespace.
func (s *GuardedService) projectHistoryRelations(ctx context.Context, caller authz.Caller, authority *slice, body map[string]any) error {
	project, _ := body["project"].(string)
	canRead := func(value any) (bool, error) {
		// Stored-image validation has checked that this is a branch-zero ID.
		ref, _ := value.(map[string]any)
		id, _ := ref["id"].(string)
		if id == "" {
			return false, hierarchyUnavailable()
		}
		return s.canReadRelationEndpoint(ctx, caller, authority, model.RefByID(id, model.Natural64(0)), project)
	}
	if parent := body["parent"]; parent != nil {
		allowed, err := canRead(parent)
		if err != nil {
			return err
		}
		if !allowed {
			body["parent"] = map[string]any{"exists": true}
			delete(body, "parentMetadata")
		}
	}
	links, _ := body["links"].([]any)
	visible := links[:0]
	for _, item := range links {
		link, _ := item.(map[string]any)
		if link["targetKind"] != string(model.LinkTargetExternal) {
			allowed, err := canRead(link["to"])
			if err != nil {
				return err
			}
			if !allowed {
				if link["kind"] == "parent-child" {
					body["parent"] = map[string]any{"exists": true}
					delete(body, "parentMetadata")
				}
				continue
			}
		}
		visible = append(visible, item)
	}
	if len(visible) != len(links) {
		if len(visible) == 0 {
			delete(body, "links")
		} else {
			body["links"] = visible
		}
	}
	return nil
}

func (s *GuardedService) HistoryGet(ctx context.Context, by model.PrincipalRef, req service.HistoryVersionRequest) (service.HistoryVersion, error) {
	return guardedHistory(ctx, s, by, req.Ref, func(reader service.HistoryReader, project service.HistoryBeadProjection) (service.HistoryVersion, error) {
		req.ProjectBead = project
		return reader.HistoryGet(ctx, by, req)
	})
}

func (s *GuardedService) HistoryDiff(ctx context.Context, by model.PrincipalRef, req service.HistoryDiffRequest) (service.HistoryDiff, error) {
	return guardedHistory(ctx, s, by, req.Ref, func(reader service.HistoryReader, project service.HistoryBeadProjection) (service.HistoryDiff, error) {
		req.ProjectBead = project
		return reader.HistoryDiff(ctx, by, req)
	})
}

// currentAsOf resolves history content and Get's explicit instant selector.
// The shared current reader remains identical to main for claim-next callers.
func (s *GuardedService) currentAsOf(ctx context.Context, asOf *service.AsOf) (driver.Reader, Snapshot, func(), error) {
	if s == nil || s.checker == nil || s.checker.store == nil || s.lease == nil {
		return nil, nil, func() {}, errors.New("authorization store is unavailable")
	}
	// Authorization and idempotency reads can precede the domain service's
	// lease guard. Fence them before touching storage after lease loss too.
	select {
	case <-s.lease.Lost():
		return nil, nil, func() {}, &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "active storage lease was lost"}}
	default:
	}
	reader, err := service.ReadAsOf(ctx, s.checker.store, asOf)
	if err != nil {
		return nil, nil, func() {}, err
	}
	return reader, reader, func() { _ = reader.Close() }, nil
}

// authorizeNodeReference checks the same immutable target used by bead.get.
// A historical spelling and a retired slug are both disclosed under current
// authority. The binding is checked after the decision, as in history.get.
func (c *Checker) authorizeNodeReference(ctx context.Context, by model.PrincipalRef, r driver.Reader, ref model.Ref) error {
	binding, err := c.ReadAuthorityBinding(ctx, by, r)
	if err != nil {
		return err
	}
	allowed, err := c.readDecision(ctx, r, by, "bead.get", ref)
	if err != nil {
		return err
	}
	if !allowed {
		return notFound()
	}
	return c.ValidateReadAuthorityBinding(ctx, by, binding)
}

func (c *Checker) authorizeWriteNodeReference(ctx context.Context, by model.PrincipalRef, r driver.Reader, ref model.Ref, method string) error {
	binding, err := c.ReadAuthorityBinding(ctx, by, r)
	if err != nil {
		return err
	}
	// The hierarchy Writer maps only its fixed membership rule. The actual
	// proposal still checks its operation, images, parent and project.
	if c.hierarchy && hierarchyMethod(method) {
		hierarchy := *c
		hierarchy.chain = c.hierarchyChain()
		c = &hierarchy
	}
	allowed, err := c.modifyDecision(ctx, r, by, method, ref)
	if err != nil {
		return err
	}
	if !allowed {
		return notFound()
	}
	return c.ValidateReadAuthorityBinding(ctx, by, binding)
}

func (s *GuardedService) NodeReferencesEnabled(ctx context.Context) (bool, error) {
	if delegate, ok := s.delegate.(rpc.NodeReferenceService); ok {
		return delegate.NodeReferencesEnabled(ctx)
	}
	return false, nil
}
func (s *GuardedService) ResolveNodeReference(ctx context.Context, by model.PrincipalRef, ref model.NodeRef, at *service.AsOf) (model.Ref, error) {
	if delegate, ok := s.delegate.(rpc.NodeReferenceService); ok {
		return delegate.ResolveNodeReference(ctx, by, ref, at)
	}
	return model.Ref{}, notFound()
}
func (s *GuardedService) ResolveScalarNodeReference(ctx context.Context, by model.PrincipalRef, name string, at *service.AsOf) (model.Ref, error) {
	if delegate, ok := s.delegate.(rpc.NodeReferenceService); ok {
		return delegate.ResolveScalarNodeReference(ctx, by, name, at)
	}
	return model.Ref{}, notFound()
}

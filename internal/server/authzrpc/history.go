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
func guardedHistory[T any](ctx context.Context, s *GuardedService, by model.PrincipalRef, ref model.Ref, read func(service.HistoryReader, service.HistoryLinkAccess) (T, error)) (T, error) {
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
	prepared, err := authz.PrepareRequest(authz.ListRequest{Caller: authz.Caller{Principal: by}})
	if err != nil {
		return zero, authzError(err)
	}
	principal := prepared.Request().Caller.Principal
	decision, err := s.checker.BindAuthorization(ctx, snapshot, principal, authz.Read, authz.Bead, "bead.get")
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
	result, err := read(reader, func(project string, ref model.Ref) (bool, error) {
		return s.canReadRelationEndpoint(ctx, caller, authority, ref, project)
	})
	if err != nil {
		return zero, err
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, principal, binding); err != nil {
		return zero, err
	}
	return result, nil
}

func (s *GuardedService) HistoryGet(ctx context.Context, by model.PrincipalRef, req service.HistoryVersionRequest) (service.HistoryVersion, error) {
	return guardedHistory(ctx, s, by, req.Ref, func(reader service.HistoryReader, canRead service.HistoryLinkAccess) (service.HistoryVersion, error) {
		req.LinkAccess = canRead
		return reader.HistoryGet(ctx, by, req)
	})
}

func (s *GuardedService) HistoryDiff(ctx context.Context, by model.PrincipalRef, req service.HistoryDiffRequest) (service.HistoryDiff, error) {
	return guardedHistory(ctx, s, by, req.Ref, func(reader service.HistoryReader, canRead service.HistoryLinkAccess) (service.HistoryDiff, error) {
		req.LinkAccess = canRead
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
	if scope := model.ScopeFromContext(ctx); scope != nil && scope.ID == ref.ID && authz.CanonicalRef(ref) == nil {
		_, err := c.resolveScopeOverlay(ctx, by, r, *scope)
		return err
	}
	binding, err := c.ReadAuthorityBinding(ctx, by, r)
	if err != nil {
		return err
	}
	allowed, err := c.nodePointDecision(ctx, by, r, ref)
	if err != nil {
		return err
	}
	if !allowed {
		return notFound()
	}
	return c.ValidateReadAuthorityBinding(ctx, by, binding)
}

func (c *Checker) nodePointDecision(ctx context.Context, by model.PrincipalRef, r driver.Reader, ref model.Ref) (bool, error) {
	project, imported, scoped := service.ScopedWorkflowPoint(ctx, ref)
	if !scoped {
		return c.readDecision(ctx, r, by, "bead.get", ref)
	}
	caller, err := c.callerFor(ctx, by)
	if err != nil {
		return false, authzError(err)
	}
	authority, err := c.load(ctx, r, caller)
	if err != nil {
		return false, hierarchyUnavailable()
	}
	if imported {
		// Core has already verified the exact provider route in this point path.
		return c.sourceAccessBound(ctx, caller, authority, ref, "", project, authz.Read, "bead.get")
	}
	return c.workflowRead(ctx, caller, authority, "bead.get", project)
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
	return s.delegate.NodeReferencesEnabled(ctx)
}

func (s *GuardedService) OwnsNodeReferenceLedger(store driver.Store, lease driver.ActiveLease) bool {
	delegate, ok := s.delegate.(service.NodeReferenceLedger)
	return ok && delegate.OwnsNodeReferenceLedger(store, lease)
}

func (s *GuardedService) NodeReferenceAccessConfigured() bool {
	delegate, ok := s.delegate.(rpc.NodeReferenceService)
	return ok && delegate.NodeReferenceAccessConfigured()
}
func (s *GuardedService) PresenceDeliveryRecheck(ctx context.Context) (bool, error) {
	if delegate, ok := s.delegate.(interface {
		PresenceDeliveryRecheck(context.Context) (bool, error)
	}); ok {
		return delegate.PresenceDeliveryRecheck(ctx)
	}
	return false, &model.Error{Data: model.ErrorData{Code: "authz_unavailable"}}
}

func (s *GuardedService) CheckPresenceProject(ctx context.Context, by model.PrincipalRef, project string, ref model.Ref) (string, error) {
	if delegate, ok := s.delegate.(interface {
		CheckPresenceProject(context.Context, model.PrincipalRef, string, model.Ref) (string, error)
	}); ok {
		return delegate.CheckPresenceProject(ctx, by, project, ref)
	}
	return "", &model.Error{Data: model.ErrorData{Code: "authz_unavailable"}}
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

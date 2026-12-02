package authzrpc

import (
	"context"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
)

// transitionDelegate is the domain capability behind node.transition. The
// guarded composition's delegate is the domain service, which implements it.
type transitionDelegate interface {
	TransitionWithOutcome(context.Context, model.PrincipalRef, service.TransitionRequest, model.WriteMeta) (port.WriteOutcome, error)
	rpc.NodeTransitionService
}

var _ rpc.NodeTransitionService = (*GuardedService)(nil)

// TransitionWithOutcome passes the provisional typed action route through to
// the domain service. Like the other ordinary bead writes it adds no
// read-side decision: the Writer's checker authorizes the transition before,
// after and on replay. A workflow item is never a typed node, and the domain
// refuses its reference before any write, so no provider authority applies.
func (s *GuardedService) TransitionWithOutcome(ctx context.Context, by model.PrincipalRef, req service.TransitionRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	delegate, ok := s.delegate.(transitionDelegate)
	if !ok {
		return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "method_not_found"}}
	}
	return delegate.TransitionWithOutcome(ctx, by, req, meta)
}

// TransitionWithObligations is TransitionWithOutcome with the host's trusted
// obligation hook bound for this call only. The node.transition binder calls
// it with the hook its host extension was configured with.
func (s *GuardedService) TransitionWithObligations(ctx context.Context, by model.PrincipalRef, req service.TransitionRequest, meta model.WriteMeta, hook gatestate.ObligationHook) (port.WriteOutcome, error) {
	delegate, ok := s.delegate.(transitionDelegate)
	if !ok {
		return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "method_not_found"}}
	}
	return delegate.TransitionWithObligations(ctx, by, req, meta, hook)
}

package authzrpc

import (
	"context"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
)

func (s *GuardedService) OpenNodeReferenceLookup(ctx context.Context, by model.PrincipalRef, at *service.AsOf) (service.NodeReferenceLookup, error) {
	if delegate, ok := s.delegate.(rpc.NodeReferenceBatchService); ok {
		return delegate.OpenNodeReferenceLookup(ctx, by, at)
	}
	return service.NodeReferenceLookup{}, notFound()
}
func (s *GuardedService) NodeWriteReplayReceipt(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta) (*port.NodeWriteReceipt, error) {
	if delegate, ok := s.delegate.(rpc.NodeReferenceBatchService); ok {
		return delegate.NodeWriteReplayReceipt(ctx, by, meta)
	}
	return nil, nil
}

func (s *GuardedService) WorkflowNodeReplayAvailable() bool {
	delegate, ok := s.delegate.(interface{ WorkflowNodeReplayAvailable() bool })
	return ok && delegate.WorkflowNodeReplayAvailable()
}

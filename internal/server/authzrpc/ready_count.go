package authzrpc

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ReadyCount traverses the same current-authority sequence as Ready. Every
// page retains its existing cap and fresh authority fence; no raw delegate
// total, hidden row, partial count, or cursor escapes on failure.
func (s *GuardedService) ReadyCount(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest) (service.ReadyCount, error) {
	ctx, err := withScopeAuthority(ctx, req.Scope)
	if err != nil {
		return service.ReadyCount{}, err
	}
	if req.Scope != nil && req.Cursor == "" && req.Position == nil {
		page, groups, err := s.indexedScopedReady(ctx, by, req, true)
		if !errors.Is(err, driver.ErrUnsupported) {
			return service.ReadyGroupedResult(page.AsOf, groups, req.GroupByType), err
		}
	}
	return service.CountReadyPages(ctx, by, req, s.Ready)
}

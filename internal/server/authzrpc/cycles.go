package authzrpc

import (
	"context"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Cycles authorizes each member against the same current authority used for
// this report. Only placeholders/counts cross the boundary for hidden members.
func (s *GuardedService) Cycles(ctx context.Context, by model.PrincipalRef, req service.CyclesRequest) (service.CyclesResult, error) {
	ctx, err := withScopeAuthority(ctx, req.Scope)
	if err != nil {
		return service.CyclesResult{}, err
	}
	content, snapshot, _, err := s.current(ctx, nil)
	if err != nil {
		return service.CyclesResult{}, err
	}
	closed := false
	closeContent := func() error {
		if closed {
			return nil
		}
		closed = true
		return content.Close()
	}
	defer closeContent()
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return service.CyclesResult{}, authzError(err)
	}
	authority, err := s.checker.load(ctx, snapshot, caller)
	if err != nil {
		return service.CyclesResult{}, hierarchyUnavailable()
	}
	if scope := model.ScopeFromContext(ctx); scope != nil && authority.scopes != nil && req.IncludeEphemeral {
		req.Project, err = s.ResolveScopeOverlay(ctx, by, content, *scope)
		if err != nil {
			return service.CyclesResult{}, err
		}
		if req.Project == "" {
			req.Project = scope.ID
		}
	}
	readable := func(ctx context.Context, ref model.Ref, partition string) (bool, error) {
		if workflowItemRef(ref) {
			if req.Scope == nil {
				partition = req.Project
			} else if partition == "" {
				return false, nil
			}
			return s.workflowMemberRead(ctx, caller, authority, ref, partition, req.Project, "bead.cycles")
		}
		decisions, err := s.checker.chain.Check(ctx, authority, []authz.CheckRequest{{
			Caller: caller, Action: authz.Read, Resource: authz.Resource{Kind: authz.Bead, Ref: ref}, Method: "bead.cycles",
		}})
		if err != nil {
			return false, authzError(err)
		}
		if len(decisions) != 1 {
			return false, hierarchyUnavailable()
		}
		return decisions[0].Effect == authz.Allow, nil
	}
	var result service.CyclesResult
	if producer, ok := s.delegate.(interface {
		ReadCyclesWithRouting(context.Context, model.PrincipalRef, driver.Reader, service.CyclesRequest, service.CycleAuthorizer) (service.CyclesResult, error)
	}); ok {
		result, err = producer.ReadCyclesWithRouting(ctx, by, content, req, readable)
	} else {
		if req.Scope != nil && req.IncludeEphemeral {
			return service.CyclesResult{}, &model.Error{Message: "typed workflow cycle reports require provider routing", Data: model.ErrorData{Code: "unsupported"}}
		}
		byRef := func(ctx context.Context, ref model.Ref) (bool, error) { return readable(ctx, ref, "") }
		if producer, ok := s.delegate.(interface {
			ReadCyclesFrom(context.Context, model.PrincipalRef, driver.Reader, service.CyclesRequest, func(context.Context, model.Ref) (bool, error)) (service.CyclesResult, error)
		}); ok {
			result, err = producer.ReadCyclesFrom(ctx, by, content, req, byRef)
		} else {
			result, err = service.ReadCycles(ctx, content, req, byRef)
		}
	}
	if err != nil {
		return service.CyclesResult{}, err
	}
	binding, err := s.checker.readAuthorityBinding(ctx, caller, authority, snapshot)
	if err != nil {
		return service.CyclesResult{}, err
	}
	// The report already owns the current content reader. Meta fences its head
	// and incarnation before reusing that reader for the final authority check,
	// so no second Store.Read can splice a different snapshot into publication.
	if err := s.checker.ValidateReadAuthorityBindingOnSnapshot(ctx, by, binding, snapshot); err != nil {
		return service.CyclesResult{}, err
	}
	// No lazy content read may run after the final authority fence. A close
	// failure publishes no report.
	if err := closeContent(); err != nil {
		return service.CyclesResult{}, hierarchyUnavailable()
	}
	if err := s.checker.ValidateReadAuthorityBindingAfterSnapshotClose(ctx, snapshot); err != nil {
		return service.CyclesResult{}, err
	}
	// The final authority reader is closed before validation returns. Lease
	// loss during that read/close must still fence this response.
	select {
	case <-s.lease.Lost():
		return service.CyclesResult{}, &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "active storage lease was lost"}}
	default:
	}
	if err := ctx.Err(); err != nil {
		return service.CyclesResult{}, err
	}
	return result, nil
}

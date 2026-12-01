package authzrpc

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// workflowProjectRef supplies the resource for the adopted project permit.
// Marked requests check the selected node and its activity through the chain;
// the compatibility route is never a substitute for that resource.
func (s *slice) workflowProjectRef(project string) (model.Ref, bool) {
	if s.scopes != nil && s.selected != nil {
		return model.RefByID(s.selected.ID, model.Natural64(0)), true
	}
	return s.projectByName(project)
}

func (s *GuardedService) workflowPartitionAt(ctx context.Context, r driver.Reader, scope model.ScopeSelector) (string, error) {
	resolver, ok := s.delegate.(interface {
		WorkflowPartitionAt(context.Context, driver.Reader, model.ScopeSelector) (string, error)
	})
	if !ok {
		return "", hierarchyUnavailable()
	}
	return resolver.WorkflowPartitionAt(ctx, r, scope)
}

// bindWorkflowScopeAuthority checks the selected scope's modify permit and
// carries its graph snapshot to the concrete workflow publication boundary.
func (s *GuardedService) bindWorkflowScopeAuthority(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector, project string) (context.Context, error) {
	r, snapshot, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return ctx, err
	}
	defer closeReader()
	selected, err := s.workflowPartitionAt(ctx, r, scope)
	if err != nil {
		return ctx, err
	}
	if selected != project {
		return ctx, forbidden("workflow scope changed")
	}
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return ctx, authzError(err)
	}
	facts, err := s.checker.load(ctx, snapshot, caller)
	if err != nil {
		return ctx, hierarchyUnavailable()
	}
	if err := s.checker.checkWorkflowProject(ctx, facts, caller, model.RefByID(scope.ID, "0")); err != nil {
		return ctx, err
	}
	meta, err := s.checker.store.Meta(ctx)
	if err != nil {
		return ctx, err
	}
	view := r.Snapshot()
	if view.At == nil || meta.Incarnation != view.Incarnation || meta.Head != *view.At {
		return ctx, hierarchyUnavailable()
	}
	return driver.BindWorkflowAuthorizationHead(ctx, driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: *view.At})
}

// workflowModifyAuthority resolves the current immutable project resource for
// provider-backed workflow writes. Empty Method uses the adopted Modify/Project
// permit, like the core claimNext terminal receipt; provider ownership is additional
// scope checking and is never a policy grant.
//
// The returned binding also fences unmarked responses. The provider's
// checkpoint CAS has no core ACL dependency input, so policy may change
// between preflight and the provider save.
func (s *GuardedService) workflowModifyAuthority(ctx context.Context, by model.PrincipalRef, project string) (string, error) {
	_, snapshot, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return "", err
	}
	defer closeReader()
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return "", authzError(err)
	}
	authority, err := s.checker.load(ctx, snapshot, caller)
	if err != nil {
		return "", &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	ref, found := authority.workflowProjectRef(project)
	if authority.scopes != nil && authority.selected != nil {
		scope := *authority.selected
		target, err := authority.scopes.activeTarget(ctx, scope)
		if err != nil {
			return "", hierarchyUnavailable()
		}
		partition := target.Overlay
		if partition == "" {
			partition = scope.ID
		}
		if partition != project {
			return "", forbidden("workflow scope changed")
		}
	}
	if !found {
		return "", forbidden("workflow project is not authorized")
	}
	if err := s.checker.checkWorkflowProject(ctx, authority, caller, ref); err != nil {
		return "", err
	}
	binding, err := s.checker.readAuthorityBinding(ctx, caller, authority, snapshot)
	if err != nil {
		return "", err
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return "", err
	}
	return binding, nil
}

func (c *Checker) checkWorkflowProject(ctx context.Context, authority *slice, caller authz.Caller, ref model.Ref) error {
	decisions, err := c.chain.Check(ctx, authority, []authz.CheckRequest{{
		Caller: caller, Action: authz.Modify,
		Resource: authz.Resource{Kind: authz.Project, Ref: ref},
	}})
	if err != nil {
		return authzError(err)
	}
	if len(decisions) != 1 {
		return &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if decisions[0].Effect != authz.Allow {
		return forbidden("workflow project is not authorized")
	}
	return nil
}

// workflowWrite gates provider writes and receipt lookups on current project
// authority. Marked Commit responses apply fresh point policy in RPC.
func (s *GuardedService) workflowWrite(ctx context.Context, by model.PrincipalRef, project string, write func(context.Context) (port.WriteOutcome, error)) (port.WriteOutcome, error) {
	binding, err := s.workflowModifyAuthority(ctx, by, project)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	marked := service.MarkedNodeRequest(ctx)
	var replayed bool
	if marked {
		ctx = port.WithWorkflowReplayObserver(ctx, func() { replayed = true })
	}
	out, err := write(ctx)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if marked {
		out.Replayed = out.Replayed || replayed
		return out, nil
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return port.WriteOutcome{}, err
	}
	return out, nil
}

// workflowItemWrite checks the requested item before letting the provider look
// up a receipt or validate the mutation. Its detached publication checks the
// same permit again on the snapshot guarded by the checkpoint CAS.
func (s *GuardedService) workflowItemWrite(ctx context.Context, by model.PrincipalRef, item model.Ref, meta model.WriteMeta, write func(context.Context, model.WriteMeta) (port.WriteOutcome, error)) (port.WriteOutcome, error) {
	if !s.markedNativeWorkflow {
		return s.workflowWrite(ctx, by, meta.Project, func(ctx context.Context) (port.WriteOutcome, error) {
			return write(ctx, meta)
		})
	}
	_, snapshot, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if meta.Scope != nil {
		meta.Project, err = s.markedWorkflowItemPartition(ctx, snapshot, by, item, meta)
		if err != nil {
			closeReader()
			return port.WriteOutcome{}, err
		}
	}
	ctx, err = s.checker.checkMarkedWorkflowItem(ctx, snapshot, by, item, meta, "", nil)
	closeReader()
	if err != nil {
		return port.WriteOutcome{}, err
	}
	return write(ctx, meta)
}

func (s *GuardedService) markedWorkflowItemPartition(ctx context.Context, snapshot Snapshot, by model.PrincipalRef, item model.Ref, meta model.WriteMeta) (string, error) {
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return "", authzError(err)
	}
	authority, err := s.checker.load(ctx, snapshot, caller)
	if err != nil || authority.scopes == nil {
		return "", hierarchyUnavailable()
	}
	partition, found, err := authority.scopes.policy.ProviderPartition(ctx, item.ID)
	if found && err == nil {
		return partition, nil
	}
	if errors.Is(err, scopemigration.ErrNodeAbsent) && meta.Method == "bead.close" {
		resolver, ok := s.delegate.(interface {
			TerminalWorkflowClosePartition(context.Context, model.PrincipalRef, model.Ref, model.WriteMeta, driver.CheckpointExpectation) (string, error)
		})
		if !ok {
			return "", hierarchyUnavailable()
		}
		key := driver.SourcePlaneWorkflowNamespaceV1
		expected := driver.CheckpointExpectation{Key: key, StoreID: driver.StoreID(s.checker.chain.Namespace.StoreID), Incarnation: s.checker.chain.Namespace.Incarnation, Expected: authority.scopes.policy.Inventory()[key]}
		partition, err = resolver.TerminalWorkflowClosePartition(ctx, by, item, meta, expected)
		if err != nil {
			return "", hierarchyUnavailable()
		}
		if partition != "" {
			return partition, nil
		}
	} else if err != nil && !errors.Is(err, scopemigration.ErrNodeAbsent) {
		return "", hierarchyUnavailable()
	}
	return "", forbidden("workflow item is not authorized")
}

// Only the embedded native adapter uses the existing project permit for
// provider-owned comments and closes. Ordinary Writer policy keeps the
// original method and resource checks.
type nativeItemAuthorizer struct{ *Checker }

func (a nativeItemAuthorizer) Authorize(ctx context.Context, stage port.AuthorizationStage, p port.ProposedChange, r port.SnapshotReader) error {
	if p.Meta.Method != "bead.comment" && p.Meta.Method != "bead.close" {
		return a.Checker.authorize(ctx, stage, p, r, true)
	}
	if len(p.Changes) != 1 || p.Changes[0].Resource.Kind != "workflow_item" {
		return forbidden("workflow item is not authorized")
	}
	change := &p.Changes[0]
	_, err := a.checkMarkedWorkflowItem(ctx, r, p.Principal, change.Resource.Ref, p.Meta, stage, change)
	return err
}

func (c *Checker) checkMarkedWorkflowItem(ctx context.Context, r Snapshot, by model.PrincipalRef, item model.Ref, meta model.WriteMeta, stage port.AuthorizationStage, change *port.Change) (context.Context, error) {
	if meta.Scope != nil {
		ctx = model.WithScope(ctx, *meta.Scope)
	}
	caller, err := c.callerFor(ctx, by)
	if err != nil {
		return ctx, authzError(err)
	}
	authority, err := c.load(ctx, r, caller)
	if err != nil || authority.scopes == nil {
		return ctx, hierarchyUnavailable()
	}
	denied := forbidden("workflow item is not authorized")
	if !workflowItemRef(item) || authz.CanonicalRef(item) != nil {
		return ctx, denied
	}
	partition, found, err := authority.scopes.policy.ProviderPartition(ctx, item.ID)
	if errors.Is(err, scopemigration.ErrNodeAbsent) && meta.Method == "bead.close" {
		// An absent item can only select an exact retained close. Defer its
		// grant check until the provider supplies the authenticated scope.
		if change == nil {
			if _, refusal := port.WorkflowNodeReplay(ctx); refusal == nil {
				ctx = port.WithWorkflowNodeReplay(ctx, c.chain.Namespace.Incarnation, denied)
			}
			return workflow.WithoutReceiptCleanup(ctx), nil
		}
		receipt := change.TerminalClose
		if stage != port.AuthorizeReplay || receipt == nil || receipt.Scope.Validate() != nil ||
			change.Op.Close == nil || change.Op.Close.Target.ID != item.ID ||
			authority.selected != nil && *authority.selected != receipt.Scope {
			return ctx, denied
		}
		checkpoint := receipt.Checkpoint
		if checkpoint.Key != driver.SourcePlaneWorkflowNamespaceV1 || checkpoint.Expected == 0 ||
			string(checkpoint.StoreID) != c.chain.Namespace.StoreID || checkpoint.Incarnation != c.chain.Namespace.Incarnation ||
			authority.scopes.policy.Inventory()[checkpoint.Key] != checkpoint.Expected {
			return ctx, hierarchyUnavailable()
		}
		authority.selected = &receipt.Scope
		err := c.checkWorkflowProject(ctx, authority, caller, model.Ref{ID: receipt.Scope.ID})
		var refusal *model.Error
		if errors.As(err, &refusal) && refusal.Data.Code == "forbidden" {
			return ctx, denied
		}
		return ctx, err
	}
	if err != nil {
		return ctx, hierarchyUnavailable()
	}
	if !found || partition != meta.Project {
		return ctx, denied
	}
	target, member, err := authority.targetBinding(ctx, authz.Resource{Kind: authz.Bead, Ref: item})
	if err != nil {
		return ctx, hierarchyUnavailable()
	}
	if !member || change != nil && change.TerminalClose != nil {
		return ctx, denied
	}
	if change != nil && stage != port.AuthorizeReplay {
		if err := checkProviderImages(*change, meta.Method, partition); err != nil {
			return ctx, err
		}
		if pinned, ok := port.WorkflowCloseScope(ctx); ok && pinned != target {
			return ctx, denied
		}
	}
	authority.selected = &target
	if err := c.checkWorkflowProject(ctx, authority, caller, model.Ref{ID: target.ID}); err != nil {
		return ctx, err
	}
	if change == nil && meta.Method == "bead.close" {
		ctx = port.WithWorkflowCloseScope(ctx, target)
	}
	return ctx, nil
}

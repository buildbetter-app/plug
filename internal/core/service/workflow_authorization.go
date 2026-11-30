package service

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// WithNativeWorkflowAuthorizer applies the stock Writer policy to native
// provider mutations, which publish to a checkpoint outside the core Writer.
func WithNativeWorkflowAuthorizer(authorizer port.Authorizer, installed func() bool) Option {
	return func(s *Service) {
		s.nativeWriteAuthorizer = authorizer
		s.nativeWritePolicyInstalled = installed
	}
}

func (s *Service) nativeWorkflowPolicy(ctx context.Context) bool {
	if s.SourceRuntimeInstalled() || s.nativeWriteAuthorizer == nil && (s.nativeWritePolicyInstalled == nil || !s.nativeWritePolicyInstalled()) {
		return false
	}
	if MarkedNodeRequest(ctx) {
		return true
	}
	if s.nodeReadAccess == nil {
		return false
	}
	marked, err := s.nodeIdentityEnabled(ctx)
	return marked || err != nil
}

func (s *Service) authorizeNativeWorkflow(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta, stage port.AuthorizationStage, changes ...port.Change) (context.Context, error) {
	if s.nativeWriteAuthorizer == nil {
		return ctx, failure("authz_unavailable", "current workflow write authorization is unavailable")
	}
	reader, err := s.reader(ctx, by, nil)
	if err != nil {
		return ctx, err
	}
	defer reader.Close()
	view := reader.Snapshot()
	latest, err := s.store.Meta(ctx)
	if err != nil {
		return ctx, mapped(err)
	}
	if view.At == nil || !view.Branch.IsZero() || latest.Incarnation != view.Incarnation || latest.Head != *view.At {
		return ctx, failure("write_conflict", "workflow write authorization snapshot changed")
	}
	head := driver.CoreSnapshotExpectation{StoreID: latest.StoreID, Incarnation: view.Incarnation, Head: *view.At}
	bound, err := driver.BindWorkflowAuthorizationHead(ctx, head)
	if err != nil {
		return ctx, failure("write_conflict", "workflow write authorization snapshot changed")
	}
	proposal := port.ProposedChange{RequestID: meta.IdempotencyKey, Principal: by, Meta: meta, BaseRevision: head.Head, Changes: changes, DryRun: meta.DryRun}
	if err := s.nativeWriteAuthorizer.Authorize(bound, stage, proposal, reader); err != nil {
		return ctx, err
	}
	return bound, nil
}

type workflowScopeRoute struct {
	partition string
	inventory map[string]uint64
	legacy    bool
}

// WorkflowPartitionAt resolves private routing from a pinned snapshot. Its
// caller must separately authorize the read or mutation it is routing.
func (s *Service) WorkflowPartitionAt(ctx context.Context, r driver.Reader, scope model.ScopeSelector) (string, error) {
	route, err := s.workflowScopeRouteAt(ctx, r, scope)
	return route.partition, err
}

func (s *Service) workflowScopeRouteAt(ctx context.Context, r driver.Reader, scope model.ScopeSelector) (workflowScopeRoute, error) {
	if _, err := model.EffectiveScope(ctx, &scope); err != nil {
		return workflowScopeRoute{}, err
	}
	policy, err := scopemigration.PolicyAt(ctx, s.store, r)
	if errors.Is(err, driver.ErrCheckpointConflict) {
		return s.rebuildWorkflowScopeRoute(ctx, r, scope)
	}
	if err != nil {
		return workflowScopeRoute{}, scopedPolicyError(err)
	}
	if policy == nil {
		return workflowScopeRoute{}, failure(model.CodeUnsupported, "typed scopes require a published migration")
	}
	node, err := policy.Target(ctx, scope)
	if errors.Is(err, scopeclosure.ErrInvalid) || errors.Is(err, driver.ErrNotFound) {
		return workflowScopeRoute{}, failure("not_found", "scope was not found")
	}
	if err != nil {
		return workflowScopeRoute{}, scopedPolicyError(err)
	}
	partition := node.Overlay
	if partition == "" {
		partition = scope.ID
	}
	original, ok := policy.SourceScope(partition)
	decl, declared := policy.Ontology.Effective(partition).ScopeType(scope.Type)
	return workflowScopeRoute{partition, policy.Inventory(), ok && declared && original.ID == scope.ID && original.Type == decl.NodeType}, nil
}

// A provider-only write can advance its checkpoint beyond the installed
// index. Authenticate the original installation and rebuild routing from a
// bounded scan of the exact graph and its complete current checkpoint inventory.
func (s *Service) rebuildWorkflowScopeRoute(ctx context.Context, r driver.Reader, scope model.ScopeSelector) (workflowScopeRoute, error) {
	store, ok := s.store.(driver.CheckpointInventoryStore)
	if !ok {
		return workflowScopeRoute{}, failure("authz_unavailable", "workflow scope snapshot is unavailable")
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	view := r.Snapshot()
	if view.At == nil || !view.Branch.IsZero() || meta.Incarnation != view.Incarnation || meta.Head != *view.At {
		return workflowScopeRoute{}, failure("write_conflict", "workflow scope snapshot changed")
	}
	joint, err := store.ReadCheckpointInventory(ctx, view)
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	defer joint.Close()
	epoch, err := s.identityVerifier.Epoch(ctx, joint)
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	if epoch == nil {
		return workflowScopeRoute{}, failure(model.CodeUnsupported, "typed scopes require a published migration")
	}
	ref := model.RefByID(scope.ID, "0")
	rows, err := joint.Get(ctx, []model.Ref{ref})
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	missing := failure("not_found", "scope was not found")
	if len(rows) != 1 || !sameResolvedRef(rows[0].Ref, ref) || rows[0].Kind != "bead" {
		return workflowScopeRoute{}, missing
	}
	node, err := scopeprojection.MigratedEndpoint(rows[0])
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	if node.Archived {
		return workflowScopeRoute{}, missing
	}
	snapshot, err := identityCatalog(ctx, joint, epoch, func(ctx context.Context, r scopecoverage.Reader, source driver.Record, compiled ontology.Snapshot) error {
		return scopecoverage.VerifyFieldDefinitions(ctx, r, meta.StoreID, source, compiled)
	})
	if err != nil {
		return workflowScopeRoute{}, err
	}
	admission, err := s.ScopeSourceAdmission(ctx)
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
	provider, err := workflowplugin.ScanScopeCheckpoint(ctx, joint, head, admission)
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	bindings, err := scopemigration.ReadPinnedOverlayCatalog(ctx, s.store, joint, snapshot, provider)
	if err != nil {
		if errors.Is(err, scopeclosure.ErrBudget) {
			return workflowScopeRoute{}, failure("scope_too_large", "scope exceeds the closure bound")
		}
		if ctx.Err() != nil {
			return workflowScopeRoute{}, ctx.Err()
		}
		return workflowScopeRoute{}, failure("authz_unavailable", "workflow scope snapshot could not be verified")
	}
	if !snapshot.Effective(bindings.Members[scope.ID]).ActiveScope(scope.Type, node.Type, node.Status) {
		return workflowScopeRoute{}, missing
	}
	partition := bindings.Targets[scope.ID]
	if partition == "" {
		partition = scope.ID
	}
	keys, err := joint.CheckpointKeys()
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	inventory := make(map[string]uint64, len(keys))
	for _, key := range keys {
		checkpoint, err := joint.SourcePlaneCheckpoint(key)
		if err != nil {
			return workflowScopeRoute{}, mapped(err)
		}
		inventory[key] = checkpoint.Generation
	}
	decl, declared := snapshot.Effective(partition).ScopeType(scope.Type)
	return workflowScopeRoute{partition, inventory, declared && decl.NodeType == node.Type && bindings.OriginalTargets[scope.ID] == partition}, nil
}

// bindWorkflowScope rechecks the routing identity on one current authority
// snapshot and requires publication to keep that graph and provider inventory.
func (s *Service) bindWorkflowScope(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector, project string) (context.Context, error) {
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return ctx, err
	}
	defer r.Close()
	return s.bindWorkflowScopeAt(ctx, by, r, scope, project)
}

func (s *Service) bindWorkflowScopeAt(ctx context.Context, by model.PrincipalRef, r driver.Reader, scope model.ScopeSelector, project string) (context.Context, error) {
	generation, err := s.readbackPolicyGeneration(ctx)
	if err != nil {
		return ctx, err
	}
	if err := s.AuthorizeScopeAt(ctx, by, r, scope); err != nil {
		return ctx, err
	}
	route, err := s.workflowScopeRouteAt(ctx, r, scope)
	if err != nil {
		return ctx, err
	}
	if project != "" && route.partition != project {
		return ctx, failure("write_conflict", "scope workflow changed")
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return ctx, mapped(err)
	}
	snapshot := r.Snapshot()
	if snapshot.At == nil || meta.Head != *snapshot.At || meta.Incarnation != snapshot.Incarnation {
		return ctx, failure("write_conflict", "scope authority snapshot changed")
	}
	validate := func(ctx context.Context) error {
		latest, err := s.readbackPolicyGeneration(ctx)
		if err != nil {
			return err
		}
		if latest != generation {
			return failure("write_conflict", "scope authorization changed")
		}
		return nil
	}
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: *snapshot.At}
	bound, err := driver.BindWorkflowScopeFence(ctx, head, route.inventory, validate)
	if err != nil {
		return bound, mapped(err)
	}
	if route.legacy {
		bound = workflowplugin.WithLegacyInvokeReplay(bound)
	}
	return bound, nil
}

// Keep the provider's existing request, receipt identity and response on both
// paths. The marked path checks the actual detached item change first.
func (s *Service) nativeWorkflowItemWrite(ctx context.Context, by model.PrincipalRef, target model.Ref, method string, meta model.WriteMeta, op model.Op, apply func(context.Context, *workflowplugin.Provider) (port.WriteOutcome, error)) (port.WriteOutcome, error) {
	provider := s.workflowProvider()
	if !s.nativeWorkflowPolicy(ctx) {
		return apply(ctx, provider)
	}
	if meta.Method == "" {
		meta.Method = method
	}
	return provider.ApplyAuthorizedItem(ctx, target, op, apply, func(ctx context.Context, stage port.AuthorizationStage, changes ...port.Change) (context.Context, error) {
		// Empty claimNext results use the queue permit. A selected or
		// replayed item requires both that permit and its own write grant.
		if meta.Method == "bead.claimNext" && len(changes) != 0 {
			var err error
			ctx, err = s.authorizeNativeWorkflow(ctx, by, meta, stage)
			if err != nil {
				return ctx, err
			}
		}
		return s.authorizeNativeWorkflow(ctx, by, meta, stage, changes...)
	})
}

// The terminal queue lookup can still find a concrete item. Authorize that
// item in the detached checkpoint selected by the provider before publishing.
func (s *Service) nativeWorkflowClaimNext(ctx context.Context, by model.PrincipalRef, project string, types, resources []string, meta model.WriteMeta) (workflowplugin.ItemView, bool, bool, error) {
	var item workflowplugin.ItemView
	out, err := s.nativeWorkflowItemWrite(ctx, by, model.Ref{}, "bead.claimNext", meta, model.Op{Kind: model.OpPatch}, func(ctx context.Context, provider *workflowplugin.Provider) (port.WriteOutcome, error) {
		var found, replayed bool
		var err error
		item, found, replayed, err = provider.ClaimNextWithResourcesWithResolver(ctx, by, project, types, resources, meta, s.workflowBlockerResolver(ctx, by, meta))
		if err != nil {
			return port.WriteOutcome{}, err
		}
		if !found {
			return port.WriteOutcome{NullResult: true, Replayed: replayed}, nil
		}
		return port.WriteOutcome{Commit: workflowClaimCommit(item), Replayed: replayed}, nil
	})
	if err != nil {
		return workflowplugin.ItemView{}, false, false, err
	}
	return item, !out.NullResult, out.Replayed, nil
}

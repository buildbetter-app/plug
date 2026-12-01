package service

import (
	"context"
	"errors"
	"slices"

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

func (s *Service) nativeWorkflowPolicy(ctx context.Context) (bool, error) {
	if s.SourceRuntimeInstalled() || s.nativeWriteAuthorizer == nil && (s.nativeWritePolicyInstalled == nil || !s.nativeWritePolicyInstalled()) {
		return false, nil
	}
	return s.nodeIdentityEnabled(ctx)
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
	contains  func(context.Context, string) (bool, error)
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
	return workflowScopeRoute{
		partition: partition, inventory: policy.Inventory(),
		legacy:   ok && declared && original.ID == scope.ID && original.Type == decl.NodeType,
		contains: func(ctx context.Context, id string) (bool, error) { return policy.Contains(ctx, scope, id) },
	}, nil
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
	joint, ok := r.(driver.CheckpointInventory)
	if !ok {
		joint, err = store.ReadCheckpointInventory(ctx, view)
		if err != nil {
			return workflowScopeRoute{}, mapped(err)
		}
		defer joint.Close()
	}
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
	members := make(map[string]bool)
	bindings, err := scopemigration.ReadPinnedOverlayImages(ctx, s.store, joint, snapshot, provider, func(image scopeclosure.Image) {
		effective := snapshot.Effective(image.Binding.Overlay)
		for _, member := range image.Rows {
			if member.Ancestor != scope.ID {
				continue
			}
			relation, ok := effective.ScopeRelation(member.Relation)
			if ok && relation.EdgeKind == member.Kind && slices.Contains(relation.TargetScopeTypes, scope.Type) {
				members[member.Member] = true
			}
		}
	})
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
	inventory, err := workflowCheckpointInventory(joint)
	if err != nil {
		return workflowScopeRoute{}, mapped(err)
	}
	decl, declared := snapshot.Effective(partition).ScopeType(scope.Type)
	return workflowScopeRoute{
		partition: partition, inventory: inventory,
		legacy:   declared && decl.NodeType == node.Type && bindings.OriginalTargets[scope.ID] == partition,
		contains: func(ctx context.Context, id string) (bool, error) { return members[id], ctx.Err() },
	}, nil
}

func workflowCheckpointInventory(reader driver.CheckpointInventory) (map[string]uint64, error) {
	keys, err := reader.CheckpointKeys()
	if err != nil {
		return nil, err
	}
	inventory := make(map[string]uint64, len(keys))
	for _, key := range keys {
		checkpoint, err := reader.SourcePlaneCheckpoint(key)
		if err != nil {
			return nil, err
		}
		inventory[key] = checkpoint.Generation
	}
	return inventory, nil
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
	bound, err := s.bindWorkflowRouteFence(ctx, r, route, generation)
	if err != nil {
		return bound, err
	}
	if route.legacy {
		bound = workflowplugin.WithLegacyInvokeReplay(bound)
	}
	return bound, nil
}

func (s *Service) bindWorkflowRouteFence(ctx context.Context, r driver.Reader, route workflowScopeRoute, generation uint64) (context.Context, error) {
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return ctx, mapped(err)
	}
	snapshot := r.Snapshot()
	if snapshot.At == nil || meta.Head != *snapshot.At || meta.Incarnation != snapshot.Incarnation {
		return ctx, failure("write_conflict", "scope authority snapshot changed")
	}
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: *snapshot.At}
	bound, err := driver.BindWorkflowScopeFence(ctx, head, route.inventory, s.workflowScopeGenerationCheck(generation))
	return bound, mapped(err)
}

func (s *Service) workflowScopeGenerationCheck(generation uint64) func(context.Context) error {
	return func(ctx context.Context) error {
		latest, err := s.readbackPolicyGeneration(ctx)
		if err != nil {
			return err
		}
		if latest != generation {
			return failure("write_conflict", "scope authorization changed")
		}
		return nil
	}
}

// TerminalWorkflowClosePartition routes only a retained terminal receipt
// certified by the marked authorization adapter's provider inventory.
func (s *Service) TerminalWorkflowClosePartition(ctx context.Context, by model.PrincipalRef, target model.Ref, meta model.WriteMeta, expected driver.CheckpointExpectation) (string, error) {
	provider := s.workflowProvider()
	if provider == nil {
		return "", failure(model.CodeUnsupported, "workflow close receipt provider is unavailable")
	}
	return provider.TerminalClosePartition(ctx, by, target, meta, expected)
}

// Keep the provider's existing request, receipt identity and response on both
// paths. The marked path checks the actual detached item change first.
func (s *Service) nativeWorkflowItemWrite(ctx context.Context, by model.PrincipalRef, target model.Ref, method string, meta model.WriteMeta, op model.Op, apply func(context.Context, *workflowplugin.Provider) (port.WriteOutcome, error)) (port.WriteOutcome, error) {
	provider := s.workflowProvider()
	enforce, err := s.nativeWorkflowPolicy(ctx)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if !enforce {
		return apply(ctx, provider)
	}
	return s.writeAuthorizedWorkflowItem(ctx, by, target, method, meta, op, apply)
}

func (s *Service) writeAuthorizedWorkflowItem(ctx context.Context, by model.PrincipalRef, target model.Ref, method string, meta model.WriteMeta, op model.Op, apply func(context.Context, *workflowplugin.Provider) (port.WriteOutcome, error)) (port.WriteOutcome, error) {
	if meta.Method == "" {
		meta.Method = method
	}
	return s.workflowProvider().ApplyAuthorizedItem(ctx, target, op, apply, func(ctx context.Context, stage port.AuthorizationStage, changes ...port.Change) (context.Context, error) {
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

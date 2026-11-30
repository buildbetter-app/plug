package service

import (
	"context"
	"encoding/json"
	"errors"
	"maps"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// Direct active links retain their checkpoint-only history semantics. The
// existing detached preparation and head-guarded save fence validation against
// both planes without introducing an ordinary changeset or receipt.
func (s *Service) linkWorkflowChecked(ctx context.Context, by model.PrincipalRef, req LinkRequest, request workflowplugin.LinkRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if err := s.admit(ctx, by); err != nil {
		return port.WriteOutcome{}, err
	}
	meta.Method = "bead.link"
	var commit model.Commit
	prepared, err := s.workflow.PrepareOperations(ctx, func(staged *workflowplugin.Provider) error {
		before, err := staged.StagedCycleGraph(ctx, by, meta)
		if err != nil {
			return err
		}
		commit, err = staged.Link(ctx, by, request, meta)
		if err != nil {
			return err
		}
		after, err := staged.StagedCycleGraph(ctx, by, meta)
		if err != nil || before.Revision == after.Revision {
			return err
		}
		reader, err := s.store.Read(ctx, driver.View{Incarnation: before.Head.Incarnation, At: &before.Head.Head})
		if err != nil {
			return err
		}
		graph, err := s.ontology.scanBeads(ctx, reader, s.identityVerifier)
		closeErr := reader.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		for _, ref := range []model.Ref{req.From, req.To} {
			if workflowRef(ref) {
				continue
			}
			row, exists := graph[ref.ID]
			if !exists {
				return failure("not_found", "workflow ordinary endpoint was not found")
			}
			if row.doc.Project != meta.Project {
				return failure("forbidden", "workflow ordinary endpoint is outside the project")
			}
		}
		return validateWorkflowCycleLink(ctx, staged, by, meta, graph, model.LinkOp{From: req.From, To: req.To, LinkKind: req.Kind, Properties: req.Properties.Clone(), Metadata: req.Metadata})
	})
	if err != nil {
		return port.WriteOutcome{}, mapped(err)
	}
	if !prepared.Empty() {
		head, ok := prepared.CoreSnapshot()
		if !ok {
			return port.WriteOutcome{}, mapped(driver.ErrUnsupported)
		}
		mutation, err := prepared.Checkpoint(ctx)
		if err != nil {
			return port.WriteOutcome{}, mapped(err)
		}
		store, ok := s.store.(driver.HeadGuardedCheckpointStore)
		if !ok {
			return port.WriteOutcome{}, mapped(driver.ErrUnsupported)
		}
		if _, err := store.SaveCheckpointAtHead(ctx, s.lease, mutation.Key, mutation.Expected, mutation.Payload, head); err != nil {
			return port.WriteOutcome{}, mapped(err)
		}
	}
	if err := s.admit(ctx, by); err != nil {
		return port.WriteOutcome{}, err
	}
	return port.WriteOutcome{Commit: commit}, nil
}

// A typed provider relation is a checkpoint-only write. Capture authorization
// and membership from one graph/provider observation, prepare both endpoint
// images, and publish only while the original head and inventory still match.
func (s *Service) scopedWorkflowRelation(ctx context.Context, by model.PrincipalRef, req LinkRequest, request workflowplugin.LinkRequest, meta model.WriteMeta, kind model.OpKind) (port.WriteOutcome, error) {
	if err := s.admit(ctx, by); err != nil {
		return port.WriteOutcome{}, err
	}
	scope, err := model.EffectiveScope(ctx, meta.Scope)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if scope == nil {
		return port.WriteOutcome{}, failure(model.CodeScopeSelectorRequired, "workflow relations require a typed scope")
	}
	store, ok := s.store.(driver.CheckpointInventoryStore)
	saver, guarded := s.store.(driver.HeadGuardedCheckpointStore)
	if !ok || !guarded || !s.workflow.CanPrepareOrdinaryOperations() {
		return port.WriteOutcome{}, failure(model.CodeUnsupported, "workflow relation writes require a guarded checkpoint")
	}
	meta.Method, meta.Scope = "bead."+string(kind), scope
	ctx = model.WithScope(ctx, *scope)
	generation, err := s.readbackPolicyGeneration(ctx)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	current, err := s.store.Meta(ctx)
	if err != nil {
		return port.WriteOutcome{}, mapped(err)
	}
	r, err := store.ReadCheckpointInventory(ctx, driver.View{Incarnation: current.Incarnation})
	if err != nil {
		return port.WriteOutcome{}, mapped(err)
	}
	defer r.Close()
	if err := s.AuthorizeScopeAt(ctx, by, r, *scope); err != nil {
		return port.WriteOutcome{}, err
	}
	route, err := s.workflowScopeRouteAt(ctx, r, *scope)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if route.partition != meta.Project {
		return port.WriteOutcome{}, failure("forbidden", "workflow scope changed")
	}
	ctx, err = s.bindWorkflowRouteFence(ctx, r, route, generation)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if s.nativeWriteAuthorizer == nil && s.nodeWriteAccess == nil {
		return port.WriteOutcome{}, failure("authz_unavailable", "current workflow relation authorization is unavailable")
	}
	link := &model.LinkOp{From: req.From, To: req.To, LinkKind: req.Kind, Properties: req.Properties.Clone(), Metadata: req.Metadata}
	changes := make([]port.Change, 0, 2)
	for _, ref := range []model.Ref{req.From, req.To} {
		member, err := route.contains(ctx, ref.ID)
		if err != nil {
			return port.WriteOutcome{}, scopedPolicyError(err)
		}
		if !member {
			return port.WriteOutcome{}, failure("forbidden", "workflow relation endpoint is outside the scope")
		}
		if s.nodeWriteAccess != nil {
			if err := s.nodeWriteAccess(ctx, by, r, ref, meta.Method); err != nil {
				return port.WriteOutcome{}, err
			}
		}
		change := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: ref}, Op: model.Op{Kind: kind, Link: link}}
		if workflowRef(ref) {
			change.Resource.Kind = "workflow_item"
		} else {
			rows, err := r.Get(ctx, []model.Ref{ref})
			if err != nil {
				return port.WriteOutcome{}, mapped(err)
			}
			if len(rows) != 1 || rows[0].Kind != "bead" || !sameResolvedRef(rows[0].Ref, ref) {
				return port.WriteOutcome{}, failure("not_found", "workflow relation endpoint was not found")
			}
			change.Before, change.After = rows[0].Body, rows[0].Body
		}
		changes = append(changes, change)
	}
	authorize := func(stage port.AuthorizationStage) error {
		if s.nativeWriteAuthorizer != nil {
			proposal := port.ProposedChange{RequestID: meta.IdempotencyKey, Principal: by, Meta: meta, BaseRevision: *r.Snapshot().At, Changes: changes}
			return s.nativeWriteAuthorizer.Authorize(ctx, stage, proposal, r)
		}
		if s.authorizationInstalled != nil && s.authorizationInstalled() || s.nativeWritePolicyInstalled != nil && s.nativeWritePolicyInstalled() {
			return failure("authz_unavailable", "current workflow relation authorization is unavailable")
		}
		return nil // Both endpoints passed the configured point write policy above.
	}
	var outcome port.WriteOutcome
	prepared, err := s.workflow.PrepareOperations(ctx, func(staged *workflowplugin.Provider) error {
		before, err := staged.StagedCycleGraph(ctx, by, meta)
		if err != nil {
			return err
		}
		if _, err := driver.WorkflowScopeInventory(ctx, before.Head); err != nil || route.inventory[before.Namespace.Key] != before.Namespace.Expected {
			return driver.ErrCheckpointConflict
		}
		opCtx := port.WithWorkflowReplayObserver(workflowplugin.WithoutReceiptCleanup(ctx), func() { outcome.Replayed = true })
		if err := workflowRelationImages(opCtx, staged, by, meta, changes, false); err != nil {
			return err
		}
		if kind == model.OpLink {
			outcome.Commit, err = staged.Link(opCtx, by, request, meta)
		} else {
			outcome.Commit, err = staged.Unlink(opCtx, by, request, meta)
		}
		if err != nil {
			return err
		}
		if outcome.Replayed {
			return authorize(port.AuthorizeReplay)
		}
		if err := workflowRelationImages(opCtx, staged, by, meta, changes, true); err != nil {
			return err
		}
		if err := authorize(port.AuthorizeBefore); err != nil {
			return err
		}
		if kind == model.OpLink {
			graph, err := s.ontology.scanBeads(ctx, r, s.identityVerifier)
			if err != nil {
				return err
			}
			if err := validateWorkflowCycleLink(ctx, staged, by, meta, graph, *link); err != nil {
				return err
			}
		}
		return authorize(port.AuthorizeAfter)
	})
	if err == nil && !prepared.Empty() {
		head, ok := prepared.CoreSnapshot()
		if !ok {
			return port.WriteOutcome{}, failure(model.CodeUnsupported, "workflow relation checkpoint lacks a graph snapshot")
		}
		var mutation driver.CheckpointMutation
		mutation, err = prepared.Checkpoint(ctx)
		if err == nil {
			_, err = saver.SaveCheckpointAtHead(ctx, s.lease, mutation.Key, mutation.Expected, mutation.Payload, head)
		}
	}
	if err != nil {
		if errors.Is(err, driver.ErrCheckpointConflict) {
			err = failure("write_conflict", "workflow relation authorization snapshot changed")
		}
		return port.WriteOutcome{}, mapped(err)
	}
	if outcome.Replayed {
		view := r.Snapshot()
		current, err := s.store.Meta(ctx)
		if err != nil {
			return port.WriteOutcome{}, mapped(err)
		}
		if view.At == nil || current.Incarnation != view.Incarnation || current.Head != *view.At {
			return port.WriteOutcome{}, failure("write_conflict", "workflow relation authorization snapshot changed")
		}
		latest, err := store.ReadCheckpointInventory(ctx, view)
		if err != nil {
			return port.WriteOutcome{}, mapped(err)
		}
		inventory, err := workflowCheckpointInventory(latest)
		if err = errors.Join(err, latest.Close()); err != nil {
			return port.WriteOutcome{}, mapped(err)
		}
		expected := maps.Clone(route.inventory)
		maps.DeleteFunc(expected, func(_ string, generation uint64) bool { return generation == 0 })
		if !maps.Equal(expected, inventory) {
			return port.WriteOutcome{}, failure("write_conflict", "workflow relation authorization snapshot changed")
		}
		if err := driver.ValidateWorkflowScopeAuthority(ctx); err != nil {
			return port.WriteOutcome{}, err
		}
		if err := s.admit(ctx, by); err != nil {
			return port.WriteOutcome{}, err
		}
	}
	return outcome, nil
}

func workflowRelationImages(ctx context.Context, staged *workflowplugin.Provider, by model.PrincipalRef, meta model.WriteMeta, changes []port.Change, after bool) error {
	for i := range changes {
		change := &changes[i]
		if change.Resource.Kind != "workflow_item" {
			continue
		}
		item, err := staged.Get(ctx, by, change.Resource.Ref, meta)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(item)
		if err != nil {
			return err
		}
		if after {
			change.After = raw
		} else {
			change.Before = raw
		}
	}
	return nil
}

func cycleLinkChanges(cs model.ChangeSet) bool {
	for _, op := range cs.Ops {
		if op.Kind == model.OpLink && op.Link != nil && op.Link.TargetKind != model.LinkTargetExternal {
			return true
		}
	}
	return false
}

// Validate against the ordered core image and the SAME detached checkpoint as
// the mutation. Existing preparation joins its head/namespace expectations to
// publication; this check opens no independent reader and changes no locks.
func validateWorkflowCycleLink(ctx context.Context, staged *workflowplugin.Provider, by model.PrincipalRef, meta model.WriteMeta, core map[string]storedBead, link model.LinkOp) error {
	if link.From == link.To {
		if !workflowRef(link.From) {
			return failure("ontology_guard_failed", "a dependency cannot target itself")
		}
		return failure("invalid_params", "a dependency cannot target itself")
	}
	if link.LinkKind != "blocks" && link.LinkKind != "conditional-blocks" && link.LinkKind != "parent-child" && link.LinkKind != "waits-for" {
		return nil
	}
	snapshot, err := staged.StagedCycleGraph(ctx, by, meta)
	if err != nil {
		return err
	}
	parents := map[string]string{}
	graph := map[string][]string{}
	add := func(from, to, kind string) error {
		if kind == "parent-child" {
			if prior := parents[from]; prior != "" && prior != to {
				return failure("ontology_guard_failed", "conflicting mixed hierarchy parents")
			}
			parents[from] = to
		}
		if kind == "blocks" || kind == "conditional-blocks" || kind == "parent-child" {
			graph[from] = append(graph[from], to)
		}
		return nil
	}
	for id, row := range core {
		parent, err := pipeline.HierarchyParent(row.doc)
		if err != nil {
			return err
		}
		if parent != nil {
			if err := add(id, parent.ID, "parent-child"); err != nil {
				return err
			}
		}
		for _, edge := range row.doc.Links {
			if edge.TargetKind == model.LinkTargetExternal || !edge.To.IsID() || !edge.To.Branch.IsZero() {
				continue
			}
			if err := add(id, edge.To.ID, edge.Kind); err != nil {
				return err
			}
		}
	}
	for _, edge := range snapshot.Edges {
		if err := add(edge.From.ID, edge.To.ID, edge.Kind); err != nil {
			return err
		}
	}
	ancestor := func(child, candidate string) (bool, error) {
		seen := map[string]bool{}
		for parent := parents[child]; parent != ""; parent = parents[parent] {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if seen[parent] {
				return false, failure("ontology_guard_failed", "mixed hierarchy contains a cycle")
			}
			seen[parent] = true
			if parent == candidate {
				return true, nil
			}
		}
		return false, nil
	}
	if link.LinkKind == "parent-child" {
		if prior := parents[link.From.ID]; prior != "" && prior != link.To.ID {
			return failure("ontology_guard_failed", "conflicting mixed hierarchy parents")
		}
	} else {
		for _, pair := range [][2]string{{link.From.ID, link.To.ID}, {link.To.ID, link.From.ID}} {
			found, err := ancestor(pair[0], pair[1])
			if err != nil {
				return err
			}
			if found {
				return failure("ontology_guard_failed", "blocking link joins an ancestor and descendant")
			}
		}
	}
	if link.LinkKind == "waits-for" {
		return nil
	}
	seen := map[string]bool{}
	queue := []string{link.To.ID}
	for i := 0; i < len(queue); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		id := queue[i]
		if id == link.From.ID {
			return failure("ontology_guard_failed", "dependency would form a scheduling cycle")
		}
		if !seen[id] {
			seen[id] = true
			queue = append(queue, graph[id]...)
		}
	}
	return nil
}

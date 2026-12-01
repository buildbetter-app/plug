package workflow

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/pluginapi"
)

func (p *Provider) checkpointAvailable() bool {
	if p.persistent {
		return true
	}
	marker, ok := p.state.(interface {
		WorkflowCheckpointLifetime() driver.CheckpointLifetime
	})
	return ok && marker.WorkflowCheckpointLifetime().Validate() == nil
}

// CanPrepareOrdinaryOperations identifies the host adapter that can detach a
// real ordinary graph/namespace observation. Persistence alone is insufficient;
// legacy durable-only providers keep their explicitly unsupported batch route.
func (p *Provider) CanPrepareOrdinaryOperations() bool {
	if p == nil || p.source != nil {
		return false
	}
	marker, ok := p.state.(interface {
		WorkflowCheckpointLifetime() driver.CheckpointLifetime
	})
	if !ok || marker.WorkflowCheckpointLifetime().Validate() != nil {
		return false
	}
	_, ok = p.state.(interface {
		ReadWorkflowRuntimeCheckpoint(context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error)
	})
	return ok
}

func (s *stagedState) WorkflowCheckpointLifetime() driver.CheckpointLifetime {
	if marker, ok := s.base.(interface {
		WorkflowCheckpointLifetime() driver.CheckpointLifetime
	}); ok {
		return marker.WorkflowCheckpointLifetime()
	}
	return ""
}

// PrepareOperations stages the same provider used by ordinary public tools.
// It publishes nothing: the existing Writer joins the detached checkpoint to
// core effects and the original public request's durable receipt.
func (p *Provider) PrepareOperations(ctx context.Context, apply func(*Provider) error) (PreparedState, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if apply == nil || !p.CanPrepareOrdinaryOperations() {
		return PreparedState{}, driver.ErrUnsupported
	}
	if err := ctx.Err(); err != nil {
		return PreparedState{}, err
	}
	snapshot := p.state.(interface {
		ReadWorkflowRuntimeCheckpoint(context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error)
	})
	logical, revision, head, namespace, err := snapshot.ReadWorkflowRuntimeCheckpoint(ctx)
	if err != nil {
		return PreparedState{}, err
	}
	if namespace.StoreID != head.StoreID || namespace.Incarnation != head.Incarnation ||
		driver.ValidateCheckpointKey(namespace.Key) != nil {
		return PreparedState{}, driver.ErrCheckpointConflict
	}
	staged, state := p.staged()
	state.key, state.value, state.revision, state.loaded, state.head = stateKey, logical, revision, true, &head
	state.namespace = &namespace
	if err := apply(staged); err != nil {
		return PreparedState{}, err
	}
	if err := ctx.Err(); err != nil {
		return PreparedState{}, err
	}
	if !state.written {
		copy := *state.head
		return PreparedState{head: &copy}, nil
	}
	p.clearCloseCache()
	return state.prepared(), nil
}

type closeReplayObserverKey struct{}

type closeRetirementKey struct{}

type closeRetirement struct {
	namespace driver.CheckpointExpectation
	head      driver.CoreSnapshotExpectation
	items     []string
}

// AuthorizedCloseRetirements supplies the exact run removed by a freshly
// authorized close. The host still checks the checkpoint and graph images.
func AuthorizedCloseRetirements(ctx context.Context, head driver.CoreSnapshotExpectation, namespace driver.CheckpointExpectation) []string {
	intent, ok := ctx.Value(closeRetirementKey{}).(closeRetirement)
	if !ok || intent.head != head || intent.namespace != namespace {
		return nil
	}
	return slices.Clone(intent.items)
}

// ApplyAuthorizedItem runs an existing named mutation against a detached
// checkpoint. Policy sees the provider's actual images or the stored replay
// target. Eligible receipt cleanup and the mutation publish in one guarded CAS.
func (p *Provider) ApplyAuthorizedItem(ctx context.Context, target model.Ref, op model.Op,
	apply func(context.Context, *Provider) (port.WriteOutcome, error),
	authorize func(context.Context, port.AuthorizationStage, ...port.Change) (context.Context, error),
) (port.WriteOutcome, error) {
	guarded, ok := p.state.(interface {
		PutAtWorkflowSnapshot(context.Context, string, any, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation) (pluginapi.Revision, error)
	})
	if !ok || authorize == nil || apply == nil {
		return port.WriteOutcome{}, fail("unsupported", "workflow item write requires a guarded checkpoint adapter")
	}
	var outcome port.WriteOutcome
	var authorized context.Context
	var namespace driver.CheckpointExpectation
	var retired []string
	prepared, err := p.PrepareOperations(ctx, func(staged *Provider) error {
		state := staged.state.(*stagedState)
		namespace = *state.namespace
		bound, err := driver.BindWorkflowAuthorizationHead(ctx, *state.head)
		if err != nil {
			return err
		}
		original, _, err := staged.observeState(bound)
		if err != nil {
			return err
		}
		var replay bool
		opCtx := port.WithWorkflowReplayObserver(bound, func() { replay = true })
		var receipt receiptState
		if op.Kind == model.OpClose {
			opCtx = context.WithValue(opCtx, closeReplayObserverKey{}, func(r receiptState) { receipt = r })
		}
		outcome, err = apply(opCtx, staged)
		if err != nil {
			return err
		}
		outcome.Replayed = replay
		var changes []port.Change
		if !outcome.NullResult {
			if len(outcome.Commit.Results) != 1 {
				return fail("internal_error", "workflow item operation omitted its target")
			}
			actual := outcome.Commit.Results[0].Ref
			var terminal *port.TerminalWorkflowClose
			if op.Kind == model.OpClose && replay {
				if receipt.ItemID != target.ID || actual.ID != target.ID || receipt.Method != "bead.close" {
					return fail("forbidden", "workflow item is not authorized")
				}
				if original.Items[target.ID].ID == "" && receipt.Terminal && receipt.RunID != "" &&
					original.Runs[receipt.RunID].ID == "" && receipt.CloseScope != nil {
					terminal = &port.TerminalWorkflowClose{Scope: *receipt.CloseScope, Checkpoint: namespace}
				}
			}
			// A queue fallback can select an item after the last ready page.
			// A retry can also return another item under the same selector.
			if op.Kind == model.OpPatch && (target.ID == "" || actual.ID != target.ID) {
				var patch model.PatchOp
				if op.Patch != nil {
					patch = *op.Patch
				}
				patch.Target = actual
				op.Patch = &patch
			}
			change := port.Change{Resource: model.ResourceRef{Kind: "workflow_item", Ref: actual}, Op: op, TerminalClose: terminal}
			if !replay {
				current, _, err := staged.observeState(bound)
				if err != nil {
					return err
				}
				change.Before, err = staged.authorizationImage(original, actual)
				if err != nil {
					return err
				}
				change.After, err = staged.authorizationImage(current, actual)
				if err != nil {
					return err
				}
				if op.Kind == model.OpClose && actual.ID == target.ID && len(change.After) == 0 {
					if _, ok := port.WorkflowCloseScope(bound); ok {
						run := original.Runs[original.Items[actual.ID].RunID]
						if run.ID != "" && current.Runs[run.ID].ID == "" {
							retired = slices.Clone(run.ItemIDs)
						}
					}
				}
			}
			changes = append(changes, change)
		}
		if replay {
			authorized, err = authorize(bound, port.AuthorizeReplay, changes...)
			return err
		}
		authorized, err = authorize(bound, port.AuthorizeBefore, changes...)
		if err == nil {
			authorized, err = authorize(authorized, port.AuthorizeAfter, changes...)
		}
		return err
	})
	if err != nil {
		return port.WriteOutcome{}, p.mapSaveError(err)
	}
	if !prepared.Empty() {
		head, ok := prepared.CoreSnapshot()
		if !ok || len(prepared.issued) != 0 {
			return port.WriteOutcome{}, fail("unsupported", "workflow item publication requires its original graph snapshot")
		}
		if prepared.checkWorkflowReceipts {
			authorized = driver.WithWorkflowReceiptCheck(authorized)
		}
		if len(retired) != 0 {
			authorized = context.WithValue(authorized, closeRetirementKey{}, closeRetirement{namespace: namespace, head: head, items: retired})
		}
		image := preparedFieldImage{prepared.value, prepared.fieldChanges}
		if _, err := guarded.PutAtWorkflowSnapshot(authorized, prepared.key, image, prepared.expect, head, namespace); err != nil {
			return port.WriteOutcome{}, p.mapSaveError(err)
		}
	}
	if outcome.Replayed {
		port.ObserveWorkflowReplay(ctx)
	}
	return outcome, nil
}

// TerminalClosePartition finds the private partition of an exact owned
// terminal receipt on the checkpoint already certified by the caller. The
// actual close replay still validates the original request hash and grants.
func (p *Provider) TerminalClosePartition(ctx context.Context, by model.PrincipalRef, target model.Ref, meta model.WriteMeta, expected driver.CheckpointExpectation) (string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	image, err := p.readCachedPinnedImage(ctx, nil)
	if err != nil {
		return "", err
	}
	if image.namespace != expected {
		return "", driver.ErrCheckpointConflict
	}
	var partition string
	for storedKey, receipt := range image.state.Receipts {
		if receipt.Method != "bead.close" || receipt.Key != meta.IdempotencyKey || receipt.ItemID != target.ID || !receipt.Terminal ||
			receipt.CloseScope == nil || meta.Scope == nil || *receipt.CloseScope != *meta.Scope || !p.receiptRetained(image.state, receipt) {
			continue
		}
		candidate := meta
		candidate.Project = receipt.Project
		principal, hash, agent, project, key, err := p.receiptScope(by, candidate)
		if err != nil {
			return "", err
		}
		if key != storedKey || receipt.Principal != principal || receipt.PrincipalHash != hash || receipt.Agent != agent || receipt.Project != project ||
			receipt.Plugin != p.plugin || receipt.Instance != p.instance || receipt.Incarnation != p.incarnation {
			continue
		}
		if partition != "" && partition != project {
			return "", driver.ErrCheckpointConflict
		}
		partition = project
	}
	return partition, nil
}

func (p *Provider) authorizationImage(value persisted, target model.Ref) (json.RawMessage, error) {
	if item, ok := value.Items[target.ID]; ok {
		return json.Marshal(p.itemViewIn(value, item))
	}
	return nil, nil
}

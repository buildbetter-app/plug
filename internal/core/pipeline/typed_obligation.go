package pipeline

import (
	"context"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// planObligation runs once per attempt for node.transition, after
// authorization, the ontology's typed dispatch and validation, and before the
// dry-run return or any transaction. When the dispatched action of an owned
// type declares an obligation it assembles the trusted request from the
// installed layer, the stored subject and the authenticated principal, and
// asks the bound hook (the refusing default without one) for the read-fact
// locks it needs. A planning error refuses with zero writes.
func (w *Writer) planObligation(ctx context.Context, p *prepared, by model.PrincipalRef, meta model.WriteMeta) error {
	if meta.Method != TypedActionMethod || meta.Action == "" || len(p.refs) != 1 {
		return nil
	}
	// Admission lowers node.transition to one patch. Only a stored core node
	// can be an owned type; a provider item has no layer obligation.
	subject := p.writes[p.refs[0].ID]
	if subject == nil || subject.deleted || subject.kind != "bead" || len(subject.before) == 0 {
		return nil
	}
	stored, err := DecodeDocument(subject.before)
	if err != nil {
		return err
	}
	if eff := w.effectiveOntology(p, stored.Project); eff.Edition2Mode() {
		if eff.GIsObligationOrSettlementAction(stored.Type, meta.Action) {
			return failure(model.CodeUnsupported, "Profile I obligations are unsupported on G-without-I stores")
		}
		return nil
	}
	layer := w.typedLayer(stored.Project)
	if layer == nil {
		return nil
	}
	action, declared := layer.Action(stored.Type, meta.Action)
	if !declared || action.Obligation == nil {
		return nil
	}
	obligation := action.Obligation
	policy, bound := layer.Policy(obligation.Policy)
	if !bound {
		return failure("internal_error", "obligation policy is not declared")
	}
	from, _ := stored.Fields["status"].(string)
	request := gatestate.ObligationRequest{
		Subject:         subject.ref,
		SubjectType:     stored.Type,
		Action:          meta.Action,
		Policy:          obligation.Policy,
		PolicyDigest:    policy.Digest,
		Relation:        obligation.Gate.Relation,
		Self:            obligation.Gate.Self,
		FromStatus:      from,
		ToStatus:        action.Default,
		Actor:           by,
		SubjectRevision: subject.revision,
	}
	if err := request.Validate(); err != nil {
		return failure("internal_error", "invalid trusted obligation context: "+err.Error())
	}
	hook := obligationHookFrom(ctx)
	locks, err := hook.PlanObligation(ctx, p.snapshot, request)
	if err != nil {
		return err
	}
	for _, lock := range locks {
		if lock.Mode != driver.LockShare && lock.Mode != driver.LockUpdate {
			return failure("internal_error", "obligation locks must be share or update")
		}
	}
	p.obligation = &request
	p.obligationHook = hook
	p.obligationLocks = append([]driver.LockRequest(nil), locks...)
	return nil
}

// consumeObligation runs inside the write transaction after Head and the
// receipt recheck, once the planned locks are held. The hook fences and
// stages its single consumption; any error rolls the action back. The
// returned ObligationReceipt is advisory (see gatestate CONTRACT.md): the
// consumption checkpoint is the durable application record, and binding the
// receipt into the action's own receipt is deferred to B0.
func (w *Writer) consumeObligation(ctx context.Context, tx driver.WriteTx, p *prepared) error {
	if p.obligation == nil {
		return nil
	}
	_, err := p.obligationHook.ConsumeObligation(ctx, tx, *p.obligation)
	return err
}

// prepareTypedEffects seals every generated gate from its final subject image
// and plans the obligation of a typed action. Both run on every attempt
// before the dry-run return, so a dry run refuses exactly like a commit and
// stages nothing.
func (w *Writer) prepareTypedEffects(ctx context.Context, p *prepared, by model.PrincipalRef, meta model.WriteMeta) error {
	if err := w.sealGeneratedGates(p, by); err != nil {
		return err
	}
	return w.planObligation(ctx, p, by, meta)
}

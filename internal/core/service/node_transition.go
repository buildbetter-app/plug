package service

import (
	"context"
	"reflect"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
)

// NodeTransitionMethod is the public method of the provisional
// generalized-ontology typed action route. It is the WriteMeta.Method, the
// authorization method and the receipt namespace of every write it lowers.
const NodeTransitionMethod = "node.transition"

// TransitionRequest is the decoded public node.transition input: one action
// declared by the workflow of the target node's installed type. It carries no
// status, gate, decision or obligation input. The installed ontology selects
// the destination from the stored record, and only trusted host composition
// supplies an obligation hook (TransitionWithObligations).
type TransitionRequest struct {
	ID           model.Ref
	Action       string
	TargetStatus *string
	Expect       []model.Precondition
}

// TransitionWithOutcome dispatches req.Action on req.ID through the same
// admission and Writer as bead.update. It lowers to one empty patch of the
// target, so the ontology alone derives the status change from the stored
// record and nothing else may change; req.Expect observes the pinned
// committed snapshot like any ChangeSet expectation. WriteMeta.Action carries
// the action as trusted lowering context; the Writer binds it into the
// request hash and refuses it under any other method. An action that declares
// an obligation uses the hook the host bound on ctx with
// pipeline.WithObligationHook; without one the Writer refuses it with
// gatestate.ObligationUnsatisfied and writes nothing.
func (s *Service) TransitionWithOutcome(ctx context.Context, by model.PrincipalRef, req TransitionRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if err := namedRef(req.ID); err != nil {
		return port.WriteOutcome{}, err
	}
	if req.Action == "" {
		return port.WriteOutcome{}, failure("invalid_params", "node.transition requires an action")
	}
	meta.Action = req.Action
	meta.TargetStatus = req.TargetStatus
	cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpPatch, Patch: &model.PatchOp{Target: req.ID, Fields: map[string]any{}}}}, Expect: req.Expect}
	return s.apply(ctx, by, NodeTransitionMethod, cs, meta, true)
}

// TransitionWithObligations is TransitionWithOutcome with the host's trusted
// obligation hook bound for this call only. The hook is a function parameter
// that only host composition supplies (the node.transition binder holds the
// one its extension was configured with); no RPC input can select or replace
// it. A nil hook, including a typed nil, binds gatestate.RefuseObligations, so
// a hook bound on an outer context never reaches a call that was not given
// one and a missing hook always fails closed.
func (s *Service) TransitionWithObligations(ctx context.Context, by model.PrincipalRef, req TransitionRequest, meta model.WriteMeta, hook gatestate.ObligationHook) (port.WriteOutcome, error) {
	if absentObligationHook(hook) {
		hook = gatestate.RefuseObligations{}
	}
	return s.TransitionWithOutcome(pipeline.WithObligationHook(ctx, hook), by, req, meta)
}

func absentObligationHook(hook gatestate.ObligationHook) bool {
	if hook == nil {
		return true
	}
	v := reflect.ValueOf(hook)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

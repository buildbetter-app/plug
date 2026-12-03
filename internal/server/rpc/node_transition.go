package rpc

import (
	"context"
	"fmt"
	"reflect"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
)

// NodeTransitionService is the domain port of the provisional
// generalized-ontology node.transition route. The binder passes the host's
// trusted obligation hook explicitly on every call; no RPC parameter can
// select or replace it.
type NodeTransitionService interface {
	TransitionWithObligations(context.Context, model.PrincipalRef, service.TransitionRequest, model.WriteMeta, gatestate.ObligationHook) (port.WriteOutcome, error)
}

// nodeTransitionParams is the closed params object. Strict decoding refuses
// any member outside the descriptor, including a status selector.
type nodeTransitionParams struct {
	ID           *model.Ref           `json:"id"`
	Action       string               `json:"action"`
	TargetStatus *string              `json:"targetStatus,omitempty"`
	Expect       []model.Precondition `json:"expect"`
	Meta         wire.Meta            `json:"_meta"`
}

// NodeTransitionHandler constructs the strict node.transition JSON-RPC handler
// for svc and hook. A nil hook binds gatestate.RefuseObligations so obligated
// actions refuse with zero writes.
func NodeTransitionHandler(svc NodeTransitionService, hook gatestate.ObligationHook) (Handler, error) {
	if nodeTransitionNil(svc) {
		return nil, fmt.Errorf("nil node transition service")
	}
	if hook == nil {
		hook = gatestate.RefuseObligations{}
	} else if nodeTransitionNil(hook) {
		return nil, fmt.Errorf("nil node transition obligation hook")
	}
	return func(ctx context.Context, c Call) (any, error) {
		var p nodeTransitionParams
		if err := wire.DecodeInto(c.Params, &p); err != nil {
			return nil, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: err.Error()}}
		}
		if p.ID == nil {
			return nil, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "id is required"}}
		}
		meta := model.WriteMeta{Method: c.Method, AgentLabel: c.Meta.Agent, Project: c.Meta.Project, Scope: c.Meta.Scope, IdempotencyKey: c.Meta.IdempotencyKey, DryRun: c.Meta.DryRun, Return: c.Meta.Return, Traceparent: c.Meta.Traceparent, Agent: c.Meta.Agent}
		v, err := svc.TransitionWithObligations(ctx, c.Principal, service.TransitionRequest{ID: *p.ID, Action: p.Action, TargetStatus: p.TargetStatus, Expect: p.Expect}, meta, hook)
		if err != nil {
			return nil, err
		}
		return writeOutcome(v), nil
	}, nil
}

// BindNodeTransition registers the cataloged node.transition descriptor. The
// handler decodes params as strictly as the bead write handlers, builds the
// WriteMeta from the dispatcher's effective _meta the same way, routes the
// call through svc with hook bound for that call only, and returns the commit
// with the response-only replayed flag. A nil hook binds
// gatestate.RefuseObligations, so an obligated action refuses with zero
// writes. Registration fails before changing the registry when the descriptor
// is missing or already bound.
func BindNodeTransition(registry *Registry, svc NodeTransitionService, hook gatestate.ObligationHook) error {
	if registry == nil {
		return fmt.Errorf("nil node transition service or registry")
	}
	handler, err := NodeTransitionHandler(svc, hook)
	if err != nil {
		return err
	}
	return registry.Register(service.NodeTransitionMethod, handler)
}

func nodeTransitionNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

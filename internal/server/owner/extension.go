package owner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
)

// StopMethod is the public keyed stop method.
const StopMethod = "identity.stop"

// minStatusSecret is the minimum length of a caller-supplied status secret.
const minStatusSecret = 32

// stopExtension binds identity.stop on the owner's fixed composition.
type stopExtension struct {
	owner *Owner
}

// BindHost registers identity.stop. The method needs its catalog descriptor;
// without it the composition refuses construction.
func (e stopExtension) BindHost(_ context.Context, binding *authzrpc.HostBinding) error {
	if binding == nil || binding.Registry == nil {
		return errors.New("owner: identity.stop needs the host registry")
	}
	if binding.Fence != e.owner.fence {
		return errors.New("owner: identity.stop must bind on the owner's own fence")
	}
	if binding.Domain == nil {
		return errors.New("owner: the composition has no domain service")
	}
	e.owner.domain = binding.Domain
	return binding.Registry.Register(StopMethod, e.owner.handleStop)
}

// stopParams is the closed identity.stop parameter object. The transport
// metadata member is validated by the dispatcher and carried in call.Meta.
type stopParams struct {
	StatusSecret string          `json:"statusSecret,omitempty"`
	Meta         json.RawMessage `json:"_meta,omitempty"`
}

// handleStop stops the caller's own presented credential. The target is the
// credential the transport authenticated for this request; no parameter can
// name another key or actor.
func (o *Owner) handleStop(ctx context.Context, call rpc.Call) (any, error) {
	keys := publication.KeysFrom(ctx)
	if len(keys) != 1 || call.Principal.Kind == "" || call.Principal.Kind == "anonymous" {
		return nil, &model.Error{Message: "identity.stop needs an authenticated credential", Data: model.ErrorData{Code: "unauthenticated"}}
	}
	var params stopParams
	if len(bytes.TrimSpace(call.Params)) != 0 {
		decoder := json.NewDecoder(bytes.NewReader(call.Params))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&params); err != nil {
			return nil, &model.Error{Message: "invalid identity.stop params", Data: model.ErrorData{Code: "invalid_params"}}
		}
	}
	if params.StatusSecret != "" && len(params.StatusSecret) < minStatusSecret {
		return nil, &model.Error{Message: "statusSecret is too short", Data: model.ErrorData{Code: "invalid_params"}}
	}
	if call.Meta.IdempotencyKey == "" {
		return nil, &model.Error{Message: "identity.stop requires an idempotency key", Data: model.ErrorData{Code: "invalid_params"}}
	}
	status, err := o.Stop(ctx, StopRequest{
		RequestID: call.Meta.IdempotencyKey, Class: ClassSelf, Key: keys[0], Lifetime: LifetimeCredential,
		Initiator: call.Principal, StatusVerifier: StatusVerifier(params.StatusSecret),
	})
	switch {
	case err == nil:
		return status, nil
	case errors.Is(err, ErrInvalidStop):
		return nil, &model.Error{Message: "invalid identity.stop request", Data: model.ErrorData{Code: "invalid_params"}}
	case errors.Is(err, ErrIssuerNamespace):
		return nil, &model.Error{Message: "identity.stop is not authorized for this key", Data: model.ErrorData{Code: "forbidden"}}
	case errors.Is(err, ErrStopConflict):
		return nil, &model.Error{Message: "identity.stop request conflicts with the recorded stop", Data: model.ErrorData{Code: "idempotency_key_reused"}}
	case errors.Is(err, ErrNotStarted):
		return nil, &model.Error{Message: "owner term is not open", Data: model.ErrorData{Code: "lease_not_held", Retryable: true}}
	case errors.Is(err, ErrContinuity):
		return nil, &model.Error{Message: "owner admission is latched", Data: model.ErrorData{Code: "lease_not_held", Hint: "floor continuity fault; the local deny is durable", Retryable: true}}
	case errors.Is(err, publication.ErrDeadline), errors.Is(err, publication.ErrLatched), errors.Is(err, publication.ErrNotServing):
		return nil, &model.Error{Message: "stop publication refused", Data: model.ErrorData{Code: "busy", Hint: "stop " + publication.Reason(err), Retryable: true}}
	default:
		return nil, err
	}
}

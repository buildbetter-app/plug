package pipeline

import (
	"context"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
)

type obligationHookKey struct{}

// WithObligationHook binds the trusted obligation hook for one typed-action
// write. Only the node.transition route sets it, from its host composition;
// no RPC input can select or replace it. Without it, an action that declares
// an obligation refuses with the typed precondition refusal (the default
// gatestate.RefuseObligations behavior).
func WithObligationHook(ctx context.Context, hook gatestate.ObligationHook) context.Context {
	if hook == nil {
		return ctx
	}
	return context.WithValue(ctx, obligationHookKey{}, hook)
}

// obligationHookFrom returns the bound hook or the refusing default.
func obligationHookFrom(ctx context.Context) gatestate.ObligationHook {
	if hook, ok := ctx.Value(obligationHookKey{}).(gatestate.ObligationHook); ok && hook != nil {
		return hook
	}
	return gatestate.RefuseObligations{}
}

package port

import (
	"context"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// NodeWriteReceipt identifies a single ordinary Writer receipt observed under
// the caller's idempotency namespace. It cannot be supplied in RPC metadata.
type NodeWriteReceipt struct {
	Incarnation, RequestHash, AttemptID string
	Revision                            model.Revision
	Principal, Agent, Method, Key       string
}

type nodeReplayContextKey struct{}
type nodeReplayConstraint struct {
	receipt NodeWriteReceipt
	refusal error
}

func WithNodeWriteReplay(ctx context.Context, receipt NodeWriteReceipt, refusal error) context.Context {
	if refusal == nil {
		refusal = &model.Error{Data: model.ErrorData{Code: "not_found"}}
	}
	return context.WithValue(ctx, nodeReplayContextKey{}, nodeReplayConstraint{receipt, refusal})
}
func NodeWriteReplay(ctx context.Context) (NodeWriteReceipt, error, bool) {
	v, ok := ctx.Value(nodeReplayContextKey{}).(nodeReplayConstraint)
	return v.receipt, v.refusal, ok
}

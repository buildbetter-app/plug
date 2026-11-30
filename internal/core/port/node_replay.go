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

// HeartbeatNodeAddress binds a public spelling to the selected ledger. A
// retirement makes this request replay-only at the checkpoint owner.
type HeartbeatNodeAddress struct {
	Slug, Incarnation string
	Retirement        error
}
type heartbeatNodeAddressKey struct{}

func WithHeartbeatNodeAddress(ctx context.Context, address HeartbeatNodeAddress) context.Context {
	return context.WithValue(ctx, heartbeatNodeAddressKey{}, address)
}
func HeartbeatAddress(ctx context.Context) (HeartbeatNodeAddress, bool) {
	address, ok := ctx.Value(heartbeatNodeAddressKey{}).(HeartbeatNodeAddress)
	return address, ok
}

type workflowNodeReplayKey struct{}
type workflowNodeReplay struct {
	incarnation string
	refusal     error
}

// WithWorkflowNodeReplay confines a retired alias to the provider's retained
// response at this incarnation. Neither the provider nor the ordinary Writer
// may turn a missing or mismatched receipt into a fresh mutation.
func WithWorkflowNodeReplay(ctx context.Context, incarnation string, refusal error) context.Context {
	return context.WithValue(ctx, workflowNodeReplayKey{}, workflowNodeReplay{incarnation, refusal})
}
func WorkflowNodeReplay(ctx context.Context) (string, error) {
	v, _ := ctx.Value(workflowNodeReplayKey{}).(workflowNodeReplay)
	return v.incarnation, v.refusal
}

type workflowCloseScopeKey struct{}

// WithWorkflowCloseScope pins the host-authorized membership for a native
// close. The detached policy rechecks it before the provider publishes it.
func WithWorkflowCloseScope(ctx context.Context, scope model.ScopeSelector) context.Context {
	return context.WithValue(ctx, workflowCloseScopeKey{}, scope)
}

func WorkflowCloseScope(ctx context.Context) (model.ScopeSelector, bool) {
	scope, ok := ctx.Value(workflowCloseScopeKey{}).(model.ScopeSelector)
	return scope, ok
}

type workflowReplayObserverKey struct{}

// WithWorkflowReplayObserver carries response-only replay metadata from
// provider methods that return a Commit without an outcome wrapper.
func WithWorkflowReplayObserver(ctx context.Context, observe func()) context.Context {
	return context.WithValue(ctx, workflowReplayObserverKey{}, observe)
}

func ObserveWorkflowReplay(ctx context.Context) {
	if observe, ok := ctx.Value(workflowReplayObserverKey{}).(func()); ok {
		observe()
	}
}

package v1attestcompose

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// maxHeldPlans bounds the plans one hook holds between the two phases. When
// a new request arrives at the bound, the oldest held plan is dropped first.
const maxHeldPlans = 1024

// decisionConsumer is the part of *gateattest.DecisionConsumer the hook
// uses. Unit tests put a recorder in its place; host composition and the
// cells always use the real consumer (NewObligationHook).
type decisionConsumer interface {
	Plan(ctx context.Context, use gateattest.DecisionUse) (*gateattest.ConsumePlan, error)
	Consume(ctx context.Context, tx driver.WriteTx, plan *gateattest.ConsumePlan) (gateattest.ConsumptionReceipt, error)
}

var _ decisionConsumer = (*gateattest.DecisionConsumer)(nil)

// ObligationHook is the ordinary leaf's two-phase gatestate.ObligationHook,
// backed by the attestation track's DecisionConsumer. With it bound to
// node.transition (authzrpc.V1OrdinaryExtension.Obligations), an obligated
// action such as release deploy needs the exact successful decision of its
// sealed gate and epoch, and consumes it once.
//
// PlanObligation runs before the action's write transaction. It asks the
// consumer to plan: resolve the subject's sealed gate and epoch, read the
// sealed instance, the decision and the consumption key, check that the
// decision matches the action (gate, epoch, subject, action, policy and its
// digest, workload commitment), that it is a success, that it was not
// consumed, and that the sealed policy still holds over the contributors
// still live. A lapsed contributor refuses the plan only when the policy no
// longer holds without it (owner finding P-2); the consumer re-evaluates the
// sealed policy, resolved through the same Policies adapter as the writer.
// The plan's lock requests are returned to the pipeline, which joins them
// to its single lock set. Any refusal is returned unchanged
// (precondition_failed, details.reason obligation_unsatisfied, with a
// class) and no plan is added.
//
// ConsumeObligation runs inside the same attempt's write transaction, after
// the locks and Head. It reads nothing through the store: the consumer
// checks the plan again, guards every fact the plan relied on at the
// generation it saw, and stages the consumption record at generation zero.
// So at most one commit can ever consume a decision; a second one fails at
// commit with driver.ErrCheckpointConflict, and its next attempt is refused
// as consumed while planning.
//
// The hook interface passes no handle from PlanObligation to
// ConsumeObligation (request R2), so the hook keeps its plans in a table
// keyed by the request's JSON. The pipeline passes the same request value
// to both phases of one attempt, and equal JSON means an equal decision use,
// so any plan held under a key is valid for any attempt with that key. The
// rules:
//
//   - a plan is put under its key; a newer plan replaces an older one;
//   - ConsumeObligation takes the plan, which removes it; nothing else
//     removes a plan, except dropping the oldest at maxHeldPlans;
//   - nothing is tied to a context, a timer or a callback, so a dry run (it
//     plans and never consumes) cannot remove the plan of a real attempt;
//   - a missing plan refuses with an error that wraps
//     driver.ErrCheckpointConflict, which the pipeline treats as a stale
//     attempt and plans again. Nothing is consumed.
//
// Only two concurrent real attempts with the same request can take each
// other's plan. The loser plans again; both need the same generation-zero
// consumption, so at most one of them can commit.
//
// The hook holds no package-level state and is safe for concurrent use.
type ObligationHook struct {
	consumer decisionConsumer
	plans    *planTable
}

var _ gatestate.ObligationHook = (*ObligationHook)(nil)

// NewObligationHook binds a hook to consumer, the attestation track's
// decision consumer over this host's storage, instances, principals and
// clock. A nil consumer is refused.
func NewObligationHook(consumer *gateattest.DecisionConsumer) (*ObligationHook, error) {
	if consumer == nil {
		return nil, errors.New("v1attestcompose: the obligation hook needs the attestation decision consumer")
	}
	return newObligationHook(consumer)
}

// newObligationHook binds a hook to any decision consumer. Only unit tests
// call it directly.
func newObligationHook(consumer decisionConsumer) (*ObligationHook, error) {
	if nilDependency(consumer) {
		return nil, errors.New("v1attestcompose: the obligation hook needs the attestation decision consumer")
	}
	return &ObligationHook{consumer: consumer, plans: newPlanTable(maxHeldPlans)}, nil
}

func (h *ObligationHook) ready() error {
	if h == nil || nilDependency(h.consumer) || h.plans == nil {
		return errors.New("v1attestcompose: the obligation hook is not constructed")
	}
	return nil
}

// PlanObligation plans the consumption of req's sealed decision before the
// write transaction and returns the read-fact locks the action must hold:
// share on the sealed instance, the subject index, the decision and every
// positive contributor's facts, update on the consumption key. The pinned
// graph snapshot is not used: every fact the consumer needs lives in the
// checkpoint plane, which it reads through the store before the
// transaction. A refusal is returned unchanged and adds no plan.
func (h *ObligationHook) PlanObligation(ctx context.Context, _ gatestate.TxReader, req gatestate.ObligationRequest) ([]driver.LockRequest, error) {
	if err := h.ready(); err != nil {
		return nil, err
	}
	key, err := planKey(req)
	if err != nil {
		return nil, err
	}
	plan, err := h.consumer.Plan(ctx, decisionUse(req))
	if err != nil {
		return nil, err
	}
	if plan == nil {
		return nil, errors.New("v1attestcompose: the decision consumer returned no plan")
	}
	h.plans.put(key, plan)
	return plan.LockRequests(), nil
}

// ConsumeObligation takes the plan held for req and consumes it inside tx,
// which already holds the planned locks and Head. It reads nothing through
// the store. The receipt names the sealed instance, the decision key and
// the consumption key; the pipeline treats it as advisory. With no plan
// held for req it consumes nothing and returns an error wrapping
// driver.ErrCheckpointConflict, so the pipeline plans the action again.
func (h *ObligationHook) ConsumeObligation(ctx context.Context, tx driver.WriteTx, req gatestate.ObligationRequest) (gatestate.ObligationReceipt, error) {
	if err := h.ready(); err != nil {
		return gatestate.ObligationReceipt{}, err
	}
	key, err := planKey(req)
	if err != nil {
		return gatestate.ObligationReceipt{}, err
	}
	plan, ok := h.plans.take(key)
	if !ok {
		return gatestate.ObligationReceipt{}, fmt.Errorf("v1attestcompose: no planned obligation for this attempt: %w", driver.ErrCheckpointConflict)
	}
	receipt, err := h.consumer.Consume(ctx, tx, plan)
	if err != nil {
		return gatestate.ObligationReceipt{}, err
	}
	return gatestate.ObligationReceipt{Instance: receipt.Instance, DecisionKey: receipt.DecisionKey, ConsumptionKey: receipt.ConsumptionKey}, nil
}

// decisionUse is the trusted decision use of one obligation request. The
// method is node.transition: the pipeline asks for an obligation only for
// that method, and the consumption record keeps it.
func decisionUse(req gatestate.ObligationRequest) gateattest.DecisionUse {
	return gateattest.DecisionUse{
		Subject: req.Subject, Action: req.Action, Policy: req.Policy, PolicyDigest: req.PolicyDigest,
		Method: pipeline.TypedActionMethod, Actor: req.Actor,
	}
}

// planKey validates req and returns its table key, the request's JSON.
// encoding/json writes struct members in declaration order and map keys
// sorted, so equal requests get equal keys. A request the pipeline could
// not have built is an internal error, never a retry.
func planKey(req gatestate.ObligationRequest) (string, error) {
	if err := req.Validate(); err != nil {
		return "", fmt.Errorf("v1attestcompose: invalid obligation request: %w", err)
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("v1attestcompose: encode the obligation request: %w", err)
	}
	return string(encoded), nil
}

// planTable holds planned consumptions between the two phases, keyed by
// request JSON, oldest first. It has a fixed bound and no timers.
type planTable struct {
	mu    sync.Mutex
	limit int
	order *list.List               // of *heldPlan, oldest first
	index map[string]*list.Element // key -> element of order
}

type heldPlan struct {
	key  string
	plan *gateattest.ConsumePlan
}

func newPlanTable(limit int) *planTable {
	if limit < 1 {
		limit = 1
	}
	return &planTable{limit: limit, order: list.New(), index: map[string]*list.Element{}}
}

// put holds plan under key. A held key gets the new plan and becomes the
// newest entry. A new key at the bound first drops the oldest entry.
func (t *planTable) put(key string, plan *gateattest.ConsumePlan) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if element, ok := t.index[key]; ok {
		element.Value.(*heldPlan).plan = plan
		t.order.MoveToBack(element)
		return
	}
	for t.order.Len() >= t.limit {
		oldest := t.order.Front()
		t.order.Remove(oldest)
		delete(t.index, oldest.Value.(*heldPlan).key)
	}
	t.index[key] = t.order.PushBack(&heldPlan{key: key, plan: plan})
}

// take returns the plan held under key and removes it.
func (t *planTable) take(key string) (*gateattest.ConsumePlan, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	element, ok := t.index[key]
	if !ok {
		return nil, false
	}
	t.order.Remove(element)
	delete(t.index, key)
	return element.Value.(*heldPlan).plan, true
}

// size is the number of held plans.
func (t *planTable) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.order.Len()
}

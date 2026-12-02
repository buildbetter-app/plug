package gateattest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// DecisionConsumer verifies and consumes, exactly once, the sealed
// successful decision an obligated subject action requires. The owner wires
// it into the ordinary track's two-phase obligation hook for the guarded
// action (deploy in V1):
//
//  1. Plan runs before the action's write transaction. It resolves the
//     action's sealed gate and epoch through the subject index, reads the
//     sealed instance, the epoch's decision, the consumption key and the
//     current state of every positive contributor the decision counted,
//     refuses an action the decision cannot authorize, and returns the
//     plan, whose lock requests the action joins to its single lock set:
//     share on the instance, the subject index, the decision and the
//     contributors' facts, update on the consumption key.
//  2. Consume runs in the action's driver.WriteTx after the action acquired
//     the union of locks and took Head. It reads nothing through the store
//     (V1 forbids store reads inside a write transaction): it verifies the
//     planned decision against the action again, guards every relied-on fact
//     at its planned generation, rechecks the contributors' liveness at the
//     consumption instant and stages the consumption record at generation
//     zero. The record publishes atomically with the action's commit; a
//     fact that changed since planning (another consumption included) fails
//     that commit with driver.ErrCheckpointConflict and publishes nothing.
//
// It never commits, rolls back or locks. Refusals are precondition_failed
// with details.reason obligation_unsatisfied and a details.class, the
// ordinary track's obligation refusal shape, and write nothing.
type DecisionConsumer struct {
	ports ConsumerPorts
}

// ConsumerPorts is the complete composition of a DecisionConsumer. Every
// port is mandatory.
type ConsumerPorts struct {
	Storage    Storage
	Instances  Instances
	Principals Principals
	Clock      Clock
}

// Validate refuses a composition with any nil port, including a typed nil
// pointer or function behind an interface.
func (p ConsumerPorts) Validate() error {
	var missing []string
	for _, port := range []struct {
		name  string
		value any
	}{
		{"Storage", p.Storage}, {"Instances", p.Instances}, {"Principals", p.Principals}, {"Clock", p.Clock},
	} {
		if isNil(port.value) {
			missing = append(missing, port.name)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("%w: %s", ErrNoPort, strings.Join(missing, ", "))
	}
	return nil
}

// NewDecisionConsumer binds a consumer to its ports. A nil port refuses
// construction: there is no default for any of them.
func NewDecisionConsumer(ports ConsumerPorts) (*DecisionConsumer, error) {
	if err := ports.Validate(); err != nil {
		return nil, err
	}
	return &DecisionConsumer{ports: ports}, nil
}

// DecisionUse names one obligated subject action about to consume its
// gate's sealed decision. Every member is trusted host context the action
// writer derives from the installed ontology, the stored subject and the
// authenticated principal (the ordinary track's ObligationRequest), never
// request input. Method is the action writer's method and Actor the
// action's authenticated principal; the consumption record keeps the actor
// without caveats.
type DecisionUse struct {
	Subject      model.Ref
	Action       string
	Policy       string
	PolicyDigest string
	Method       string
	Actor        model.PrincipalRef
}

// validate checks the trusted context and returns the persisted actor. A
// malformed use is an internal error, never a refusal.
func (u DecisionUse) validate() (model.PrincipalRef, error) {
	if err := branchZeroNode(u.Subject); err != nil {
		return model.PrincipalRef{}, fmt.Errorf("gateattest: decision use subject %v", err)
	}
	for name, value := range map[string]string{"action": u.Action, "policy": u.Policy} {
		if !validKey(value) {
			return model.PrincipalRef{}, fmt.Errorf("gateattest: decision use %s %q is not a valid key", name, value)
		}
	}
	if !validText(u.PolicyDigest) || !validText(u.Method) {
		return model.PrincipalRef{}, errors.New("gateattest: a decision use names its policy digest and its method")
	}
	actor, err := PersistedPrincipal(u.Actor)
	if err != nil {
		return model.PrincipalRef{}, fmt.Errorf("gateattest: decision use actor: %v", err)
	}
	if err := validatePersistedPrincipal(actor); err != nil {
		return model.PrincipalRef{}, fmt.Errorf("gateattest: decision use actor: %v", err)
	}
	return actor, nil
}

// ConsumePlan is the pre-transaction observation of one consumption. Its
// zero value is not usable; obtain one from DecisionConsumer.Plan and hand
// it to Consume in the same action attempt.
type ConsumePlan struct {
	use            DecisionUse
	actor          model.PrincipalRef
	subject        model.Ref
	gate           model.Ref
	epoch          uint64
	subjectGen     uint64
	instance       gatestate.Instance
	instanceGen    uint64
	decisionKey    string
	decisionGen    uint64
	decision       *Decision
	consumptionKey string
	consumptionGen uint64
	contributors   []Contributor
	locks          []driver.LockRequest
}

// LockRequests returns the plan's sorted read-fact locks: share on the
// sealed instance, the subject index, the decision and every positive
// contributor's facts, update on the consumption key. The action writer
// merges them into its single lock set before Head.
func (p *ConsumePlan) LockRequests() []driver.LockRequest {
	if p == nil {
		return nil
	}
	return append([]driver.LockRequest(nil), p.locks...)
}

// Gate returns the planned gate.
func (p *ConsumePlan) Gate() model.Ref { return p.gate }

// Epoch returns the planned gate epoch.
func (p *ConsumePlan) Epoch() uint64 { return p.epoch }

// DecisionKey returns the checkpoint key of the planned decision.
func (p *ConsumePlan) DecisionKey() string { return p.decisionKey }

// ConsumptionKey returns the checkpoint key the consumption is staged at.
func (p *ConsumePlan) ConsumptionKey() string { return p.consumptionKey }

// ConsumptionReceipt names the exact sealed decision a consumption verified
// and the record it staged. Instance, DecisionKey and ConsumptionKey map to
// the ordinary track's ObligationReceipt.
type ConsumptionReceipt struct {
	Instance       gatestate.Instance
	DecisionKey    string
	ConsumptionKey string
	Decision       Decision
	Consumption    Consumption
}

// Plan resolves and verifies, before the action's write transaction, the
// sealed decision use names, and returns the plan Consume decides from. It
// refuses with the obligation refusal, writing nothing, when the subject
// action has no sealed gate or the epoch no decision (decision_missing),
// the sealed instance or decision does not match the action
// (mismatch), the decision is not a success (decision_failed), it was
// already consumed (consumed), or a positive contributor the decision
// counted is no longer live (positive_lapsed).
func (c *DecisionConsumer) Plan(ctx context.Context, use DecisionUse) (*ConsumePlan, error) {
	if c == nil || c.ports.Validate() != nil {
		return nil, fmt.Errorf("%w: the decision consumer is not constructed", ErrNoPort)
	}
	actor, err := use.validate()
	if err != nil {
		return nil, err
	}
	now := c.ports.Clock().UTC()
	if now.IsZero() {
		return nil, errors.New("gateattest: the clock returned no instant")
	}
	subject := normalizeRef(use.Subject)
	binding, found, err := c.ports.Instances.ForSubject(ctx, subject, use.Action)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, RefuseObligation(ObligationDecisionMissing)
	}
	if branchZeroNode(binding.Gate) != nil || binding.Epoch == 0 || binding.Epoch > MaxExactInteger || binding.Generation == 0 {
		return nil, errors.New("gateattest: the instances port returned an invalid subject gate binding")
	}
	gate := normalizeRef(binding.Gate)
	instance, instanceGen, found, err := c.ports.Instances.Instance(ctx, gate)
	if err != nil {
		return nil, err
	}
	if !found || instanceGen == 0 {
		return nil, errors.New("gateattest: the subject index names a gate without a sealed instance")
	}
	if instance.Validate() != nil || !sameRef(normalizeRef(instance.Gate), gate) {
		return nil, errors.New("gateattest: the instances port returned an inconsistent sealed instance")
	}
	p := &ConsumePlan{use: use, actor: actor, subject: subject, gate: gate, epoch: binding.Epoch, subjectGen: binding.Generation,
		instance: instance, instanceGen: instanceGen}
	if p.decisionKey, err = DecisionKey(gate, binding.Epoch); err != nil {
		return nil, err
	}
	if p.consumptionKey, err = ConsumptionKey(subject, use.Action, gate, binding.Epoch); err != nil {
		return nil, err
	}
	cp, err := c.ports.Storage.Peek(ctx, p.decisionKey)
	if err != nil {
		return nil, err
	}
	if p.decisionGen = cp.Generation; cp.Generation != 0 {
		decision, err := decodeAt(p.decisionKey, cp.Payload, DecodeDecision)
		if err != nil {
			return nil, err
		}
		p.decision = &decision
	}
	if cp, err = c.ports.Storage.Peek(ctx, p.consumptionKey); err != nil {
		return nil, err
	}
	p.consumptionGen = cp.Generation
	if err := p.verify(); err != nil {
		return nil, err
	}
	sets := [][]driver.LockRequest{}
	add := func(set []driver.LockRequest, err error) error {
		if err != nil {
			return err
		}
		sets = append(sets, set)
		return nil
	}
	for _, o := range p.decision.Observations {
		if !o.Live {
			continue
		}
		contributor, err := c.ports.Principals.Contributor(ctx, o.Identity, now)
		if err != nil {
			return nil, err
		}
		if err := contributor.Validate(); err != nil || !reflect.DeepEqual(contributor.Identity.normalized(), o.Identity.normalized()) {
			return nil, errors.New("gateattest: the principals port resolved an invalid positive contributor")
		}
		if !contributor.Active || !now.Before(contributor.ExpiresAt) {
			return nil, RefuseObligation(ObligationPositiveLapsed)
		}
		p.contributors = append(p.contributors, contributor)
		if err := add(c.ports.Principals.IdentityLockRequests(o.Identity)); err != nil {
			return nil, err
		}
	}
	if err := add(c.ports.Instances.LockRequests(gate)); err != nil {
		return nil, err
	}
	if err := add(c.ports.Instances.SubjectLockRequests(subject)); err != nil {
		return nil, err
	}
	decisionLock, err := c.ports.Storage.LockRequest(p.decisionKey, driver.LockShare)
	if err := add([]driver.LockRequest{decisionLock}, err); err != nil {
		return nil, err
	}
	consumptionLock, err := c.ports.Storage.LockRequest(p.consumptionKey, driver.LockUpdate)
	if err := add([]driver.LockRequest{consumptionLock}, err); err != nil {
		return nil, err
	}
	if p.locks, err = MergeLocks(sets...); err != nil {
		return nil, err
	}
	return p, nil
}

// verify decides, from the planned observation alone, whether the sealed
// decision authorizes the action: the sealed instance is the action's
// (subject, action, policy and digest, gate and epoch); the decision exists,
// belongs to that instance and its workload, and is a success; and it was
// not consumed.
func (p *ConsumePlan) verify() error {
	use, instance := p.use, p.instance
	if !sameRef(normalizeRef(instance.Subject), p.subject) || instance.Action != use.Action || instance.Policy != use.Policy ||
		instance.PolicyDigest != use.PolicyDigest || instance.Epoch != p.epoch || !sameRef(normalizeRef(instance.Gate), p.gate) {
		return RefuseObligation(ObligationMismatch)
	}
	if p.decisionGen == 0 || p.decision == nil {
		return RefuseObligation(ObligationDecisionMissing)
	}
	d := p.decision
	if !sameRef(normalizeRef(d.Gate), p.gate) || d.Epoch != p.epoch || !sameRef(normalizeRef(d.Subject), p.subject) ||
		d.Action != instance.Action || d.Policy != instance.Policy || d.PolicyDigest != instance.PolicyDigest ||
		d.WorkloadCommitment != instance.WorkloadCommitment {
		return RefuseObligation(ObligationMismatch)
	}
	if d.Outcome != OutcomeSuccess {
		return RefuseObligation(ObligationDecisionFailed)
	}
	if p.consumptionGen != 0 {
		return RefuseObligation(ObligationConsumed)
	}
	return nil
}

// Consume runs under the action's locks after Head and reads nothing
// through the store. It verifies the planned decision against the action
// again, guards the subject index, the sealed instance and the decision at
// their planned generations, requires every planned positive contributor
// to be live at the consumption instant (guarding the facts that decide
// it), and stages the consumption record at generation zero, so a second
// consumption of the same decision can never publish. It never commits,
// rolls back or locks; any error leaves the action to roll back with
// nothing published.
func (c *DecisionConsumer) Consume(ctx context.Context, tx driver.WriteTx, plan *ConsumePlan) (ConsumptionReceipt, error) {
	if c == nil || c.ports.Validate() != nil {
		return ConsumptionReceipt{}, fmt.Errorf("%w: the decision consumer is not constructed", ErrNoPort)
	}
	if plan == nil || plan.locks == nil || plan.decisionKey == "" || plan.consumptionKey == "" {
		return ConsumptionReceipt{}, errors.New("gateattest: consume needs a plan from DecisionConsumer.Plan")
	}
	if isNil(tx) {
		return ConsumptionReceipt{}, errors.New("gateattest: consume needs the action's write transaction")
	}
	now := c.ports.Clock().UTC()
	if now.IsZero() {
		return ConsumptionReceipt{}, errors.New("gateattest: the clock returned no instant")
	}
	if err := plan.verify(); err != nil {
		return ConsumptionReceipt{}, err
	}
	if err := c.ports.Instances.RecheckSubject(ctx, tx, plan.subject, plan.subjectGen); err != nil {
		return ConsumptionReceipt{}, err
	}
	if err := c.ports.Instances.Recheck(ctx, tx, plan.gate, plan.instanceGen); err != nil {
		return ConsumptionReceipt{}, err
	}
	if err := c.ports.Storage.Expect(ctx, tx, plan.decisionKey, plan.decisionGen); err != nil {
		return ConsumptionReceipt{}, err
	}
	for _, contributor := range plan.contributors {
		live, err := c.ports.Principals.Live(ctx, tx, contributor, now)
		if err != nil {
			return ConsumptionReceipt{}, err
		}
		if !live {
			return ConsumptionReceipt{}, RefuseObligation(ObligationPositiveLapsed)
		}
	}
	consumption := Consumption{
		Subject: plan.subject, Action: plan.use.Action, Gate: plan.gate, Epoch: plan.epoch, DecisionKey: plan.decisionKey,
		WorkloadCommitment: plan.instance.WorkloadCommitment, ConsumedAt: now, Method: plan.use.Method, Actor: plan.actor,
	}
	payload, err := EncodeConsumption(consumption)
	if err != nil {
		return ConsumptionReceipt{}, err
	}
	if err := c.ports.Storage.Stage(ctx, tx, plan.consumptionKey, plan.consumptionGen, payload); err != nil {
		return ConsumptionReceipt{}, err
	}
	return ConsumptionReceipt{
		Instance: plan.instance, DecisionKey: plan.decisionKey, ConsumptionKey: plan.consumptionKey,
		Decision: *plan.decision, Consumption: consumption.normalized(),
	}, nil
}

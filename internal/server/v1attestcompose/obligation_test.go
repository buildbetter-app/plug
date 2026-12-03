package v1attestcompose

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// recordingConsumer stands in for the decision consumer in the plan table
// tests. Each Plan returns a new plan value and every call is recorded. It
// never reads or writes a store. The store-backed test below uses the real
// consumer.
type recordingConsumer struct {
	mu       sync.Mutex
	planErr  error
	nilPlan  bool
	receipt  gateattest.ConsumptionReceipt
	uses     []gateattest.DecisionUse
	plans    []*gateattest.ConsumePlan
	consumed []*gateattest.ConsumePlan
}

func (r *recordingConsumer) Plan(_ context.Context, use gateattest.DecisionUse) (*gateattest.ConsumePlan, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.uses = append(r.uses, use)
	if r.planErr != nil {
		return nil, r.planErr
	}
	if r.nilPlan {
		return nil, nil
	}
	plan := &gateattest.ConsumePlan{}
	r.plans = append(r.plans, plan)
	return plan, nil
}

func (r *recordingConsumer) Consume(_ context.Context, _ driver.WriteTx, plan *gateattest.ConsumePlan) (gateattest.ConsumptionReceipt, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.consumed = append(r.consumed, plan)
	return r.receipt, nil
}

func (r *recordingConsumer) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.uses), len(r.consumed)
}

// unitObligationRequest is the trusted request node.transition builds for
// deploy of instance's subject, planned on subject revision revision.
func unitObligationRequest(instance gatestate.Instance, revision uint64) gatestate.ObligationRequest {
	return gatestate.ObligationRequest{
		Subject: instance.Subject, SubjectType: "release", Action: "deploy", Policy: "deploy_review", PolicyDigest: V1DeployReviewDigest,
		Relation: "review_gate", FromStatus: "staged", ToStatus: "shipped", Actor: unitAuthor(), SubjectRevision: model.Natural64(revision),
	}
}

// requireObligationRefusal requires exactly the obligation refusal of
// class: precondition_failed, details {reason: obligation_unsatisfied,
// class}, not retryable, and recognized by the ordinary leaf.
func requireObligationRefusal(t *testing.T, step string, err error, class gateattest.ObligationClass) {
	t.Helper()
	var failure *model.Error
	if !errors.As(err, &failure) || failure == nil {
		t.Fatalf("%s: want the %s obligation refusal, got %v", step, class, err)
	}
	want := map[string]any{"reason": gatestate.ObligationReason, "class": string(class)}
	if failure.Data.Code != gatestate.ObligationErrorCode || !failure.NotRetryable || !reflect.DeepEqual(failure.Data.Details, want) || !gatestate.IsObligationUnsatisfied(err) {
		t.Fatalf("%s: refusal %+v (not retryable %t), want %s with details %v", step, failure.Data, failure.NotRetryable, gatestate.ObligationErrorCode, want)
	}
}

func newRecordingHook(t *testing.T) (*ObligationHook, *recordingConsumer) {
	t.Helper()
	consumer := &recordingConsumer{}
	hook, err := newObligationHook(consumer)
	if err != nil {
		t.Fatal(err)
	}
	return hook, consumer
}

func TestNewObligationHookRefusesAMissingConsumer(t *testing.T) {
	if hook, err := NewObligationHook(nil); err == nil || hook != nil {
		t.Fatalf("a nil consumer was accepted: %v", err)
	}
	if hook, err := newObligationHook(nil); err == nil || hook != nil {
		t.Fatalf("an absent consumer was accepted: %v", err)
	}
	var typed *recordingConsumer
	if hook, err := newObligationHook(typed); err == nil || hook != nil {
		t.Fatalf("a typed nil consumer was accepted: %v", err)
	}
	req := unitObligationRequest(unitSealedInstance(), 5)
	for name, hook := range map[string]*ObligationHook{"nil": nil, "zero": {}} {
		if _, err := hook.PlanObligation(context.Background(), nil, req); err == nil {
			t.Fatalf("%s hook planned", name)
		}
		if _, err := hook.ConsumeObligation(context.Background(), nil, req); err == nil || errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("%s hook consumed or asked for a replan: %v", name, err)
		}
	}
}

func TestObligationHookMapsTheRequestAndTheReceipt(t *testing.T) {
	hook, consumer := newRecordingHook(t)
	instance := unitSealedInstance()
	consumer.receipt = gateattest.ConsumptionReceipt{
		Instance: instance, DecisionKey: "gate/decision/example", ConsumptionKey: "gate/consumption/example",
		Decision: gateattest.Decision{Action: "deploy"}, Consumption: gateattest.Consumption{Action: "deploy"},
	}
	req := unitObligationRequest(instance, 5)
	if _, err := hook.PlanObligation(context.Background(), nil, req); err != nil {
		t.Fatal(err)
	}
	want := gateattest.DecisionUse{
		Subject: req.Subject, Action: "deploy", Policy: "deploy_review", PolicyDigest: V1DeployReviewDigest,
		Method: "node.transition", Actor: unitAuthor(),
	}
	if len(consumer.uses) != 1 || !reflect.DeepEqual(consumer.uses[0], want) {
		t.Fatalf("decision use %+v, want %+v", consumer.uses, want)
	}
	receipt, err := hook.ConsumeObligation(context.Background(), nil, req)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(receipt, gatestate.ObligationReceipt{Instance: instance, DecisionKey: "gate/decision/example", ConsumptionKey: "gate/consumption/example"}) {
		t.Fatalf("receipt %+v does not carry the instance, decision key and consumption key", receipt)
	}
}

// TestObligationHookKeepsPlansUntilTaken is the interleaving a dry run
// makes: it plans under the same request and never consumes. Its plan
// replaces the real attempt's plan, which is equally valid, and nothing
// tied to a context removes a plan.
func TestObligationHookKeepsPlansUntilTaken(t *testing.T) {
	hook, consumer := newRecordingHook(t)
	req := unitObligationRequest(unitSealedInstance(), 5)
	real, cancelReal := context.WithCancel(context.Background())
	defer cancelReal()
	dry, cancelDry := context.WithCancel(context.Background())
	if _, err := hook.PlanObligation(real, nil, req); err != nil {
		t.Fatal(err)
	}
	if _, err := hook.PlanObligation(dry, nil, req); err != nil {
		t.Fatal(err)
	}
	cancelDry() // the dry run returned
	if got := hook.plans.size(); got != 1 {
		t.Fatalf("held plans %d after two plans of one request, want 1", got)
	}
	if _, err := hook.ConsumeObligation(real, nil, req); err != nil {
		t.Fatalf("the real attempt found no plan after the dry run: %v", err)
	}
	if len(consumer.consumed) != 1 || consumer.consumed[0] != consumer.plans[1] {
		t.Fatal("the real attempt did not consume the newest plan")
	}
	if got := hook.plans.size(); got != 0 {
		t.Fatalf("held plans %d after the take, want 0", got)
	}

	// Cancelling every context removes nothing.
	other := unitObligationRequest(unitSealedInstance(), 6)
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := hook.PlanObligation(ctx, nil, other); err != nil {
		t.Fatal(err)
	}
	cancel()
	cancelReal()
	if got := hook.plans.size(); got != 1 {
		t.Fatalf("held plans %d after cancelling the contexts, want 1", got)
	}
	if _, err := hook.ConsumeObligation(context.Background(), nil, other); err != nil {
		t.Fatalf("a plan disappeared with its context: %v", err)
	}
	if consumer.consumed[1] != consumer.plans[2] {
		t.Fatal("the take did not return the plan of that request")
	}
}

func TestObligationHookMissingPlanAsksForAReplan(t *testing.T) {
	hook, consumer := newRecordingHook(t)
	req := unitObligationRequest(unitSealedInstance(), 5)
	_, err := hook.ConsumeObligation(context.Background(), nil, req)
	if !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("a missing plan = %v, want an error wrapping driver.ErrCheckpointConflict", err)
	}
	if gatestate.IsObligationUnsatisfied(err) {
		t.Fatal("a missing plan was reported as a refusal instead of a replan")
	}
	// Plan, take, then take again: the plan is gone after its take.
	if _, err := hook.PlanObligation(context.Background(), nil, req); err != nil {
		t.Fatal(err)
	}
	if _, err := hook.ConsumeObligation(context.Background(), nil, req); err != nil {
		t.Fatal(err)
	}
	if _, err := hook.ConsumeObligation(context.Background(), nil, req); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("a second take = %v, want the replan error", err)
	}
	// A request that differs in any member has its own key.
	if _, err := hook.PlanObligation(context.Background(), nil, req); err != nil {
		t.Fatal(err)
	}
	moved := req
	moved.SubjectRevision = model.Natural64(6)
	if _, err := hook.ConsumeObligation(context.Background(), nil, moved); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("another request took this request's plan: %v", err)
	}
	if _, consumed := consumer.counts(); consumed != 1 {
		t.Fatalf("Consume ran %d times, want only the one held plan", consumed)
	}
}

func TestObligationHookPlanTableIsBoundedOldestFirst(t *testing.T) {
	hook, consumer := newRecordingHook(t)
	request := func(i int) gatestate.ObligationRequest {
		return unitObligationRequest(unitSealedInstance(), uint64(i+1))
	}
	for i := 0; i <= maxHeldPlans; i++ {
		if _, err := hook.PlanObligation(context.Background(), nil, request(i)); err != nil {
			t.Fatal(err)
		}
	}
	if got := hook.plans.size(); got != maxHeldPlans {
		t.Fatalf("held plans %d after %d requests, want the bound %d", got, maxHeldPlans+1, maxHeldPlans)
	}
	if _, err := hook.ConsumeObligation(context.Background(), nil, request(0)); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("the oldest plan was not dropped: %v", err)
	}
	for _, i := range []int{1, maxHeldPlans} {
		if _, err := hook.ConsumeObligation(context.Background(), nil, request(i)); err != nil {
			t.Fatalf("request %d lost its plan: %v", i, err)
		}
		if last := consumer.consumed[len(consumer.consumed)-1]; last != consumer.plans[i] {
			t.Fatalf("request %d took another request's plan", i)
		}
	}

	// Replacing a held key makes it the newest entry, so the next new key
	// drops the oldest other entry instead.
	hook, consumer = newRecordingHook(t)
	for i := 0; i < maxHeldPlans; i++ {
		if _, err := hook.PlanObligation(context.Background(), nil, request(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := hook.PlanObligation(context.Background(), nil, request(0)); err != nil {
		t.Fatal(err)
	}
	if _, err := hook.PlanObligation(context.Background(), nil, request(maxHeldPlans)); err != nil {
		t.Fatal(err)
	}
	if got := hook.plans.size(); got != maxHeldPlans {
		t.Fatalf("held plans %d, want %d", got, maxHeldPlans)
	}
	if _, err := hook.ConsumeObligation(context.Background(), nil, request(1)); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("request 1 should have been the oldest entry: %v", err)
	}
	if _, err := hook.ConsumeObligation(context.Background(), nil, request(0)); err != nil {
		t.Fatalf("the replaced key was dropped: %v", err)
	}
	if last := consumer.consumed[len(consumer.consumed)-1]; last != consumer.plans[maxHeldPlans] {
		t.Fatal("the replaced key did not hold its newest plan")
	}
}

func TestPlanTablePutTakeAndReplace(t *testing.T) {
	table := newPlanTable(3)
	a, b, c, d := &gateattest.ConsumePlan{}, &gateattest.ConsumePlan{}, &gateattest.ConsumePlan{}, &gateattest.ConsumePlan{}
	table.put("a", a)
	if got, ok := table.take("a"); !ok || got != a {
		t.Fatal("take did not return the plan put under its key")
	}
	if _, ok := table.take("a"); ok {
		t.Fatal("a plan survived its take")
	}
	table.put("a", a)
	table.put("a", b)
	if got, ok := table.take("a"); !ok || got != b || table.size() != 0 {
		t.Fatal("a second put did not replace the first plan")
	}
	table.put("a", a)
	table.put("b", b)
	table.put("c", c)
	table.put("a", d) // a becomes the newest
	table.put("e", c) // drops b, the oldest
	if _, ok := table.take("b"); ok {
		t.Fatal("the oldest entry was not dropped")
	}
	for key, want := range map[string]*gateattest.ConsumePlan{"a": d, "c": c, "e": c} {
		if got, ok := table.take(key); !ok || got != want {
			t.Fatalf("key %s lost its plan", key)
		}
	}
	if newPlanTable(0).limit != 1 {
		t.Fatal("a table must hold at least one plan")
	}
}

func TestPlanTableIsSafeForConcurrentUse(t *testing.T) {
	hook, consumer := newRecordingHook(t)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 32; i++ {
				req := unitObligationRequest(unitSealedInstance(), uint64(worker*1000+i+1))
				if _, err := hook.PlanObligation(context.Background(), nil, req); err != nil {
					errs <- err
					return
				}
				if _, err := hook.ConsumeObligation(context.Background(), nil, req); err != nil {
					errs <- err
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if planned, consumed := consumer.counts(); planned != 16*32 || consumed != 16*32 || hook.plans.size() != 0 {
		t.Fatalf("planned %d, consumed %d, held %d; want 512, 512, 0", planned, consumed, hook.plans.size())
	}
}

func TestObligationHookPassesPlanningRefusalsThrough(t *testing.T) {
	hook, consumer := newRecordingHook(t)
	req := unitObligationRequest(unitSealedInstance(), 5)
	refusal := gateattest.RefuseObligation(gateattest.ObligationDecisionMissing)
	consumer.planErr = refusal
	locks, err := hook.PlanObligation(context.Background(), nil, req)
	if err != refusal || locks != nil {
		t.Fatalf("a planning refusal = %v (locks %v), want it unchanged", err, locks)
	}
	requireObligationRefusal(t, "refused plan", err, gateattest.ObligationDecisionMissing)
	if hook.plans.size() != 0 {
		t.Fatal("a refused plan was held")
	}
	consumer.planErr, consumer.nilPlan = nil, true
	if _, err := hook.PlanObligation(context.Background(), nil, req); err == nil || hook.plans.size() != 0 {
		t.Fatalf("a consumer that returned no plan was accepted: %v", err)
	}
}

func TestObligationHookRefusesAnInvalidRequest(t *testing.T) {
	hook, consumer := newRecordingHook(t)
	good := unitObligationRequest(unitSealedInstance(), 5)
	for name, mutate := range map[string]func(*gatestate.ObligationRequest){
		"no subject":          func(r *gatestate.ObligationRequest) { r.Subject = model.Ref{} },
		"no policy digest":    func(r *gatestate.ObligationRequest) { r.PolicyDigest = "" },
		"self and relation":   func(r *gatestate.ObligationRequest) { r.Self = true },
		"no actor":            func(r *gatestate.ObligationRequest) { r.Actor = model.PrincipalRef{} },
		"no subject revision": func(r *gatestate.ObligationRequest) { r.SubjectRevision = "" },
	} {
		req := good
		mutate(&req)
		if _, err := hook.PlanObligation(context.Background(), nil, req); err == nil || gatestate.IsObligationUnsatisfied(err) {
			t.Fatalf("%s: PlanObligation = %v, want an internal error", name, err)
		}
		if _, err := hook.ConsumeObligation(context.Background(), nil, req); err == nil || errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("%s: ConsumeObligation = %v, want an internal error, not a replan", name, err)
		}
	}
	if planned, consumed := consumer.counts(); planned != 0 || consumed != 0 {
		t.Fatalf("the consumer ran for invalid requests: %d plans, %d consumptions", planned, consumed)
	}
}

// sealedInstanceAt is unitSealedInstance for another subject and gate.
func sealedInstanceAt(subjectID, gateID string) gatestate.Instance {
	instance := unitSealedInstance()
	instance.Subject = model.RefByID(subjectID, model.Natural64(0))
	instance.Gate = model.RefByID(gateID, model.Natural64(0))
	return instance
}

// contributorIdentity resolves label's credential through the real
// registry and maps it as the attest writer records a contributor
// (Caller.Identity), before any transaction.
func contributorIdentity(t *testing.T, b *principalBench, label string) gateattest.Identity {
	t.Helper()
	resolved, err := b.registry.Resolve(b.ctx, b.verified(label), b.clock.Now())
	if err != nil || !resolved.Active {
		t.Fatalf("resolve %s: active %t, %v", label, resolved.Active, err)
	}
	caller, err := toCaller(resolved, resolved.Actor, "")
	if err != nil {
		t.Fatal(err)
	}
	identity := caller.Identity()
	if err := identity.Validate(); err != nil {
		t.Fatalf("identity of %s: %v", label, err)
	}
	return identity
}

// decisionFixture is a labelled fixture: the sealed decision of instance's
// gate epoch, shaped like the record the gate.attest writer seals (in the
// AD3 and AD4 cells the writer itself seals the decision). A success counts
// approve from approver and ci_pass from ci, both live; a failure counts
// ci_fail from ci, which is adverse.
func decisionFixture(t *testing.T, instance gatestate.Instance, outcome gateattest.Outcome, decidedAt time.Time, approver, ci gateattest.Identity) gateattest.Decision {
	t.Helper()
	observe := func(identity gateattest.Identity, statement, leaf string, adverse bool) (gateattest.DecisionObservation, string) {
		actorKey, ok := gateattest.ActorKey(identity.Actor)
		if !ok {
			t.Fatalf("no actor key for %+v", identity.Actor)
		}
		key, err := gateattest.ObservationKey(instance.Gate, instance.Epoch, actorKey, statement)
		if err != nil {
			t.Fatal(err)
		}
		entry := gateattest.TallyEntry{Key: key, Statement: statement, ActorKey: actorKey, Identity: identity,
			Leaves: []gateattest.Counted{{Leaf: leaf, CountKey: actorKey}}, Adverse: adverse}
		return gateattest.DecisionObservation{TallyEntry: entry, Live: !adverse}, actorKey
	}
	decision := gateattest.Decision{
		Gate: instance.Gate, Subject: instance.Subject, Action: instance.Action, Policy: instance.Policy, PolicyDigest: instance.PolicyDigest,
		WorkloadCommitment: instance.WorkloadCommitment, Epoch: instance.Epoch, Outcome: outcome, FromStatus: "pending",
		Revision: model.Natural64(2), DecidedAt: decidedAt,
	}
	var receiptKey string
	if outcome == gateattest.OutcomeSuccess {
		approve, approverKey := observe(approver, "approve", "human_approval", false)
		pass, ciKey := observe(ci, "ci_pass", "verification", false)
		decision.GateAction, decision.ToStatus, receiptKey = "authorize_release", "accepted", ciKey
		decision.Observations = []gateattest.DecisionObservation{approve, pass}
		decision.Leaves = []gateattest.LeafResult{
			{ID: "human_approval", Min: 1, Count: 1, Satisfied: true, Keys: []string{approverKey}},
			{ID: "verification", Min: 1, Count: 1, Satisfied: true, Keys: []string{ciKey}},
			{ID: "veto", Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
		}
	} else {
		fail, ciKey := observe(ci, "ci_fail", "veto", true)
		decision.GateAction, decision.ToStatus, receiptKey = "reject_release", "declined", ciKey
		decision.Observations = []gateattest.DecisionObservation{fail}
		decision.Leaves = []gateattest.LeafResult{
			{ID: "human_approval", Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
			{ID: "verification", Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
			{ID: "veto", Min: 1, Count: 1, Satisfied: true, Keys: []string{ciKey}},
		}
	}
	dutyKeys, ok := gateattest.DutyKeys(instance.Duties, "guarded_subject_author", gateattest.ExcludePerson)
	if !ok {
		t.Fatal("the sealed instance has no guarded_subject_author duty")
	}
	slices.Sort(dutyKeys)
	decision.Exclusions = []gateattest.DecisionExclusion{{Duty: "guarded_subject_author", Key: gateattest.ExcludePerson, Keys: dutyKeys}}
	decision.Receipt = gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: receiptKey, IdempotencyKey: unitIdempotencyKey("decision/" + instance.Gate.ID)}
	return decision
}

// stageDecisionFixture publishes decision at generation zero under its key
// in a labelled fixture transaction on the raw store.
func stageDecisionFixture(t *testing.T, b *principalBench, decision gateattest.Decision) string {
	t.Helper()
	key, err := decision.Key()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := gateattest.EncodeDecision(decision)
	if err != nil {
		t.Fatal("encode the decision fixture:", err)
	}
	lock, err := gateattest.FactLock(key, driver.LockUpdate)
	if err != nil {
		t.Fatal(err)
	}
	locks := []driver.LockRequest{lock}
	header := fixtureHeader(t, b.raw, locks)
	tx, err := b.raw.Write(b.ctx, b.lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	if _, err := tx.Lock(b.ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(b.ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.(driver.CheckpointWriteTx).StageCheckpoint(b.ctx, key, 0, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.(driver.NoopCommitter).CommitNoop(b.ctx, header); err != nil {
		t.Fatal("publish the decision fixture:", err)
	}
	return key
}

// lockModes maps every read-fact key of a lock set to its mode.
func lockModes(t *testing.T, locks []driver.LockRequest) map[string]driver.LockMode {
	t.Helper()
	if err := driver.ValidateLockSet(locks); err != nil {
		t.Fatalf("lock set %v is not a valid driver lock set: %v", locks, err)
	}
	out := map[string]driver.LockMode{}
	for _, lock := range locks {
		if lock.Key.Kind != driver.LockReadFact {
			t.Fatalf("lock %v is not a read-fact lock", lock)
		}
		out[string(lock.Key.Fact)] = lock.Mode
	}
	return out
}

// TestObligationHookConsumesTheExactDecisionOnceOnBothEngines runs the hook
// over the real decision consumer and the real Storage, Instances and
// Principals adapters, with the presence leaf's real principal registry and
// a tripwire store that refuses any store-level call while a transaction is
// open. Sealed instances and decisions are labelled fixtures staged with
// the ordinary leaf's and the attestation track's own codecs.
func TestObligationHookConsumesTheExactDecisionOnceOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		b := newPrincipalBench(t, open)
		ctx := b.ctx
		storage, err := gateattest.NewCheckpointStorage(b.store)
		if err != nil {
			t.Fatal(err)
		}
		instances, err := NewInstances(b.store)
		if err != nil {
			t.Fatal(err)
		}
		principals, err := NewPrincipals(b.registry)
		if err != nil {
			t.Fatal(err)
		}
		policies, err := NewPolicies(PolicySource{Layer: freshV1Layer(t), Document: edition2.V1ExtensionDocument(), Pins: V1PolicyPins()})
		if err != nil {
			t.Fatal(err)
		}
		consumer, err := gateattest.NewDecisionConsumer(gateattest.ConsumerPorts{Storage: storage, Instances: instances, Principals: principals, Policies: policies, Clock: b.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		hook, err := NewObligationHook(consumer)
		if err != nil {
			t.Fatal(err)
		}
		approver, ci := contributorIdentity(t, b, "approver"), contributorIdentity(t, b, "ci")
		checkpoints := b.raw.(driver.CheckpointStore)

		// No sealed gate for the subject: deploy is refused while planning.
		unsealed := unitObligationRequest(sealedInstanceAt("0000000011", "0000000012"), 5)
		_, err = hook.PlanObligation(ctx, nil, unsealed)
		requireObligationRefusal(t, "deploy without a sealed gate", err, gateattest.ObligationDecisionMissing)

		// A sealed gate without a decision: deploy is refused before any
		// decision, and nothing is held or written.
		instance := unitSealedInstance()
		sealInstanceFixture(t, b.raw, b.lease, instance)
		reqA, reqB := unitObligationRequest(instance, 5), unitObligationRequest(instance, 6)
		_, err = hook.PlanObligation(ctx, nil, reqA)
		requireObligationRefusal(t, "deploy before any decision", err, gateattest.ObligationDecisionMissing)
		if hook.plans.size() != 0 {
			t.Fatal("a refused plan was held")
		}
		consumptionKey, err := gateattest.ConsumptionKey(instance.Subject, "deploy", instance.Gate, instance.Epoch)
		if err != nil {
			t.Fatal(err)
		}
		if cp, err := checkpoints.LoadCheckpoint(ctx, consumptionKey); err != nil || cp.Generation != 0 {
			t.Fatalf("a refused deploy wrote its consumption: generation %d (%v)", cp.Generation, err)
		}

		// The successful decision exists. Two attempts with different
		// requests (another planned subject revision) both plan.
		decisionKey := stageDecisionFixture(t, b, decisionFixture(t, instance, gateattest.OutcomeSuccess, b.clock.Now(), approver, ci))
		locksA, err := hook.PlanObligation(ctx, nil, reqA)
		if err != nil {
			t.Fatal("plan deploy with the successful decision:", err)
		}
		locksB, err := hook.PlanObligation(ctx, nil, reqB)
		if err != nil {
			t.Fatal("plan the second attempt:", err)
		}
		if hook.plans.size() != 2 {
			t.Fatalf("held plans %d, want 2", hook.plans.size())
		}
		instanceKey, _ := gatestate.InstanceKey(instance.Gate)
		subjectKey, _ := gatestate.SubjectKey(instance.Subject)
		wantModes := map[string]driver.LockMode{instanceKey: driver.LockShare, subjectKey: driver.LockShare, decisionKey: driver.LockShare, consumptionKey: driver.LockUpdate}
		for _, key := range append(b.factKeys("approver", "v1-approver", ""), b.factKeys("ci", "v1-ci", "")...) {
			wantModes[key] = driver.LockShare
		}
		if got := lockModes(t, locksA); !maps.Equal(got, wantModes) {
			t.Fatalf("planned locks %v, want %v", got, wantModes)
		}
		if !reflect.DeepEqual(locksA, locksB) {
			t.Fatal("two plans of the same decision returned different locks")
		}

		// Consume once: inside the transaction the hook reads nothing, guards
		// every relied-on fact at its planned generation and stages the
		// consumption at generation zero.
		var receipt gatestate.ObligationReceipt
		tx, err := b.inTransaction(locksA, func(tx driver.WriteTx) error {
			var err error
			receipt, err = hook.ConsumeObligation(ctx, tx, reqA)
			return err
		})
		if err != nil {
			t.Fatal("consume the decision and commit:", err)
		}
		wantInstance, _ := gatestate.CanonicalBytes(instance)
		if got, _ := gatestate.CanonicalBytes(receipt.Instance); !bytes.Equal(got, wantInstance) || receipt.DecisionKey != decisionKey || receipt.ConsumptionKey != consumptionKey {
			t.Fatalf("receipt %+v, want the sealed instance, %s and %s", receipt, decisionKey, consumptionKey)
		}
		wantGuards := map[string]uint64{subjectKey: 1, instanceKey: 1, decisionKey: 1}
		maps.Copy(wantGuards, b.observed(b.factKeys("approver", "v1-approver", "")...))
		maps.Copy(wantGuards, b.observed(b.factKeys("ci", "v1-ci", "")...))
		if got, want := sortedGuards(tx.guards), guardList(wantGuards); !reflect.DeepEqual(got, want) {
			t.Fatalf("guards %v, want %v", got, want)
		}
		consumed, err := checkpoints.LoadCheckpoint(ctx, consumptionKey)
		if err != nil || consumed.Generation != 1 {
			t.Fatalf("consumption generation %d (%v), want 1", consumed.Generation, err)
		}
		record, err := gateattest.DecodeConsumption(consumed.Payload)
		if err != nil {
			t.Fatal(err)
		}
		author, _ := gateattest.PersistedPrincipal(unitAuthor())
		wantRecord := gateattest.Consumption{
			Subject: instance.Subject, Action: "deploy", Gate: instance.Gate, Epoch: 1, DecisionKey: decisionKey,
			WorkloadCommitment: instance.WorkloadCommitment, ConsumedAt: b.clock.Now().UTC(), Method: "node.transition", Actor: author,
		}
		if !reflect.DeepEqual(record, wantRecord) {
			t.Fatalf("consumption record %+v, want %+v", record, wantRecord)
		}

		// The second attempt's plan was made before the first commit. Its
		// consumption fails at commit and publishes nothing.
		_, err = b.inTransaction(locksB, func(tx driver.WriteTx) error {
			_, err := hook.ConsumeObligation(ctx, tx, reqB)
			return err
		})
		if !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("a second consumption at commit = %v, want driver.ErrCheckpointConflict", err)
		}
		if again, err := checkpoints.LoadCheckpoint(ctx, consumptionKey); err != nil || again.Generation != 1 || !bytes.Equal(again.Payload, consumed.Payload) {
			t.Fatalf("the refused consumption changed the record: generation %d (%v)", again.Generation, err)
		}
		if hook.plans.size() != 0 {
			t.Fatalf("held plans %d after both takes, want 0", hook.plans.size())
		}

		// Every later attempt is refused while planning, and a take without a
		// plan asks for a replan instead of consuming.
		for _, req := range []gatestate.ObligationRequest{reqA, reqB} {
			_, err := hook.PlanObligation(ctx, nil, req)
			requireObligationRefusal(t, "a second consumption", err, gateattest.ObligationConsumed)
		}
		if _, err := b.inTransaction(locksA, func(tx driver.WriteTx) error {
			_, err := hook.ConsumeObligation(ctx, tx, reqA)
			return err
		}); !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("a take without a plan = %v, want the replan error", err)
		}

		// Only the exact successful decision authorizes deploy.
		failed := sealedInstanceAt("0000000003", "0000000004")
		sealInstanceFixture(t, b.raw, b.lease, failed)
		stageDecisionFixture(t, b, decisionFixture(t, failed, gateattest.OutcomeFailure, b.clock.Now(), approver, ci))
		_, err = hook.PlanObligation(ctx, nil, unitObligationRequest(failed, 5))
		requireObligationRefusal(t, "deploy after a failed decision", err, gateattest.ObligationDecisionFailed)

		other := sealedInstanceAt("0000000005", "0000000006")
		sealInstanceFixture(t, b.raw, b.lease, other)
		mismatched := decisionFixture(t, other, gateattest.OutcomeSuccess, b.clock.Now(), approver, ci)
		mismatched.WorkloadCommitment = sha256Hex("another workload")
		stageDecisionFixture(t, b, mismatched)
		_, err = hook.PlanObligation(ctx, nil, unitObligationRequest(other, 5))
		requireObligationRefusal(t, "deploy with a decision for another workload", err, gateattest.ObligationMismatch)

		// A positive contributor that is no longer live voids the decision.
		lapsed := sealedInstanceAt("0000000007", "0000000008")
		sealInstanceFixture(t, b.raw, b.lease, lapsed)
		stageDecisionFixture(t, b, decisionFixture(t, lapsed, gateattest.OutcomeSuccess, b.clock.Now(), approver, ci))
		if _, err := b.registry.SetNodeStatus(ctx, b.nodes["v1-approver"], principal.StatusInactive); err != nil {
			t.Fatal("deactivate the approver:", err)
		}
		_, err = hook.PlanObligation(ctx, nil, unitObligationRequest(lapsed, 5))
		requireObligationRefusal(t, "deploy after the approver was deactivated", err, gateattest.ObligationPositiveLapsed)

		if hook.plans.size() != 0 {
			t.Fatalf("refused plans were held: %d", hook.plans.size())
		}
		if got := b.store.recorded(); len(got) != 0 {
			t.Fatalf("store-level calls inside a write transaction: %v", got)
		}
		t.Logf("consumed %s once at generation 1; the second consumption was refused at commit and while planning", consumptionKey)
	})
}

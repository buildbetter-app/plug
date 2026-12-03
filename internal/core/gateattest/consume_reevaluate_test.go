package gateattest

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The decision consumer re-evaluates a sealed decision at later use: a
// positive the decision recorded live stops counting once its contributor
// lapsed, recorded vetoes keep counting, and the decision stays consumable
// while the sealed policy still holds (authority §3). These cases settle a
// gate with a surplus approval (two approvers where deploy_review needs
// one), each on a fresh fixture per engine, because a fixture lapse is a
// global principal fact.

// settleWithSurplus settles gateID through the writer with a surplus
// approval: user:reviewer and user:reviewer2 approve while CI is pending,
// then service:ci passes, so the decision records all three positives live
// although human_approval needs one.
func (f *writerFixture) settleWithSurplus(t *testing.T, gateID string) Decision {
	t.Helper()
	for _, actor := range []model.PrincipalRef{testReviewer, testReviewer2} {
		out, err := f.approve(t, actor, gateID, testKey("surplus/"+gateID+"/approve/"+actor.ID))
		if err != nil {
			t.Fatalf("%s approves %s: %v", actor.ID, gateID, err)
		}
		if result, err := DecodeResult(out.Result); err != nil || result.Decision != nil {
			t.Fatalf("%s's approval of %s did not stay pending: %s %v", actor.ID, gateID, out.Result, err)
		}
	}
	_, result := f.mustAttest(t, testCI, attestArgs{gate: gateID, statement: StatementCIPass}, testKey("surplus/"+gateID+"/ci"))
	if result.Decision == nil || result.Decision.Outcome != OutcomeSuccess {
		t.Fatalf("surplus settlement of %s: %+v", gateID, result)
	}
	decision, err := DecodeDecision(f.h.peek(t, keyOf(DecisionKey(testNode(gateID), 1))).Payload)
	if err != nil {
		t.Fatal(err)
	}
	var live []string
	for _, o := range decision.Observations {
		if o.Live {
			live = append(live, o.ActorKey)
		}
	}
	slices.Sort(live)
	if !slices.Equal(live, []string{"service:ci", "user:reviewer", "user:reviewer2"}) || len(decision.Observations) != 3 {
		t.Fatalf("the surplus decision of %s records %d observations, live %v", gateID, len(decision.Observations), live)
	}
	return decision
}

// consumeLocks is the lock set a plan for gateID's deploy must hold: share
// on the sealed instance, the subject index, the decision and the facts of
// exactly the relied-on contributors, update on the consumption key.
func (f *writerFixture) consumeLocks(t *testing.T, gateID string, relied ...string) []driver.LockRequest {
	t.Helper()
	gate, subject := testNode(gateID), f.gates[gateID].Subject
	share := func(key string) driver.LockRequest {
		request, err := FactLock(key, driver.LockShare)
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	update, err := FactLock(keyOf(ConsumptionKey(subject, "deploy", gate, 1)), driver.LockUpdate)
	if err != nil {
		t.Fatal(err)
	}
	set := []driver.LockRequest{share(instanceKey(gate)), share(subjectKey(subject)), share(keyOf(DecisionKey(gate, 1))), update}
	for _, actor := range relied {
		set = append(set, factLockOf(principalFact(actor), driver.LockShare))
	}
	want, err := MergeLocks(set)
	if err != nil {
		t.Fatal(err)
	}
	return want
}

// requireGuards requires the consumption transaction to guard exactly the
// relied-on contributors' principal facts among the fixture actors.
func (f *writerFixture) requireGuards(t *testing.T, label string, tx *auditTx, relied ...string) {
	t.Helper()
	for _, actor := range f.actors {
		key, _ := ActorKey(actor)
		_, guarded := tx.guards[principalFact(key)]
		if guarded != slices.Contains(relied, key) {
			t.Errorf("%s: guard on %s's principal fact = %t, want %t", label, key, guarded, !guarded)
		}
	}
}

// consumeOnce requires plan's consumption to commit, publishing only the
// consumption record, and a second plan to refuse it as consumed.
func (f *writerFixture) consumeOnce(t *testing.T, label string, consumer *DecisionConsumer, plan *ConsumePlan, use DecisionUse, relied ...string) {
	t.Helper()
	before := f.image(t)
	receipt, tx, err := f.consumeIn(t, consumer, plan)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	consumption := keyOf(ConsumptionKey(normalizeRef(use.Subject), "deploy", plan.Gate(), 1))
	if got := changedKeys(before, f.image(t)); !slices.Equal(got, []string{"checkpoint " + consumption}) {
		t.Fatalf("%s changed %v", label, got)
	}
	if !slices.Equal(tx.staged, []string{consumption}) || receipt.ConsumptionKey != consumption || receipt.Decision.Outcome != OutcomeSuccess {
		t.Fatalf("%s staged %v, receipt %+v", label, tx.staged, receipt)
	}
	f.requireGuards(t, label, tx, relied...)
	f.refusePlan(t, consumer, use, ObligationConsumed)
}

// shortCredential re-registers a current human whose credential ends at
// expires, before it attests.
func (f *writerFixture) shortCredential(actor model.PrincipalRef, expires time.Time) {
	c := testCaller(actor, IssuerPeople, PrincipalTypeHuman, expires)
	c.Fields = map[string]Scalar{FieldEmployment: StringScalar(EmploymentCurrent)}
	f.principals.register(c)
}

// TestDecisionConsumerSurplusLapse proves that a surplus approver deactivated
// after settlement does not block the deploy: Plan drops it, locks only
// service:ci and user:reviewer, Consume guards only them, and the decision
// is consumed exactly once.
func TestDecisionConsumerSurplusLapse(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		consumer := newConsumer(t, f)
		use := f.deployUse(t, "release-1")
		f.settleWithSurplus(t, "review-1")
		f.lapse(t, testReviewer2)
		plan, err := consumer.Plan(h.ctx, use)
		if err != nil {
			t.Fatalf("a lapsed surplus approver refused the plan: %v", err)
		}
		if got, want := plan.LockRequests(), f.consumeLocks(t, "review-1", "service:ci", "user:reviewer"); !reflect.DeepEqual(got, want) {
			t.Fatalf("plan locks\n%+v\nwant\n%+v", got, want)
		}
		f.consumeOnce(t, "consumption after a surplus lapse", consumer, plan, use, "service:ci", "user:reviewer")
	})
}

// TestDecisionConsumerSurplusExpiry proves the same for a surplus approver
// whose credential reaches its hard expiry after settlement (user:reviewer2
// ends at +30m, the others at +1h): a plan taken at +20m relies on it and
// its consumption at +45m, where Principals.Live reports it expired, still
// commits once because the policy holds without it; a plan taken at +45m
// drops it and neither locks nor guards it.
func TestDecisionConsumerSurplusExpiry(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		consumer := newConsumer(t, f)
		base := f.clock.get()
		f.shortCredential(testReviewer2, base.Add(30*time.Minute))
		f.seedGate(t, "2", nil)
		f.settleWithSurplus(t, "review-1")
		f.settleWithSurplus(t, "review-2")
		all := []string{"service:ci", "user:reviewer", "user:reviewer2"}

		f.clock.set(base.Add(20 * time.Minute))
		use1 := f.deployUse(t, "release-1")
		early, err := consumer.Plan(h.ctx, use1)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := early.LockRequests(), f.consumeLocks(t, "review-1", all...); !reflect.DeepEqual(got, want) {
			t.Fatalf("plan locks before the expiry\n%+v\nwant\n%+v", got, want)
		}
		f.clock.set(base.Add(45 * time.Minute))
		f.consumeOnce(t, "a consumption after the surplus approver expired", consumer, early, use1, all...)

		use2 := f.deployUse(t, "release-2")
		late, err := consumer.Plan(h.ctx, use2)
		if err != nil {
			t.Fatalf("an expired surplus approver refused the plan: %v", err)
		}
		if got, want := late.LockRequests(), f.consumeLocks(t, "review-2", "service:ci", "user:reviewer"); !reflect.DeepEqual(got, want) {
			t.Fatalf("plan locks after the expiry\n%+v\nwant\n%+v", got, want)
		}
		f.consumeOnce(t, "a plan taken after the surplus approver expired", consumer, late, use2, "service:ci", "user:reviewer")
	})
}

// TestDecisionConsumerApproversLapse proves that once every approver lapsed
// the decision is refused positive_lapsed, publishing nothing: by hard
// expiry between Plan and Consume (Consume refuses inside the transaction,
// which stages nothing), and by deactivation before Plan.
func TestDecisionConsumerApproversLapse(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		consumer := newConsumer(t, f)
		base := f.clock.get()
		f.shortCredential(testReviewer, base.Add(30*time.Minute))
		f.shortCredential(testReviewer2, base.Add(30*time.Minute))
		f.seedGate(t, "2", nil)
		f.settleWithSurplus(t, "review-1")
		f.settleWithSurplus(t, "review-2")

		use2 := f.deployUse(t, "release-2")
		plan, err := consumer.Plan(h.ctx, use2)
		if err != nil {
			t.Fatal(err)
		}
		f.clock.set(base.Add(45 * time.Minute))
		before := f.image(t)
		_, tx, err := f.consumeIn(t, consumer, plan)
		assertObligation(t, err, ObligationPositiveLapsed)
		if len(tx.committed()) != 0 || len(tx.staged) != 0 {
			t.Errorf("expired approvers staged %v and committed %v", tx.staged, tx.committed())
		}
		f.assertUnchanged(t, before, "a consumption after every approver expired")
		f.refusePlan(t, consumer, use2, ObligationPositiveLapsed)

		f.clock.set(base)
		f.lapse(t, testReviewer)
		f.lapse(t, testReviewer2)
		f.refusePlan(t, consumer, f.deployUse(t, "release-1"), ObligationPositiveLapsed)
	})
}

// TestDecisionConsumerLapseBeforeCommit proves that a relied-on contributor
// lapsing between Plan and the commit fails the commit with a checkpoint
// conflict, publishing nothing, even when it is a surplus approver; the
// replan drops it and consumes once.
func TestDecisionConsumerLapseBeforeCommit(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		consumer := newConsumer(t, f)
		use := f.deployUse(t, "release-1")
		f.settleWithSurplus(t, "review-1")
		plan, err := consumer.Plan(h.ctx, use)
		if err != nil {
			t.Fatal(err)
		}
		f.lapse(t, testReviewer2)
		before := f.image(t)
		if _, _, err := f.consumeIn(t, consumer, plan); !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("a contributor lapsed after planning: %v, want a checkpoint conflict", err)
		}
		f.assertUnchanged(t, before, "a consumption after a relied-on contributor lapsed")
		replan, err := consumer.Plan(h.ctx, use)
		if err != nil {
			t.Fatalf("the replan after a surplus lapse: %v", err)
		}
		if got, want := replan.LockRequests(), f.consumeLocks(t, "review-1", "service:ci", "user:reviewer"); !reflect.DeepEqual(got, want) {
			t.Fatalf("replan locks\n%+v\nwant\n%+v", got, want)
		}
		f.consumeOnce(t, "the replanned consumption", consumer, replan, use, "service:ci", "user:reviewer")
	})
}

// otherDigestPolicies is a registry holding deploy_review under another
// canonical digest (human_approval.min 2).
func otherDigestPolicies(t *testing.T) *StaticPolicies {
	t.Helper()
	text := strings.Replace(DeployReviewJSON, `"min": 1, "statement": "approve"`, `"min": 2, "statement": "approve"`, 1)
	if text == DeployReviewJSON {
		t.Fatal("the deploy_review text no longer has the expected approval leaf")
	}
	policy, err := DecodePolicy([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewStaticPolicies(map[string]Policy{DeployReviewPolicy: policy},
		map[string]GateType{ReviewGateType: {Policy: DeployReviewPolicy, Workflow: AssessmentWorkflow()}})
	if err != nil {
		t.Fatal(err)
	}
	if digest, _ := registry.Digest(DeployReviewPolicy); digest == deployReviewDigest {
		t.Fatal("the variant policy has the sealed digest")
	}
	return registry
}

// seedSuccessDecision writes, as labelled fixture state, a successful
// decision for instance's epoch 1 that matches the instance.
func (f *writerFixture) seedSuccessDecision(t *testing.T, instance gatestate.Instance) {
	t.Helper()
	gate := normalizeRef(instance.Gate)
	identity := testCaller(testCI, IssuerBuild, PrincipalTypeCIVerifier, f.clock.get().Add(time.Hour)).Identity()
	entry := TallyEntry{Key: keyOf(ObservationKey(gate, 1, "service:ci", StatementCIPass)), Statement: StatementCIPass, ActorKey: "service:ci",
		Identity: identity, Leaves: []Counted{{Leaf: LeafVerification, CountKey: "service:ci"}}}
	payload, err := EncodeDecision(Decision{
		Gate: gate, Subject: normalizeRef(instance.Subject), Action: instance.Action, Policy: instance.Policy, PolicyDigest: instance.PolicyDigest,
		WorkloadCommitment: instance.WorkloadCommitment, Epoch: 1, Outcome: OutcomeSuccess, GateAction: ActionAuthorizeRelease,
		FromStatus: StatusPending, ToStatus: StatusAccepted, Revision: model.Natural64(99), DecidedAt: f.clock.get(),
		Observations: []DecisionObservation{{TallyEntry: entry, Live: true}},
		Leaves:       []LeafResult{{ID: LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{"service:ci"}}},
		Receipt:      ReceiptRef{Method: Method, PrincipalKey: "service:ci", IdempotencyKey: testKey("seeded decision")},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.h.seedCheckpoints(t, map[string][]byte{keyOf(DecisionKey(gate, 1)): payload})
}

// TestDecisionConsumerSealedPolicy proves the consumer resolves the gate's
// sealed policy by the instance's name and digest: a policies port holding
// deploy_review under another digest refuses the deploy as mismatch,
// publishing nothing, while the sealed registry still consumes it; a
// decision sealed under a policy the V1 evaluator cannot evaluate (a
// live-session leaf, never settled by the writer) is an internal error,
// never a plan.
func TestDecisionConsumerSealedPolicy(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		use := f.deployUse(t, "release-1")
		f.mustAttest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, testKey("sealed/ci"))
		if _, err := f.approve(t, testReviewer, "review-1", testKey("sealed/approve")); err != nil {
			t.Fatal(err)
		}
		mismatched, err := NewDecisionConsumer(ConsumerPorts{Storage: f.storage, Instances: f.instances, Principals: f.principals,
			Policies: otherDigestPolicies(t), Clock: f.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		f.refusePlan(t, mismatched, use, ObligationMismatch)
		consumer := newConsumer(t, f)
		plan, err := consumer.Plan(h.ctx, use)
		if err != nil {
			t.Fatalf("the sealed registry refused the decision: %v", err)
		}
		f.consumeOnce(t, "the sealed registry's consumption", consumer, plan, use, "service:ci", "user:reviewer")

		_, liveDigest := liveSessionPolicy(t)
		instance := f.seedGate(t, "3", func(i *gatestate.Instance) { i.Policy, i.PolicyDigest = "deploy_review_live", liveDigest })
		f.seedSuccessDecision(t, instance)
		liveUse := f.deployUse(t, "release-3")
		liveUse.Policy, liveUse.PolicyDigest = "deploy_review_live", liveDigest
		before := f.image(t)
		mark := f.audit.mark()
		unevaluable, err := consumer.Plan(h.ctx, liveUse)
		if err == nil || unevaluable != nil {
			t.Fatalf("a decision under an unevaluable policy planned: %v", err)
		}
		if _, refused := RefusalOf(err); refused {
			t.Errorf("an unevaluable sealed policy refused as %v, want an internal error", err)
		}
		if len(f.audit.since(mark)) != 0 {
			t.Error("the unevaluable plan opened a write transaction")
		}
		f.assertUnchanged(t, before, "an unevaluable sealed policy")
	})
}

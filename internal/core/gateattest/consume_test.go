package gateattest

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The decision consumer runs against the writer fixture: decisions are
// produced by the real writer, and the consumer reads them through the
// production checkpoint storage and the fixture's instance and principal
// doubles. Each consumption runs in a labelled diagnostic action
// transaction shaped like the ordinary track's typed action writer: Plan
// before the transaction, then Write, Lock (the plan's locks), Head,
// Consume and CommitNoop as the fixture principal.

func newConsumer(t *testing.T, f *writerFixture) *DecisionConsumer {
	t.Helper()
	c, err := NewDecisionConsumer(ConsumerPorts{Storage: f.storage, Instances: f.instances, Principals: f.principals, Policies: f.policies, Clock: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// deployUse is the trusted context of user:author deploying subject; the
// actor carries caveats the consumption record must not keep.
func (f *writerFixture) deployUse(t *testing.T, subject string) DecisionUse {
	t.Helper()
	digest, ok := f.policies.Digest(DeployReviewPolicy)
	if !ok {
		t.Fatal("deploy_review is not registered")
	}
	return DecisionUse{Subject: testNode(subject), Action: "deploy", Policy: DeployReviewPolicy, PolicyDigest: digest, Method: "node.transition",
		Actor: model.PrincipalRef{Kind: "user", ID: "author", Caveats: map[string]any{"scope": "deploy"}}}
}

// consumeIn runs one labelled diagnostic action transaction for plan and
// returns the receipt, the audited transaction and the first error (of
// Consume or of the commit). It fails the test if Consume calls anything
// on the transaction other than guards and stages.
func (f *writerFixture) consumeIn(t *testing.T, consumer *DecisionConsumer, plan *ConsumePlan) (ConsumptionReceipt, *auditTx, error) {
	t.Helper()
	incarnation := f.h.meta(t).Incarnation
	mark := f.audit.mark()
	tx, err := f.audit.Write(f.h.ctx, f.h.lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	audited := f.audit.since(mark)[0]
	locks := plan.LockRequests()
	if _, err := tx.Lock(f.h.ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(f.h.ctx); err != nil {
		t.Fatal(err)
	}
	before := len(audited.callLog())
	receipt, err := consumer.Consume(f.h.ctx, tx, plan)
	for _, call := range audited.callLog()[before:] {
		if call != "ExpectCheckpoint" && call != "StageCheckpoint" {
			t.Errorf("Consume called %s on the action's transaction", call)
		}
	}
	if err != nil {
		return ConsumptionReceipt{}, audited, err
	}
	_, err = tx.(driver.NoopCommitter).CommitNoop(f.h.ctx, driver.ChangesetHeader{Incarnation: incarnation, Kind: model.ChangesetWrite,
		Time: f.clock.get(), Principal: testFixture(), LockKeys: LockKeysOf(locks)})
	return receipt, audited, err
}

// ordinaryObligationRefusal replicates the ordinary track's
// gatestate.IsObligationUnsatisfied predicate (impl/generalized-v1-ordinary):
// code precondition_failed with details.reason obligation_unsatisfied.
func ordinaryObligationRefusal(err error) bool {
	var failure *model.Error
	if !errors.As(err, &failure) || failure == nil || failure.Data.Code != "precondition_failed" {
		return false
	}
	reason, _ := failure.Data.Details["reason"].(string)
	return reason == "obligation_unsatisfied"
}

func assertObligation(t *testing.T, err error, class ObligationClass) {
	t.Helper()
	got, ok := RefusalOf(err)
	if !ok || got.Code != CodePreconditionFailed || got.Reason != ReasonObligationUnsatisfied || got.Class != string(class) {
		t.Fatalf("want obligation_unsatisfied/%s, got %v", class, err)
	}
	var failure *model.Error
	if !errors.As(err, &failure) || failure.Message != obligationMessage || !failure.NotRetryable || !ordinaryObligationRefusal(err) {
		t.Errorf("%s refusal does not have the ordinary track's obligation shape: %+v", class, failure)
	}
}

// refusePlan proves a planning refusal: the class, no plan, no write
// transaction and an unchanged store image.
func (f *writerFixture) refusePlan(t *testing.T, consumer *DecisionConsumer, use DecisionUse, class ObligationClass) {
	t.Helper()
	before := f.image(t)
	mark := f.audit.mark()
	plan, err := consumer.Plan(f.h.ctx, use)
	if plan != nil {
		t.Errorf("a refused %s plan was returned", class)
	}
	assertObligation(t, err, class)
	if txs := f.audit.since(mark); len(txs) != 0 {
		t.Errorf("a refused %s plan opened a write transaction", class)
	}
	f.assertUnchanged(t, before, "a refused "+string(class)+" plan")
}

// seedForeignDecision writes, as labelled fixture state, a successful
// decision for instance's epoch whose workload commitment is not the
// sealed one.
func (f *writerFixture) seedForeignDecision(t *testing.T, instance gatestate.Instance) {
	t.Helper()
	gate := normalizeRef(instance.Gate)
	identity := testCaller(testCI, IssuerBuild, PrincipalTypeCIVerifier, f.clock.get().Add(time.Hour)).Identity()
	key := keyOf(ObservationKey(gate, 1, "service:ci", StatementCIPass))
	entry := TallyEntry{Key: key, Statement: StatementCIPass, ActorKey: "service:ci", Identity: identity,
		Leaves: []Counted{{Leaf: LeafVerification, CountKey: "service:ci"}}}
	payload, err := EncodeDecision(Decision{
		Gate: gate, Subject: normalizeRef(instance.Subject), Action: instance.Action, Policy: instance.Policy, PolicyDigest: instance.PolicyDigest,
		WorkloadCommitment: Frame("another workload"), Epoch: 1, Outcome: OutcomeSuccess, GateAction: ActionAuthorizeRelease,
		FromStatus: StatusPending, ToStatus: StatusAccepted, Revision: model.Natural64(99), DecidedAt: f.clock.get(),
		Observations: []DecisionObservation{{TallyEntry: entry, Live: true}},
		Leaves:       []LeafResult{{ID: LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{"service:ci"}}},
		Receipt:      ReceiptRef{Method: Method, PrincipalKey: "service:ci", IdempotencyKey: testKey("foreign decision")},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.h.seedCheckpoints(t, map[string][]byte{keyOf(DecisionKey(gate, 1)): payload})
}

// TestDecisionConsumer proves the deploy consumption on both engines: it
// refuses before any decision, plans the exact lock set, succeeds exactly
// once with only the consumption record published, refuses the second
// time (also when two plans race), refuses after a failed decision, a
// decision for another workload, a mismatched action context, and with a
// lapsed or expired positive contributor; every refusal publishes nothing.
func TestDecisionConsumer(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		consumer := newConsumer(t, f)
		use := f.deployUse(t, "release-1")
		gate := testNode("review-1")

		// 1. Before any decision.
		f.refusePlan(t, consumer, use, ObligationDecisionMissing)
		f.mustAttest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, testKey("consume/ci-1"))
		f.refusePlan(t, consumer, use, ObligationDecisionMissing)

		// 2. The writer settles review-1.
		if _, err := f.approve(t, testReviewer, "review-1", testKey("consume/approve-1")); err != nil {
			t.Fatal(err)
		}

		// 3. The plan's lock set: share on the instance, the subject index,
		// the decision and both positive contributors; update on the
		// consumption key.
		plan, err := consumer.Plan(h.ctx, use)
		if err != nil {
			t.Fatal(err)
		}
		decisionKey := keyOf(DecisionKey(gate, 1))
		consumptionKey := keyOf(ConsumptionKey(testNode("release-1"), "deploy", gate, 1))
		share := func(key string) driver.LockRequest {
			request, err := FactLock(key, driver.LockShare)
			if err != nil {
				t.Fatal(err)
			}
			return request
		}
		update, err := FactLock(consumptionKey, driver.LockUpdate)
		if err != nil {
			t.Fatal(err)
		}
		want, err := MergeLocks([]driver.LockRequest{share(instanceKey(gate)), share(subjectKey(testNode("release-1"))), share(decisionKey), update,
			factLockOf(principalFact("service:ci"), driver.LockShare), factLockOf(principalFact("user:reviewer"), driver.LockShare)})
		if err != nil {
			t.Fatal(err)
		}
		if got := plan.LockRequests(); !reflect.DeepEqual(got, want) {
			t.Fatalf("plan locks\n%+v\nwant\n%+v", got, want)
		}
		if !sameRef(plan.Gate(), gate) || plan.Epoch() != 1 || plan.DecisionKey() != decisionKey || plan.ConsumptionKey() != consumptionKey {
			t.Fatalf("plan identity %v %d %s %s", plan.Gate(), plan.Epoch(), plan.DecisionKey(), plan.ConsumptionKey())
		}

		// 4. The consumption succeeds once and publishes only its record.
		before := f.image(t)
		receipt, tx, err := f.consumeIn(t, consumer, plan)
		if err != nil {
			t.Fatalf("first consumption: %v", err)
		}
		if got := changedKeys(before, f.image(t)); !slices.Equal(got, []string{"checkpoint " + consumptionKey}) {
			t.Fatalf("the consumption changed %v", got)
		}
		cp := h.peek(t, consumptionKey)
		stored, err := DecodeConsumption(cp.Payload)
		if err != nil || cp.Generation != 1 {
			t.Fatalf("consumption readback gen %d: %v", cp.Generation, err)
		}
		wantRecord := Consumption{Subject: testNode("release-1"), Action: "deploy", Gate: gate, Epoch: 1, DecisionKey: decisionKey,
			WorkloadCommitment: f.gates["review-1"].WorkloadCommitment, ConsumedAt: f.clock.get(), Method: "node.transition",
			Actor: model.PrincipalRef{Kind: "user", ID: "author"}}
		if !reflect.DeepEqual(stored, wantRecord) || !reflect.DeepEqual(receipt.Consumption, wantRecord) {
			t.Fatalf("consumption record %+v, receipt %+v, want %+v", stored, receipt.Consumption, wantRecord)
		}
		if receipt.DecisionKey != decisionKey || receipt.ConsumptionKey != consumptionKey || receipt.Decision.Outcome != OutcomeSuccess ||
			!sameRef(normalizeRef(receipt.Instance.Gate), gate) || receipt.Instance.WorkloadCommitment != wantRecord.WorkloadCommitment ||
			len(receipt.Decision.Observations) != 2 {
			t.Fatalf("consumption receipt %+v", receipt)
		}
		if !slices.Equal(tx.staged, []string{consumptionKey}) {
			t.Errorf("consume staged %v", tx.staged)
		}
		wantGuards := map[string]uint64{subjectKey(testNode("release-1")): 1, instanceKey(gate): 1, decisionKey: 1,
			principalFact("service:ci"): 0, principalFact("user:reviewer"): 0}
		for key, generation := range wantGuards {
			if got, ok := tx.guards[key]; !ok || got != generation {
				t.Errorf("guard %s = %d, %v; want %d", key, got, ok, generation)
			}
		}

		// 5. The second consumption refuses.
		f.refusePlan(t, consumer, use, ObligationConsumed)

		// 6. Two plans race: the first commits, the second publishes
		// nothing and replans as consumed.
		f.settle(t, "2", OutcomeSuccess)
		use2 := f.deployUse(t, "release-2")
		first, err := consumer.Plan(h.ctx, use2)
		if err != nil {
			t.Fatal(err)
		}
		second, err := consumer.Plan(h.ctx, use2)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.consumeIn(t, consumer, first); err != nil {
			t.Fatalf("first of two plans: %v", err)
		}
		before = f.image(t)
		if _, _, err := f.consumeIn(t, consumer, second); !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("second of two plans: %v, want a checkpoint conflict", err)
		}
		f.assertUnchanged(t, before, "the losing consumption")
		f.refusePlan(t, consumer, use2, ObligationConsumed)

		// 7. A failed decision is never consumed.
		f.settle(t, "3", OutcomeFailure)
		f.refusePlan(t, consumer, f.deployUse(t, "release-3"), ObligationDecisionFailed)

		// 8. A decision for another workload, another policy digest or
		// policy, another action and a subject without a sealed gate.
		foreign := f.seedGate(t, "4", nil)
		f.seedForeignDecision(t, foreign)
		f.refusePlan(t, consumer, f.deployUse(t, "release-4"), ObligationMismatch)
		otherDigest := use
		otherDigest.PolicyDigest = Frame("another digest")
		f.refusePlan(t, consumer, otherDigest, ObligationMismatch)
		otherPolicy := use
		otherPolicy.Policy = "deploy_review_live"
		f.refusePlan(t, consumer, otherPolicy, ObligationMismatch)
		otherAction := use
		otherAction.Action = "archive"
		f.refusePlan(t, consumer, otherAction, ObligationDecisionMissing)
		h.seedPair(t, "9")
		f.refusePlan(t, consumer, f.deployUse(t, "release-9"), ObligationDecisionMissing)

		// 9. A positive contributor expired at the consumption instant:
		// Consume refuses inside the transaction, which rolls back.
		f.settle(t, "5", OutcomeSuccess)
		use5 := f.deployUse(t, "release-5")
		plan5, err := consumer.Plan(h.ctx, use5)
		if err != nil {
			t.Fatal(err)
		}
		base := f.clock.get()
		f.clock.set(base.Add(2 * time.Hour))
		before = f.image(t)
		_, tx, err = f.consumeIn(t, consumer, plan5)
		assertObligation(t, err, ObligationPositiveLapsed)
		if len(tx.committed()) != 0 || len(tx.staged) != 0 {
			t.Errorf("an expired contributor staged %v and committed %v", tx.staged, tx.committed())
		}
		f.assertUnchanged(t, before, "an expired contributor")
		f.refusePlan(t, consumer, use5, ObligationPositiveLapsed)
		f.clock.set(base)

		// 10. A contributor lapsing between Plan and the commit: the guard
		// on its planned fact fails the commit, nothing publishes, and the
		// replan refuses.
		f.settle(t, "6", OutcomeSuccess)
		use6 := f.deployUse(t, "release-6")
		plan6, err := consumer.Plan(h.ctx, use6)
		if err != nil {
			t.Fatal(err)
		}
		f.lapse(t, testCI)
		before = f.image(t)
		if _, _, err := f.consumeIn(t, consumer, plan6); !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("a contributor lapsed after planning: %v, want a checkpoint conflict", err)
		}
		f.assertUnchanged(t, before, "a consumption after a contributor lapsed")
		f.refusePlan(t, consumer, use6, ObligationPositiveLapsed)

		// 11. A contributor lapsed before planning.
		f.lapse(t, testReviewer)
		f.refusePlan(t, consumer, use5, ObligationPositiveLapsed)

		// Every consumption decision is unchanged by the refusals.
		for _, id := range []string{"review-1", "review-2"} {
			if cp := h.peek(t, keyOf(ConsumptionKey(f.gates[id].Subject, "deploy", testNode(id), 1))); cp.Generation != 1 {
				t.Errorf("%s consumption generation %d, want exactly one", id, cp.Generation)
			}
		}
		for _, id := range []string{"review-3", "review-4", "review-5", "review-6"} {
			if cp := h.peek(t, keyOf(ConsumptionKey(f.gates[id].Subject, "deploy", testNode(id), 1))); cp.Generation != 0 {
				t.Errorf("%s was consumed", id)
			}
		}
	})
}

// TestDecisionConsumerContract covers the consumer's construction and
// input contract: an unbuilt consumer, malformed trusted context (an
// internal error, never a refusal), and Consume without a plan or a
// transaction, none of which writes anything.
func TestDecisionConsumerContract(t *testing.T) {
	h := newTestHost(t, testEngines()[0])
	f := newWriterFixture(t, h)
	consumer := newConsumer(t, f)
	use := f.deployUse(t, "release-1")
	before := f.image(t)

	var unbuilt *DecisionConsumer
	if _, err := unbuilt.Plan(h.ctx, use); !errors.Is(err, ErrNoPort) {
		t.Errorf("unbuilt consumer Plan: %v", err)
	}
	if _, err := unbuilt.Consume(h.ctx, nil, nil); !errors.Is(err, ErrNoPort) {
		t.Errorf("unbuilt consumer Consume: %v", err)
	}
	if _, err := (&DecisionConsumer{}).Plan(h.ctx, use); !errors.Is(err, ErrNoPort) {
		t.Errorf("zero consumer Plan: %v", err)
	}

	malformed := map[string]func(*DecisionUse){
		"key subject":       func(u *DecisionUse) { u.Subject = model.RefByKey("release-1") },
		"branch subject":    func(u *DecisionUse) { u.Subject = model.RefByID("release-1", "1") },
		"empty action":      func(u *DecisionUse) { u.Action = "" },
		"invalid policy":    func(u *DecisionUse) { u.Policy = "deploy review" },
		"empty digest":      func(u *DecisionUse) { u.PolicyDigest = "" },
		"empty method":      func(u *DecisionUse) { u.Method = "" },
		"invalid actor":     func(u *DecisionUse) { u.Actor = model.PrincipalRef{Kind: "robot", ID: "r"} },
		"actor without id":  func(u *DecisionUse) { u.Actor = model.PrincipalRef{Kind: "user"} },
		"method with space": func(u *DecisionUse) { u.Method = " node.transition" },
	}
	names := make([]string, 0, len(malformed))
	for name := range malformed {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		u := use
		malformed[name](&u)
		plan, err := consumer.Plan(h.ctx, u)
		if err == nil || plan != nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if _, isRefusal := RefusalOf(err); isRefusal {
			t.Errorf("%s: malformed trusted context refused as %v, want an internal error", name, err)
		}
	}

	tx, err := f.audit.Write(h.ctx, h.lease)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := consumer.Consume(h.ctx, tx, nil); err == nil {
		t.Error("Consume without a plan")
	}
	if _, err := consumer.Consume(h.ctx, tx, &ConsumePlan{}); err == nil {
		t.Error("Consume with a zero plan")
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
	f.mustAttest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, testKey("contract/ci"))
	if _, err := f.approve(t, testReviewer, "review-1", testKey("contract/approve")); err != nil {
		t.Fatal(err)
	}
	plan, err := consumer.Plan(h.ctx, use)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := consumer.Consume(h.ctx, nil, plan); err == nil {
		t.Error("Consume without a transaction")
	}
	if (*ConsumePlan)(nil).LockRequests() != nil {
		t.Error("a nil plan has lock requests")
	}
	locks := plan.LockRequests()
	locks[0].Mode = driver.LockSkipLocked
	if plan.LockRequests()[0].Mode == driver.LockSkipLocked {
		t.Error("LockRequests exposes the plan's lock set")
	}
	after := f.image(t)
	for _, key := range changedKeys(before, after) {
		if key == "checkpoint "+keyOf(ConsumptionKey(testNode("release-1"), "deploy", testNode("review-1"), 1)) {
			t.Errorf("a contract failure consumed the decision")
		}
	}
}

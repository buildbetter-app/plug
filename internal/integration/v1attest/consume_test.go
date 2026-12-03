package v1attest_test

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// at6Subcells lists the AT6-deploy-consume sub-cells in execution and report
// order.
func at6Subcells() []string {
	return []string{"decision-missing", "consume-once", "consumed", "decision-failed", "positive-lapsed",
		"surplus-deactivated", "approvers-lapsed", "surplus-expired", "surplus-lapse-before-commit"}
}

// deployMethod labels the obligated action the diagnostic deploy stands in
// for: the ordinary track's node.transition, composed with the decision
// consumer in the owner's integrated matrix.
const deployMethod = "node.transition"

// deployUse is the trusted context of one labelled diagnostic deploy of
// subjectID: the action consumes the sealed deploy_review decision of the
// subject's gate. The actor is the reserved diagnostic system principal, not
// a fabricated caller; no public request can authenticate as it.
func deployUse(t testing.TB, subjectID string) gateattest.DecisionUse {
	t.Helper()
	digest, ok := gateattest.DeployReviewPolicies().Digest(gateattest.DeployReviewPolicy)
	if !ok {
		t.Fatal("deploy_review is not registered")
	}
	return gateattest.DecisionUse{Subject: nodeRef(subjectID), Action: "deploy", Policy: gateattest.DeployReviewPolicy,
		PolicyDigest: digest, Method: deployMethod, Actor: diagnosticPrincipal()}
}

// newDiagnosticConsumer composes the production DecisionConsumer over the
// host's live store: the production checkpoint storage and policy registry
// (the same StaticPolicies the gate.attest extension's writer uses) and the
// same labelled test adapters the extension uses for sealed instances
// (ordinary-track layout), the principal registry and the clock.
func (h *host) newDiagnosticConsumer(t testing.TB, fx *attestFixture) *gateattest.DecisionConsumer {
	t.Helper()
	checkpoints, ok := h.store.(driver.CheckpointStore)
	if !ok {
		t.Fatal("the store lacks checkpoints")
	}
	storage, err := gateattest.NewCheckpointStorage(h.store)
	check(t, err)
	consumer, err := gateattest.NewDecisionConsumer(gateattest.ConsumerPorts{
		Storage: storage, Instances: &fixtureInstances{store: checkpoints}, Principals: &fixturePrincipals{store: checkpoints},
		Policies: gateattest.DeployReviewPolicies(), Clock: fx.clock.Now,
	})
	check(t, err)
	return consumer
}

// consumeOutcome is what one diagnostic deploy transaction did.
type consumeOutcome struct {
	receipt gateattest.ConsumptionReceipt
	// phase is "committed", or where the transaction stopped: "consume" or
	// "commit".
	phase string
	err   error
}

// consumeDiagnostic runs one labelled engine-level diagnostic deploy
// transaction for plan, the ordinary track's two-phase obligation shape
// after DecisionConsumer.Plan: Write, Lock (exactly the plan's lock set),
// Head, DecisionConsumer.Consume, then CommitNoop as the reserved diagnostic
// system principal (no idempotency key, so no receipt). It reads nothing
// through the store while the transaction is open: the incarnation is read
// before Write. An error rolls the transaction back.
func (h *host) consumeDiagnostic(t testing.TB, step string, fx *attestFixture, consumer *gateattest.DecisionConsumer, plan *gateattest.ConsumePlan) consumeOutcome {
	t.Helper()
	m := h.meta(t)
	locks := plan.LockRequests()
	tx, err := h.store.Write(h.ctx, h.lease)
	check(t, err)
	defer tx.Close()
	committer, ok := tx.(driver.NoopCommitter)
	if !ok {
		t.Fatalf("%s: the transaction cannot publish a CommitNoop", step)
	}
	states, err := tx.Lock(h.ctx, locks)
	check(t, err)
	if len(states) != len(locks) {
		t.Fatalf("%s: the plan's lock set was not acquired", step)
	}
	head, err := tx.Head(h.ctx)
	check(t, err)
	out := consumeOutcome{phase: "committed"}
	var rollback error
	if out.receipt, err = consumer.Consume(h.ctx, tx, plan); err != nil {
		out.phase, out.err = "consume", err
		rollback = tx.Rollback(h.ctx)
	} else if _, err := committer.CommitNoop(h.ctx, driver.ChangesetHeader{
		Incarnation: m.Incarnation, Kind: model.ChangesetWrite, Time: fx.clock.Now(),
		Principal: diagnosticPrincipal(), LockKeys: gateattest.LockKeysOf(locks),
	}); err != nil {
		out.phase, out.err = "commit", err
	}
	headValue, _ := head.Uint64()
	data := object{
		"principal": principalKey(diagnosticPrincipal()), "header": "CommitNoop without idempotency key or method (no receipt)",
		"locks": describeLocks(locks), "states": len(states), "head_under_lock": headValue, "phase": out.phase,
	}
	if out.err != nil {
		data["error"], data["checkpoint_conflict"] = redactText(out.err.Error()), errors.Is(out.err, driver.ErrCheckpointConflict)
		if refusal, ok := gateattest.RefusalOf(out.err); ok {
			data["refusal"] = object{"code": refusal.Code, "reason": refusal.Reason, "class": refusal.Class}
		}
		if rollback != nil {
			data["rollback_error"] = redactText(rollback.Error())
		}
	} else {
		data["decision_key"], data["consumption_key"], data["consumed_at"] = out.receipt.DecisionKey, out.receipt.ConsumptionKey, out.receipt.Consumption.ConsumedAt
	}
	h.rec.readback(t, h.cell, step, "engine-level diagnostic deploy transaction (DecisionConsumer.Plan, then Write, Lock, Head, Consume, CommitNoop as system:v1attest-diagnostic); the public deploy route is the ordinary track's node.transition in the owner's integrated matrix", data)
	if rollback != nil {
		t.Fatalf("%s: rollback after a refused consumption: %s", step, redactText(rollback.Error()))
	}
	return out
}

// refusePlan proves a planning refusal of the diagnostic deploy: no plan,
// exactly the obligation refusal of class (precondition_failed, details
// {reason: obligation_unsatisfied, class}, not retryable), and an identical
// logical digest and head around the attempt.
func (h *host) refusePlan(t testing.TB, step string, consumer *gateattest.DecisionConsumer, use gateattest.DecisionUse, class gateattest.ObligationClass) {
	t.Helper()
	before := h.digest(t, step+"/before")
	plan, err := consumer.Plan(h.ctx, use)
	after := h.digest(t, step+"/after")
	var failure *model.Error
	typed := errors.As(err, &failure) && failure != nil
	data := object{"subject": use.Subject.ID, "action": use.Action, "want_class": class, "plan": plan != nil, "typed": typed}
	if typed {
		data["code"], data["message"], data["hint"], data["details"], data["not_retryable"] = failure.Data.Code, failure.Message, failure.Data.Hint, failure.Data.Details, failure.NotRetryable
	} else if err != nil {
		data["error"] = redactText(err.Error())
	}
	h.rec.readback(t, h.cell, step+"/refusal", "diagnostic deploy refused by DecisionConsumer.Plan before any write transaction", data)
	want := map[string]any{"reason": string(gateattest.ReasonObligationUnsatisfied), "class": string(class)}
	if plan != nil || !typed || failure.Data.Code != gateattest.CodePreconditionFailed || !failure.NotRetryable || !reflect.DeepEqual(failure.Data.Details, want) {
		t.Fatalf("%s: want the obligation refusal %s with no plan, got plan=%t err=%v", step, class, plan != nil, err)
	}
	h.assertZeroWrite(t, step, "a write by a refused deploy consumption", before, after)
}

// deactivatePrincipal is a labelled fixture mutation of the test adapter's
// principal registry: one compare-and-set of p's record at its loaded
// generation marking it inactive with reason.
func (h *host) deactivatePrincipal(t testing.TB, step string, fx *attestFixture, p model.PrincipalRef, reason string) {
	t.Helper()
	key := principalKeyOf(p)
	var updated principalRecord
	published := h.writeCheckpoints(t, step, checkpointFixture{
		Label: "principal registry record of " + actorKeyOf(p) + " deactivated (test adapter facts)", Update: []string{key},
		Stage: func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
			cp := current[key]
			if cp.Generation == 0 {
				return nil, errors.New("principal " + actorKeyOf(p) + " is not registered")
			}
			var r principalRecord
			if err := decodeFixture(cp.Payload, principalRecordKind, &r); err != nil {
				return nil, err
			}
			if !r.Active {
				return nil, errors.New("principal " + actorKeyOf(p) + " is already inactive")
			}
			r.Active, r.Reason = false, reason
			payload, err := encodePrincipal(r)
			updated = r
			return map[string][]byte{key: payload}, err
		},
	})
	fx.mu.Lock()
	fx.principals[actorKeyOf(p)] = updated
	fx.mu.Unlock()
	h.rec.fixture(t, h.cell, step, "test adapter principal registry: one principal deactivated by compare-and-set", object{
		"actor": actorKeyOf(p), "key": key, "generation": published[key].Generation, "active": false, "reason": reason,
	})
}

// TestAT6DeployConsume is the AT6-deploy-consume cell. On each engine every
// decision is produced through the public gate.attest route; the deploy
// action that consumes it runs as a labelled engine-level diagnostic
// transaction (DecisionConsumer.Plan, then Write, Lock, Head, Consume,
// CommitNoop), because the public deploy route is the ordinary track's
// node.transition in the owner's integrated matrix:
//   - decision-missing: a gate with no observation and a gate with only a
//     pending approval refuse decision_missing, writing nothing;
//   - consume-once: after an approve and a ci_pass accepted review-7, the
//     plan locks exactly the instance, subject index, decision and both
//     contributors' facts (share) and the consumption key (update); the
//     consumption commits with the head unchanged and only the checkpoint
//     plane changed, and the consumption record reads back exactly;
//   - consumed: a plan taken before that consumption fails its commit with a
//     checkpoint conflict, and a fresh plan refuses consumed, both writing
//     nothing;
//   - decision-failed: a vetoed gate refuses decision_failed, writing
//     nothing;
//   - positive-lapsed: once a positive contributor of an accepted gate is
//     deactivated, a plan taken before fails its commit and a fresh plan
//     refuses positive_lapsed, both writing nothing.
//
// The decision consumer re-evaluates the sealed policy over the positives
// still live, so a lapsed surplus approver alone never blocks the deploy
// (authority section 3). Four more gates are each accepted with two
// present approvals (human_approval needs one), by fresh approvers
// registered as labelled fixture state, because a lapse is a global fact:
//   - surplus-deactivated: approver b of review-10 is deactivated after
//     settlement; the plan relies on approver a and service:ci only (its
//     lock set holds no fact of b), and the deploy consumes exactly once;
//   - approvers-lapsed: once approver a is deactivated too, a plan of
//     review-11 taken before fails its commit and a fresh plan refuses
//     positive_lapsed, both writing nothing;
//   - surplus-expired: approver d's credential ends 20 minutes after its
//     registration; after the fixture clock moves 21 minutes on, a plan of
//     review-12 taken before the expiry still commits once (the
//     consumption instant finds d expired and the policy holding without
//     it), and a plan of review-13 taken after the expiry drops d;
//   - surplus-lapse-before-commit: approver f of review-14 is deactivated
//     between the plan and the commit, which fails with a checkpoint
//     conflict and writes nothing; the replan drops f and consumes once.
func TestAT6DeployConsume(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		const cell = "AT6-deploy-consume"
		rec.cell(t, cell, "decisions through gate.attest over loopback HTTP JSON-RPC; consumption in a labelled engine-level diagnostic deploy transaction", func(t *testing.T) {
			h, fx := newAttestHost(t, e, rec, cell)
			for _, suffix := range []string{"7", "8", "9"} {
				h.seedPair(t, "seed-pair-"+suffix, suffix)
				h.sealGate(t, "seal-review-"+suffix, fx, "review-"+suffix, "release-"+suffix, author(), nil)
			}
			events, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}
			requireSeedEvents(t, "events-before", events, 10)
			consumer := h.newDiagnosticConsumer(t, fx)
			key := func(label string) string { return idempotencyKey(cell + "/" + e.name + "/" + label) }
			approve, ciPass, ciFail := gateattest.StatementApprove, gateattest.StatementCIPass, gateattest.StatementCIFail
			sub := func(name string, run func(t *testing.T, step string)) {
				rec.subcell(t, cell, name, func(t *testing.T) { run(t, name) })
			}
			// presentApproval is an authorized setup write: p's approve with a
			// fixture-confirmed challenge bound to it is pending and consumes
			// the challenge.
			presentApproval := func(step, gateID string, p model.PrincipalRef) {
				handle := "at6-" + gateID
				params := attestParams(gateID, approve, key(gateID+"/approve"), handle)
				challenge := h.confirmChallenge(t, step+"/confirm", fx, handle, p, params, 5*time.Minute)
				h.requirePending(t, step, fx, p, approve, params, []string{gateattest.LeafHumanApproval}, true)
				requireChallengeState(t, h, step+"/challenge", challenge, 2, challengeConsumed)
				h.rec.readback(t, h.cell, step, "authorized setup write, asserted pending (checkpoints and receipt only); excluded from the zero-write claims", object{"gate": gateID, "actor": actorKeyOf(p)})
			}
			// settle is an authorized setup write: by's statement settles gateID.
			settle := func(step string, want terminalWant) {
				want.subject, want.key = "release-"+want.gate[len("review-"):], key(want.gate+"/"+want.statement)
				want.fromRevision = h.beads[want.gate].Revision
				result, _ := h.requireTerminal(t, step, fx, want, attestParams(want.gate, want.statement, want.key, ""))
				revision, err := result.Revision.Uint64()
				check(t, err)
				events = h.requireDecisionEvent(t, step+"/events", events, revision, want.gate, want.to, want.by)
				h.rec.readback(t, h.cell, step, "authorized setup write, asserted as one decision commit; excluded from the zero-write claims", object{"gate": want.gate, "revision": revision, "outcome": want.outcome})
			}
			accepted := func(gate string, human model.PrincipalRef) terminalWant {
				return terminalWant{
					gate: gate, statement: ciPass, by: ciService(), outcome: gateattest.OutcomeSuccess,
					action: gateattest.ActionAuthorizeRelease, to: gateattest.StatusAccepted,
					entries: []decisionEntry{{human, approve, true}, {ciService(), ciPass, true}},
					leaves: []gateattest.LeafResult{
						{ID: gateattest.LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(human)}},
						{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService())}},
						{ID: gateattest.LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
					},
					contributors: []model.PrincipalRef{human},
				}
			}
			consumptionKeyOf := func(n string) string {
				k, err := gateattest.ConsumptionKey(nodeRef("release-"+n), "deploy", nodeRef("review-"+n), 1)
				check(t, err)
				return k
			}
			requireUnconsumed := func(step, n string) {
				if cp := h.loadCheckpoint(t, step, consumptionKeyOf(n)); cp.Generation != 0 {
					t.Fatalf("%s: review-%s's decision was consumed (generation %d)", step, n, cp.Generation)
				}
			}

			// Authorized setup write 1: the reviewer's present approval of
			// review-7 is pending.
			presentApproval("setup-approve-review-7", "review-7", reviewer())

			sub("decision-missing", func(t *testing.T, step string) {
				h.refusePlan(t, step+"/no-observation", consumer, deployUse(t, "release-8"), gateattest.ObligationDecisionMissing)
				h.refusePlan(t, step+"/pending-only", consumer, deployUse(t, "release-7"), gateattest.ObligationDecisionMissing)
				requireUnconsumed(step+"/consumption", "7")
			})

			// Authorized setup write 2: service:ci's ci_pass accepts review-7.
			settle("setup-settle-review-7", accepted("review-7", reviewer()))

			var stale *gateattest.ConsumePlan
			var consumedOnce bool
			var consumption driver.Checkpoint
			sub("consume-once", func(t *testing.T, step string) {
				use := deployUse(t, "release-7")
				gate, subject := nodeRef("review-7"), nodeRef("release-7")
				instance := fx.sealed(t, "review-7")
				plan, err := consumer.Plan(h.ctx, use)
				check(t, err)
				// A second plan of the same action, taken before any
				// consumption, for the consumed sub-cell.
				second, err := consumer.Plan(h.ctx, use)
				check(t, err)
				decisionKey, err := gateattest.DecisionKey(gate, 1)
				check(t, err)
				consumptionKey := consumptionKeyOf("7")
				want, err := gateattest.MergeLocks([]driver.LockRequest{
					factLock(t, instanceKeyOf(gate), driver.LockShare), factLock(t, subjectKeyOf(subject), driver.LockShare),
					factLock(t, decisionKey, driver.LockShare), factLock(t, consumptionKey, driver.LockUpdate),
					factLock(t, principalKeyOf(reviewer()), driver.LockShare), factLock(t, principalKeyOf(ciService()), driver.LockShare),
				})
				check(t, err)
				h.rec.readback(t, h.cell, step+"/plan", "DecisionConsumer.Plan lock set and identity", object{
					"locks": describeLocks(plan.LockRequests()), "want_locks": describeLocks(want), "gate": plan.Gate().ID, "epoch": plan.Epoch(),
					"decision_key": plan.DecisionKey(), "consumption_key": plan.ConsumptionKey(),
				})
				if !reflect.DeepEqual(plan.LockRequests(), want) || !reflect.DeepEqual(second.LockRequests(), want) {
					t.Fatalf("%s: plan locks %v, want %v", step, describeLocks(plan.LockRequests()), describeLocks(want))
				}
				if plan.Gate().ID != "review-7" || plan.Epoch() != 1 || plan.DecisionKey() != decisionKey || plan.ConsumptionKey() != consumptionKey {
					t.Fatalf("%s: plan identity %s/%d %s %s", step, plan.Gate().ID, plan.Epoch(), plan.DecisionKey(), plan.ConsumptionKey())
				}
				stale = second

				before := h.digest(t, step+"/before")
				earliest := fx.clock.Now()
				out := h.consumeDiagnostic(t, step+"/transaction", fx, consumer, plan)
				latest := fx.clock.Now()
				after := h.digest(t, step+"/after")
				if out.err != nil {
					t.Fatalf("%s: the consumption failed at %s: %s", step, out.phase, redactText(out.err.Error()))
				}
				h.assertCheckpointOnly(t, step, "a graph publication by the consumption's CommitNoop", before, after, false)

				// The consumption record, as labelled readback.
				record, generation := checkpointReadback(t, h, step+"/consumption", consumptionKey, gateattest.DecodeConsumption)
				wantRecord := gateattest.Consumption{Subject: subject, Action: "deploy", Gate: gate, Epoch: 1, DecisionKey: decisionKey,
					WorkloadCommitment: instance.WorkloadCommitment, Method: deployMethod, Actor: diagnosticPrincipal()}
				consumedAt := record.ConsumedAt
				record.ConsumedAt, wantRecord.ConsumedAt = time.Time{}, time.Time{}
				if generation != 1 || !reflect.DeepEqual(record, wantRecord) || consumedAt.Before(earliest) || consumedAt.After(latest) ||
					!out.receipt.Consumption.ConsumedAt.Equal(consumedAt) {
					t.Fatalf("%s: consumption readback generation %d %+v consumed at %s; want %+v consumed within [%s, %s]", step, generation, record, consumedAt, wantRecord, earliest, latest)
				}
				r := out.receipt
				if r.DecisionKey != decisionKey || r.ConsumptionKey != consumptionKey || r.Decision.Outcome != gateattest.OutcomeSuccess ||
					r.Decision.Gate.ID != "review-7" || r.Decision.WorkloadCommitment != instance.WorkloadCommitment || len(r.Decision.Observations) != 2 ||
					r.Instance.Gate.ID != "review-7" || r.Instance.WorkloadCommitment != instance.WorkloadCommitment {
					t.Fatalf("%s: consumption receipt %+v", step, r)
				}
				// The sealed decision itself is unchanged.
				if decision, generation := checkpointReadback(t, h, step+"/decision", decisionKey, gateattest.DecodeDecision); generation != 1 || decision.Outcome != gateattest.OutcomeSuccess {
					t.Fatalf("%s: the decision changed: generation %d outcome %s", step, generation, decision.Outcome)
				}
				consumption = h.loadCheckpoint(t, step+"/consumption-raw", consumptionKey)
				consumedOnce = true
			})

			sub("consumed", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, consumedOnce && stale != nil, "sub-cell consume-once did not consume review-7's decision")
				// A plan taken before the consumption loses at commit.
				before := h.digest(t, step+"/stale-plan/before")
				out := h.consumeDiagnostic(t, step+"/stale-plan", fx, consumer, stale)
				after := h.digest(t, step+"/stale-plan/after")
				if !errors.Is(out.err, driver.ErrCheckpointConflict) {
					t.Fatalf("%s: a second consumption from a plan taken before the first: phase %s err %v, want a checkpoint conflict", step, out.phase, out.err)
				}
				h.assertZeroWrite(t, step+"/stale-plan", "a second consumption of one decision", before, after)
				// A fresh plan refuses consumed.
				h.refusePlan(t, step+"/replan", consumer, deployUse(t, "release-7"), gateattest.ObligationConsumed)
				if cp := h.loadCheckpoint(t, step+"/consumption", consumptionKeyOf("7")); cp.Generation != 1 || string(cp.Payload) != string(consumption.Payload) {
					t.Fatalf("%s: the consumption record changed: generation %d", step, cp.Generation)
				}
			})

			// Authorized setup writes 3 and 4: service:ci's ci_pass on
			// review-8 is pending; service:ci2's ci_fail declines it.
			h.requirePending(t, "setup-ci-pass-review-8", fx, ciService(), ciPass, attestParams("review-8", ciPass, key("review-8/ci_pass"), ""), []string{gateattest.LeafVerification}, false)
			settle("setup-veto-review-8", terminalWant{
				gate: "review-8", statement: ciFail, by: ciService2(), outcome: gateattest.OutcomeFailure,
				action: gateattest.ActionRejectRelease, to: gateattest.StatusDeclined,
				entries: []decisionEntry{{ciService(), ciPass, true}, {ciService2(), ciFail, false}},
				leaves: []gateattest.LeafResult{
					{ID: gateattest.LeafHumanApproval, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
					{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService())}},
					{ID: gateattest.LeafVeto, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService2())}},
				},
				contributors: []model.PrincipalRef{},
			})

			sub("decision-failed", func(t *testing.T, step string) {
				h.refusePlan(t, step, consumer, deployUse(t, "release-8"), gateattest.ObligationDecisionFailed)
				requireUnconsumed(step+"/consumption", "8")
			})

			// Authorized setup writes 5 and 6: user:reviewer2's present
			// approval of review-9 is pending; service:ci's ci_pass accepts it.
			presentApproval("setup-approve-review-9", "review-9", reviewer2())
			settle("setup-settle-review-9", accepted("review-9", reviewer2()))

			sub("positive-lapsed", func(t *testing.T, step string) {
				use := deployUse(t, "release-9")
				// A plan taken while reviewer2 is still active.
				plan, err := consumer.Plan(h.ctx, use)
				check(t, err)
				h.deactivatePrincipal(t, step+"/deactivate", fx, reviewer2(), "deactivated")
				// The plan's guard on reviewer2's registry fact fails the commit.
				before := h.digest(t, step+"/stale-plan/before")
				out := h.consumeDiagnostic(t, step+"/stale-plan", fx, consumer, plan)
				after := h.digest(t, step+"/stale-plan/after")
				if !errors.Is(out.err, driver.ErrCheckpointConflict) {
					t.Fatalf("%s: a consumption planned before the contributor lapsed: phase %s err %v, want a checkpoint conflict", step, out.phase, out.err)
				}
				h.assertZeroWrite(t, step+"/stale-plan", "a consumption relying on a lapsed contributor", before, after)
				// A fresh plan refuses positive_lapsed.
				h.refusePlan(t, step+"/replan", consumer, use, gateattest.ObligationPositiveLapsed)
				requireUnconsumed(step+"/consumption", "9")
			})

			// Surplus approvals. approver(name) is a fresh human registered
			// below as labelled fixture state with its explicit approve
			// permit tuple.
			approver := func(name string) model.PrincipalRef { return userRef("approver-" + name) }
			register := func(step string, p model.PrincipalRef, expires time.Time) {
				h.registerPrincipalUntil(t, step, fx, principalSpec{actor: p, issuer: gateattest.IssuerPeople,
					principalType: gateattest.PrincipalTypeHuman, employment: gateattest.EmploymentCurrent,
					statements: []string{approve}}, installation, expires)
			}
			// approval is an authorized setup write: approver name's approve
			// of gateID with a fixture-confirmed challenge bound to it is
			// pending and consumes the challenge.
			approval := func(step, gateID, name string) {
				p := approver(name)
				handle := "at6-" + gateID + "-" + name
				params := attestParams(gateID, approve, key(gateID+"/approve/"+name), handle)
				challenge := h.confirmChallenge(t, step+"/confirm", fx, handle, p, params, 5*time.Minute)
				h.requirePending(t, step, fx, p, approve, params, []string{gateattest.LeafHumanApproval}, true)
				requireChallengeState(t, h, step+"/challenge", challenge, 2, challengeConsumed)
				h.rec.readback(t, h.cell, step, "authorized setup write, asserted pending (checkpoints and receipt only); excluded from the zero-write claims", object{"gate": gateID, "actor": actorKeyOf(p)})
			}
			// surplusAccepted is the decision service:ci's ci_pass seals on
			// a gate both humans approved: human_approval counts both.
			surplusAccepted := func(gate string, humans ...model.PrincipalRef) terminalWant {
				want := accepted(gate, humans[0])
				want.entries = nil
				keys := make([]string, 0, len(humans))
				for _, p := range humans {
					want.entries = append(want.entries, decisionEntry{p, approve, true})
					keys = append(keys, actorKeyOf(p))
				}
				want.entries = append(want.entries, decisionEntry{ciService(), ciPass, true})
				slices.Sort(keys)
				want.leaves[0] = gateattest.LeafResult{ID: gateattest.LeafHumanApproval, Min: 1, Count: len(humans), Satisfied: true, Keys: keys}
				want.contributors = humans
				return want
			}
			// requirePlanLocks requires plan's lock set to be share on the
			// sealed instance, the subject index, the decision and exactly
			// the relied-on contributors' registry facts, and update on the
			// consumption key.
			requirePlanLocks := func(t *testing.T, step, n string, plan *gateattest.ConsumePlan, relied ...model.PrincipalRef) {
				gate, subject := nodeRef("review-"+n), nodeRef("release-"+n)
				decisionKey, err := gateattest.DecisionKey(gate, 1)
				check(t, err)
				set := []driver.LockRequest{factLock(t, instanceKeyOf(gate), driver.LockShare), factLock(t, subjectKeyOf(subject), driver.LockShare),
					factLock(t, decisionKey, driver.LockShare), factLock(t, consumptionKeyOf(n), driver.LockUpdate)}
				names := make([]string, 0, len(relied))
				for _, p := range relied {
					set = append(set, factLock(t, principalKeyOf(p), driver.LockShare))
					names = append(names, actorKeyOf(p))
				}
				want, err := gateattest.MergeLocks(set)
				check(t, err)
				h.rec.readback(t, h.cell, step+"/plan", "DecisionConsumer.Plan lock set: share on the instance, subject index, decision and the relied-on contributors' registry facts, update on the consumption key", object{
					"locks": describeLocks(plan.LockRequests()), "want_locks": describeLocks(want), "relied_on": names,
				})
				if !reflect.DeepEqual(plan.LockRequests(), want) {
					t.Fatalf("%s: plan locks %v, want %v (relied on %v)", step, describeLocks(plan.LockRequests()), describeLocks(want), names)
				}
			}
			// consumeOnce runs plan's diagnostic consumption of review-n,
			// which must commit with only the checkpoint plane changed and
			// the exact consumption record read back, after which a fresh
			// plan refuses consumed.
			consumeOnce := func(t *testing.T, step, n string, plan *gateattest.ConsumePlan) {
				gate, subject := nodeRef("review-"+n), nodeRef("release-"+n)
				instance := fx.sealed(t, "review-"+n)
				decisionKey, err := gateattest.DecisionKey(gate, 1)
				check(t, err)
				before := h.digest(t, step+"/before")
				earliest := fx.clock.Now()
				out := h.consumeDiagnostic(t, step+"/transaction", fx, consumer, plan)
				latest := fx.clock.Now()
				after := h.digest(t, step+"/after")
				if out.err != nil {
					t.Fatalf("%s: the consumption failed at %s: %s", step, out.phase, redactText(out.err.Error()))
				}
				h.assertCheckpointOnly(t, step, "a graph publication by the consumption's CommitNoop", before, after, false)
				record, generation := checkpointReadback(t, h, step+"/consumption", consumptionKeyOf(n), gateattest.DecodeConsumption)
				wantRecord := gateattest.Consumption{Subject: subject, Action: "deploy", Gate: gate, Epoch: 1, DecisionKey: decisionKey,
					WorkloadCommitment: instance.WorkloadCommitment, Method: deployMethod, Actor: diagnosticPrincipal()}
				consumedAt := record.ConsumedAt
				record.ConsumedAt = time.Time{}
				if generation != 1 || !reflect.DeepEqual(record, wantRecord) || consumedAt.Before(earliest) || consumedAt.After(latest) ||
					!out.receipt.Consumption.ConsumedAt.Equal(consumedAt) {
					t.Fatalf("%s: consumption readback generation %d %+v consumed at %s; want %+v consumed within [%s, %s]", step, generation, record, consumedAt, wantRecord, earliest, latest)
				}
				if r := out.receipt; r.DecisionKey != decisionKey || r.ConsumptionKey != consumptionKeyOf(n) || r.Decision.Outcome != gateattest.OutcomeSuccess ||
					r.Decision.Gate.ID != "review-"+n || r.Instance.WorkloadCommitment != instance.WorkloadCommitment {
					t.Fatalf("%s: consumption receipt %+v", step, r)
				}
				h.refusePlan(t, step+"/replan", consumer, deployUse(t, "release-"+n), gateattest.ObligationConsumed)
			}

			// Authorized setup writes 7-22: five more gates, six approvers
			// (approver d's credential ends 20 minutes after registration),
			// two present approvals per gate, then service:ci's ci_pass
			// accepts each gate with both approvals counted.
			for _, suffix := range []string{"10", "11", "12", "13", "14"} {
				h.seedPair(t, "seed-pair-"+suffix, suffix)
				h.sealGate(t, "seal-review-"+suffix, fx, "review-"+suffix, "release-"+suffix, author(), nil)
			}
			if events, err = h.eventsDiagnostic(t, "events-surplus-seeded"); err != nil {
				t.Fatalf("events-surplus-seeded: the engine events reader failed: %s", redactText(err.Error()))
			}
			registered := fx.clock.Now()
			for _, name := range []string{"a", "b", "c", "e", "f"} {
				register("register-approver-"+name, approver(name), registered.Add(12*time.Hour))
			}
			dExpires := registered.Add(20 * time.Minute)
			register("register-approver-d", approver("d"), dExpires)
			for _, setup := range []struct {
				n     string
				names []string
			}{{"10", []string{"a", "b"}}, {"11", []string{"a", "b"}}, {"12", []string{"c", "d"}}, {"13", []string{"c", "d"}}, {"14", []string{"e", "f"}}} {
				humans := make([]model.PrincipalRef, 0, len(setup.names))
				for _, name := range setup.names {
					approval("setup-approve-review-"+setup.n+"-"+name, "review-"+setup.n, name)
					humans = append(humans, approver(name))
				}
				settle("setup-settle-review-"+setup.n, surplusAccepted("review-"+setup.n, humans...))
			}

			var bLapsed bool
			sub("surplus-deactivated", func(t *testing.T, step string) {
				h.deactivatePrincipal(t, step+"/deactivate-b", fx, approver("b"), "deactivated")
				bLapsed = true
				plan, err := consumer.Plan(h.ctx, deployUse(t, "release-10"))
				if err != nil {
					t.Fatalf("%s: a lapsed surplus approver refused the plan: %v", step, err)
				}
				requirePlanLocks(t, step, "10", plan, approver("a"), ciService())
				consumeOnce(t, step, "10", plan)
			})

			sub("approvers-lapsed", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, bLapsed, "sub-cell surplus-deactivated did not deactivate approver b")
				use := deployUse(t, "release-11")
				// A plan taken while approver a is still active relies on it.
				plan, err := consumer.Plan(h.ctx, use)
				check(t, err)
				requirePlanLocks(t, step+"/stale", "11", plan, approver("a"), ciService())
				h.deactivatePrincipal(t, step+"/deactivate-a", fx, approver("a"), "deactivated")
				before := h.digest(t, step+"/stale-plan/before")
				out := h.consumeDiagnostic(t, step+"/stale-plan", fx, consumer, plan)
				after := h.digest(t, step+"/stale-plan/after")
				if !errors.Is(out.err, driver.ErrCheckpointConflict) {
					t.Fatalf("%s: a consumption planned before the last approver lapsed: phase %s err %v, want a checkpoint conflict", step, out.phase, out.err)
				}
				h.assertZeroWrite(t, step+"/stale-plan", "a consumption relying on a lapsed approver", before, after)
				h.refusePlan(t, step+"/replan", consumer, use, gateattest.ObligationPositiveLapsed)
				requireUnconsumed(step+"/consumption", "11")
			})

			sub("surplus-expired", func(t *testing.T, step string) {
				early, err := consumer.Plan(h.ctx, deployUse(t, "release-12"))
				check(t, err)
				requirePlanLocks(t, step+"/early", "12", early, approver("c"), approver("d"), ciService())
				fx.clock.advance(21 * time.Minute)
				now := fx.clock.Now()
				h.rec.fixture(t, h.cell, step+"/clock", "fixture clock moved forward past approver d's credential expiry (clock port of the writer, the consumer and the test adapters only)", object{
					"advanced": "21m", "now": now, "approver_d_expires_at": dExpires.UTC(),
				})
				if now.Before(dExpires) {
					t.Fatalf("%s: the fixture clock %s did not pass approver d's expiry %s", step, now, dExpires)
				}
				// The early plan relied on d; at the consumption instant d is
				// expired and the policy still holds with approver c.
				consumeOnce(t, step+"/early-plan", "12", early)
				late, err := consumer.Plan(h.ctx, deployUse(t, "release-13"))
				if err != nil {
					t.Fatalf("%s: an expired surplus approver refused the plan: %v", step, err)
				}
				requirePlanLocks(t, step+"/late", "13", late, approver("c"), ciService())
				consumeOnce(t, step+"/late-plan", "13", late)
			})

			sub("surplus-lapse-before-commit", func(t *testing.T, step string) {
				use := deployUse(t, "release-14")
				plan, err := consumer.Plan(h.ctx, use)
				check(t, err)
				requirePlanLocks(t, step, "14", plan, approver("e"), approver("f"), ciService())
				h.deactivatePrincipal(t, step+"/deactivate-f", fx, approver("f"), "deactivated")
				// The plan's guard on f's registry fact fails the commit.
				before := h.digest(t, step+"/stale-plan/before")
				out := h.consumeDiagnostic(t, step+"/stale-plan", fx, consumer, plan)
				after := h.digest(t, step+"/stale-plan/after")
				if !errors.Is(out.err, driver.ErrCheckpointConflict) {
					t.Fatalf("%s: a consumption planned before a relied-on surplus approver lapsed: phase %s err %v, want a checkpoint conflict", step, out.phase, out.err)
				}
				h.assertZeroWrite(t, step+"/stale-plan", "a consumption relying on a lapsed surplus approver", before, after)
				replan, err := consumer.Plan(h.ctx, use)
				if err != nil {
					t.Fatalf("%s: the replan after a surplus lapse: %v", step, err)
				}
				requirePlanLocks(t, step+"/replan", "14", replan, approver("e"), ciService())
				consumeOnce(t, step+"/replanned", "14", replan)
			})

			// The log stays readable; consumptions publish no event.
			after, err := h.eventsDiagnostic(t, "events-after")
			if err != nil {
				t.Fatalf("events-after: the engine events reader failed: %s", redactText(err.Error()))
			}
			if len(after) != len(events) {
				t.Fatalf("events-after: diagnostic consumptions and refusals must publish no event: %d -> %d events", len(events), len(after))
			}
			final := h.digest(t, "final")
			h.rec.readback(t, h.cell, "summary", "AT6 deploy consumption outcome", object{
				"engine": e.name, "head": final.Head, "receipts": final.Receipts, "checkpoints": final.Checkpoints,
				"events": len(after), "fence_tickets": fx.fence.count(),
				"consumptions": object{"review-7": consumedOnce},
				"surplus":      object{"approver_b_lapsed": bLapsed, "gates": []string{"review-10", "review-11", "review-12", "review-13", "review-14"}},
			})
		})
	})
}

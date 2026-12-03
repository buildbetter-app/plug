package v1attest_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// AT7-continuity-gap: executable record of V1 provisional simplification 5
// (continuity-lite). The writer and the decision consumer recheck a stored
// positive only for being active, unexpired and the same identity now
// (Principals.Contributor and Live). Two consequences follow, and the
// principals design and authority section 3 require the opposite of both:
//   - a contributor deactivated after it attested and then reactivated with
//     the same identity counts again, because V1 keeps no durable record of
//     the lapse (a remove/re-add must end the lifetime durably);
//   - a change of a protected field, a membership or a grant after
//     submission is never rechecked, because the Contributor port carries no
//     eligibility facts and the writer never reruns admission for a stored
//     observation (changed eligibility must disqualify the positive).
//
// These sub-cells pin today's documented V1 outcome on both engines, so the
// gap is visible and any change to it is deliberate. They are not
// acceptance coverage of the spec rule. continuityEnforced names the switch:
// the B0 continuity work (a registry lapse epoch recorded at submission,
// eligibility facts on Contributor and admission rerun for each counted
// leaf, see the leaf handoff) sets it, and every sub-cell then asserts the
// spec outcome it records today as spec_outcome: the gate staying pending,
// or the deploy refusing positive_lapsed.
const continuityEnforced = false

// at7Subcells lists the AT7-continuity-gap sub-cells in execution and
// report order.
func at7Subcells() []string {
	return []string{"resurrection-settles", "resurrection-consumes", "eligibility-settles", "eligibility-consumes"}
}

// mutatePrincipal is a labelled fixture mutation of the test adapter's
// principal registry: one compare-and-set of p's record at its loaded
// generation, applying mutate. It returns the record generations before and
// after.
func (h *host) mutatePrincipal(t testing.TB, step string, fx *attestFixture, p model.PrincipalRef, label string, mutate func(*principalRecord) error) (uint64, uint64) {
	t.Helper()
	key := principalKeyOf(p)
	var updated principalRecord
	var loaded uint64
	published := h.writeCheckpoints(t, step, checkpointFixture{
		Label: "principal registry record of " + actorKeyOf(p) + ": " + label + " (test adapter facts)", Update: []string{key},
		Stage: func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
			cp := current[key]
			if cp.Generation == 0 {
				return nil, errors.New("principal " + actorKeyOf(p) + " is not registered")
			}
			var r principalRecord
			if err := decodeFixture(cp.Payload, principalRecordKind, &r); err != nil {
				return nil, err
			}
			if err := mutate(&r); err != nil {
				return nil, err
			}
			payload, err := encodePrincipal(r)
			updated, loaded = r, cp.Generation
			return map[string][]byte{key: payload}, err
		},
	})
	fx.mu.Lock()
	fx.principals[actorKeyOf(p)] = updated
	fx.mu.Unlock()
	h.rec.fixture(t, h.cell, step, "test adapter principal registry: one principal record changed by compare-and-set ("+label+")", object{
		"actor": actorKeyOf(p), "key": key, "generation_before": loaded, "generation": published[key].Generation,
		"active": updated.Active, "reason": updated.Reason, "fields": updated.Fields, "credential_id_unchanged": true,
	})
	return loaded, published[key].Generation
}

// reactivatePrincipal marks an inactive registry record active again with
// the same identity, credential and expiry.
func (h *host) reactivatePrincipal(t testing.TB, step string, fx *attestFixture, p model.PrincipalRef) (uint64, uint64) {
	t.Helper()
	return h.mutatePrincipal(t, step, fx, p, "reactivated with the same identity and credential", func(r *principalRecord) error {
		if r.Active {
			return errors.New("principal " + actorKeyOf(p) + " is already active")
		}
		r.Active, r.Reason = true, ""
		return nil
	})
}

// setEmployment changes the protected employment field of an active
// registry record; the record stays active.
func (h *host) setEmployment(t testing.TB, step string, fx *attestFixture, p model.PrincipalRef, employment string) (uint64, uint64) {
	t.Helper()
	return h.mutatePrincipal(t, step, fx, p, "employment set to "+employment+", record still active", func(r *principalRecord) error {
		if !r.Active {
			return errors.New("principal " + actorKeyOf(p) + " is inactive")
		}
		r.Fields[gateattest.FieldEmployment] = employment
		return nil
	})
}

// TestAT7ContinuityGap is the AT7-continuity-gap cell. On each engine,
// through the public loopback route of the stock fixed host with the
// gate.attest extension, fresh approvers (labelled fixture registrations)
// approve fresh gates with presence; the lapse and the eligibility change
// are labelled compare-and-set writes of the test adapter's registry; the
// deploys run as the labelled diagnostic transaction of AT6:
//   - resurrection-settles: approver a approves review-c1 and its twin
//     review-c1t, then is deactivated. While a is inactive, service:ci's
//     ci_pass leaves the twin pending (a's approval is not live). Once a
//     is reactivated with the same identity and credential, service:ci's
//     ci_pass settles review-c1 accepted with a's pre-lapse approval
//     counted live (V1). Spec: review-c1 stays pending.
//   - resurrection-consumes: approver b approves review-c2 and service:ci
//     accepts it. While b is inactive the deploy refuses positive_lapsed;
//     once b is reactivated the deploy consumes once (V1). Spec: it keeps
//     refusing positive_lapsed.
//   - eligibility-settles: approver c approves review-c3, then c's
//     employment becomes former while its record stays active. A fresh
//     approve by c is refused forbidden {ineligible, field}, but
//     service:ci's ci_pass settles review-c3 accepted counting c's earlier
//     approval live (V1). Spec: review-c3 stays pending.
//   - eligibility-consumes: approver d approves review-c4, service:ci
//     accepts it, then d's employment becomes former; the deploy consumes
//     once (V1). Spec: it refuses positive_lapsed.
//
// Each sub-cell records its V1 outcome (asserted) and the spec outcome
// (recorded) as labelled readback.
func TestAT7ContinuityGap(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		const cell = "AT7-continuity-gap"
		rec.cell(t, cell, "gate.attest over loopback HTTP JSON-RPC; registry lapse and field changes as labelled fixture writes; deploys in the labelled engine-level diagnostic transaction; pins the documented V1 continuity gap", func(t *testing.T) {
			h, fx := newAttestHost(t, e, rec, cell)
			suffixes := []string{"c1", "c1t", "c2", "c3", "c3f", "c4"}
			for _, suffix := range suffixes {
				h.seedPair(t, "seed-pair-"+suffix, suffix)
				h.sealGate(t, "seal-review-"+suffix, fx, "review-"+suffix, "release-"+suffix, author(), nil)
			}
			events, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}
			requireSeedEvents(t, "events-before", events, 4+2*len(suffixes))
			consumer := h.newDiagnosticConsumer(t, fx)
			key := func(label string) string { return idempotencyKey(cell + "/" + e.name + "/" + label) }
			approve, ciPass := gateattest.StatementApprove, gateattest.StatementCIPass
			sub := func(name string, run func(t *testing.T, step string)) {
				rec.subcell(t, cell, name, func(t *testing.T) { run(t, name) })
			}
			member := func(name string) model.PrincipalRef { return userRef("continuity-" + name) }
			for _, name := range []string{"a", "b", "c", "d"} {
				h.registerPrincipalUntil(t, "register-continuity-"+name, fx, principalSpec{actor: member(name), issuer: gateattest.IssuerPeople,
					principalType: gateattest.PrincipalTypeHuman, employment: gateattest.EmploymentCurrent,
					statements: []string{approve}}, installation, fx.clock.Now().Add(12*time.Hour))
			}
			// approval is an authorized setup write: the member's present
			// approve of gateID is pending and consumes its challenge.
			approval := func(t *testing.T, step, gateID, name string) {
				p := member(name)
				handle := "at7-" + gateID + "-" + name
				params := attestParams(gateID, approve, key(gateID+"/approve/"+name), handle)
				challenge := h.confirmChallenge(t, step+"/confirm", fx, handle, p, params, 5*time.Minute)
				h.requirePending(t, step, fx, p, approve, params, []string{gateattest.LeafHumanApproval}, true)
				requireChallengeState(t, h, step+"/challenge", challenge, 2, challengeConsumed)
			}
			accepted := func(gate string, human model.PrincipalRef) terminalWant {
				return terminalWant{
					gate: gate, subject: "release-" + gate[len("review-"):], statement: ciPass, by: ciService(), key: key(gate + "/" + ciPass),
					outcome: gateattest.OutcomeSuccess, action: gateattest.ActionAuthorizeRelease, to: gateattest.StatusAccepted,
					fromRevision: h.beads[gate].Revision,
					entries:      []decisionEntry{{human, approve, true}, {ciService(), ciPass, true}},
					leaves: []gateattest.LeafResult{
						{ID: gateattest.LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(human)}},
						{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService())}},
						{ID: gateattest.LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
					},
					contributors: []model.PrincipalRef{human},
				}
			}
			// accept is an authorized setup write: service:ci's ci_pass
			// settles gate accepted after the member's approval, with no gap
			// in between (V1 and spec agree).
			accept := func(t *testing.T, step, gate string, human model.PrincipalRef) {
				want := accepted(gate, human)
				result, _ := h.requireTerminal(t, step, fx, want, attestParams(gate, ciPass, want.key, ""))
				revision, err := result.Revision.Uint64()
				check(t, err)
				events = h.requireDecisionEvent(t, step+"/events", events, revision, gate, gateattest.StatusAccepted, ciService())
			}
			// settleAfterGap runs service:ci's ci_pass on gate after the
			// member's approval and a gap: V1 settles it accepted with the
			// approval counted live; with continuityEnforced it must stay
			// pending. It records both outcomes.
			settleAfterGap := func(t *testing.T, step, gate string, human model.PrincipalRef, gap string) {
				h.rec.readback(t, h.cell, step+"/expectation", "AT7 pins the documented V1 continuity gap (provisional simplification 5); spec_outcome is the authority section 3 outcome the B0 continuity work must produce", object{
					"gate": gate, "approver": actorKeyOf(human), "gap": gap, "continuity_enforced": continuityEnforced,
					"v1_outcome": "accepted, the approval counted live", "spec_outcome": "pending, the approval not live",
				})
				if continuityEnforced {
					h.requirePending(t, step, fx, ciService(), ciPass, attestParams(gate, ciPass, key(gate+"/"+ciPass), ""),
						[]string{gateattest.LeafVerification}, false)
					return
				}
				accept(t, step, gate, human)
			}
			// deploy runs the labelled diagnostic deploy of release-n: V1
			// consumes once; with continuityEnforced it must refuse
			// positive_lapsed. It records both outcomes.
			deploy := func(t *testing.T, step, n, gap string) {
				use := deployUse(t, "release-"+n)
				h.rec.readback(t, h.cell, step+"/expectation", "AT7 pins the documented V1 continuity gap (provisional simplification 5); spec_outcome is the authority section 3 outcome the B0 continuity work must produce", object{
					"subject": "release-" + n, "gap": gap, "continuity_enforced": continuityEnforced,
					"v1_outcome": "consumed once", "spec_outcome": "precondition_failed obligation_unsatisfied positive_lapsed",
				})
				if continuityEnforced {
					h.refusePlan(t, step, consumer, use, gateattest.ObligationPositiveLapsed)
					return
				}
				plan, err := consumer.Plan(h.ctx, use)
				if err != nil {
					t.Fatalf("%s: the V1 plan refused: %v", step, err)
				}
				before := h.digest(t, step+"/before")
				out := h.consumeDiagnostic(t, step+"/transaction", fx, consumer, plan)
				after := h.digest(t, step+"/after")
				if out.err != nil {
					t.Fatalf("%s: the V1 consumption failed at %s: %s", step, out.phase, redactText(out.err.Error()))
				}
				h.assertCheckpointOnly(t, step, "a graph publication by the consumption's CommitNoop", before, after, false)
				h.refusePlan(t, step+"/replan", consumer, use, gateattest.ObligationConsumed)
			}
			// requireStoredIdentity reads the member's stored approval of gate
			// back and records the registry generation it saw next to the
			// registry record's generation now: V1 compares neither.
			requireStoredIdentity := func(t *testing.T, step, gate, name string, now uint64) {
				p := member(name)
				observationKey, err := gateattest.ObservationKey(nodeRef(gate), 1, actorKeyOf(p), approve)
				check(t, err)
				observation, generation := checkpointReadback(t, h, step, observationKey, gateattest.DecodeObservation)
				fx.mu.Lock()
				registry := fx.principals[actorKeyOf(p)]
				fx.mu.Unlock()
				h.rec.readback(t, h.cell, step+"/identity", "the stored approval's identity against the registry record now (V1 compares installation, issuer, subject and credential only)", object{
					"observation_generation": generation, "identity_credential_id": observation.Identity.CredentialID,
					"registry_credential_id": registry.CredentialID, "registry_record_generation_now": now,
				})
				if generation != 1 || observation.Identity.CredentialID != registry.CredentialID {
					t.Fatalf("%s: the stored approval of %s is not the member's (generation %d)", step, gate, generation)
				}
			}

			sub("resurrection-settles", func(t *testing.T, step string) {
				approval(t, step+"/setup-approve", "review-c1", "a")
				approval(t, step+"/setup-approve-twin", "review-c1t", "a")
				h.deactivatePrincipal(t, step+"/deactivate", fx, member("a"), "deactivated")
				// While a is inactive its approval is not live: the twin's
				// ci_pass leaves it pending (the lapse is seen when it is
				// current).
				h.requirePending(t, step+"/twin-ci-pass", fx, ciService(), ciPass,
					attestParams("review-c1t", ciPass, key("review-c1t/"+ciPass), ""), []string{gateattest.LeafVerification}, false)
				_, now := h.reactivatePrincipal(t, step+"/reactivate", fx, member("a"))
				requireStoredIdentity(t, step+"/stored", "review-c1", "a", now)
				settleAfterGap(t, step+"/ci-pass", "review-c1", member("a"), "deactivate and reactivate after the approval")
			})

			sub("resurrection-consumes", func(t *testing.T, step string) {
				approval(t, step+"/setup-approve", "review-c2", "b")
				accept(t, step+"/setup-settle", "review-c2", member("b"))
				h.deactivatePrincipal(t, step+"/deactivate", fx, member("b"), "deactivated")
				// While b is inactive the deploy refuses positive_lapsed.
				h.refusePlan(t, step+"/while-inactive", consumer, deployUse(t, "release-c2"), gateattest.ObligationPositiveLapsed)
				h.reactivatePrincipal(t, step+"/reactivate", fx, member("b"))
				deploy(t, step+"/deploy", "c2", "deactivate and reactivate after settlement")
			})

			sub("eligibility-settles", func(t *testing.T, step string) {
				approval(t, step+"/setup-approve", "review-c3", "c")
				_, now := h.setEmployment(t, step+"/former", fx, member("c"), "former")
				// A fresh approve by c is refused for the changed field.
				handle := "at7-review-c3f-c"
				params := attestParams("review-c3f", approve, key("review-c3f/approve/c"), handle)
				challenge := h.confirmChallenge(t, step+"/fresh-confirm", fx, handle, member("c"), params, 5*time.Minute)
				h.refuse(t, fx, step+"/fresh-approve", refusalCase{refusalWant: refusalWant{status: http.StatusOK, code: string(gateattest.CodeForbidden),
					details: object{"reason": string(gateattest.ReasonIneligible), "class": string(gateattest.ClassField)}},
					phase: "planning", suspect: "a write by an approver whose employment field changed"},
					func() rpcResult { return h.call(t, step+"/fresh-approve", member("c"), gateattest.Method, params) })
				requireChallengeState(t, h, step+"/fresh-challenge", challenge, 1, challengeConfirmed)
				requireStoredIdentity(t, step+"/stored", "review-c3", "c", now)
				settleAfterGap(t, step+"/ci-pass", "review-c3", member("c"), "employment current to former after the approval, record active")
			})

			sub("eligibility-consumes", func(t *testing.T, step string) {
				approval(t, step+"/setup-approve", "review-c4", "d")
				accept(t, step+"/setup-settle", "review-c4", member("d"))
				h.setEmployment(t, step+"/former", fx, member("d"), "former")
				deploy(t, step+"/deploy", "c4", "employment current to former after settlement, record active")
			})

			after, err := h.eventsDiagnostic(t, "events-after")
			if err != nil {
				t.Fatalf("events-after: the engine events reader failed: %s", redactText(err.Error()))
			}
			if len(after) != len(events) {
				t.Fatalf("events-after: only the asserted decisions may publish events: %d -> %d events", len(events), len(after))
			}
			final := h.digest(t, "final")
			h.rec.readback(t, h.cell, "summary", "AT7 continuity gap outcome (pinned V1 behaviour, not acceptance coverage)", object{
				"engine": e.name, "head": final.Head, "receipts": final.Receipts, "checkpoints": final.Checkpoints,
				"events": len(after), "fence_tickets": fx.fence.count(), "continuity_enforced": continuityEnforced,
			})
		})
	})
}

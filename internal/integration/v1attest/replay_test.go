package v1attest_test

import (
	"bytes"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// at4Subcells lists the AT4-replay-cold sub-cells in execution and report
// order. They run in sequence on one host and one store: each later step
// relies on the receipts the earlier ones left, so a step whose
// prerequisite did not complete is reported NOT_RUN with that reason.
func at4Subcells() []string {
	return []string{
		"original",
		"replay-identical",
		"replay-fresh-proof",
		"changed-payload",
		"other-actor-scope",
		"replay-after-settle",
		"cold-reopen",
		"replay-after-reopen",
		"replay-revoked-visible",
		"replay-revoked-hidden",
	}
}

// receiptReadback is labelled readback of one gate.attest receipt scope
// (principal, method, idempotency key) through a fresh driver reader of the
// store's incarnation: the stored request hash and the exact result bytes
// the scope replays. It returns nil when the scope holds no receipt.
func (h *host) receiptReadback(t testing.TB, step string, by model.PrincipalRef, key string) *driver.IdempotencyRecord {
	t.Helper()
	m := h.meta(t)
	reader, err := h.store.Read(h.ctx, driver.View{Incarnation: m.Incarnation})
	check(t, err)
	defer reader.Close()
	record, err := reader.IdempotencyByKey(h.ctx, principalKey(by), "", gateattest.Method, key)
	check(t, err)
	data := object{"principal": principalKey(by), "method": gateattest.Method, "idempotency_key": key, "found": record != nil}
	if record != nil {
		results := make([]object, 0, len(record.Commit.Results))
		for _, r := range record.Commit.Results {
			results = append(results, object{"ref": r.Ref.ID, "revision": r.Revision, "record_sha256": sha256Hex(r.Record), "record_bytes": len(r.Record)})
		}
		data["request_hash"], data["response_pending"], data["revision"], data["results"] = record.RequestHash, record.ResponsePending, record.Commit.Revision, results
		data["changeset_revision"] = record.Changeset.Revision
	}
	h.rec.readback(t, h.cell, step, "gate.attest receipt scope through a driver reader (IdempotencyByKey)", data)
	return record
}

// requireReceipt requires the receipt scope of by under key to hold exactly
// one final result for gate: the bytes result, under the request hash of
// params, at revision.
func (h *host) requireReceipt(t testing.TB, step string, by model.PrincipalRef, key, gateID string, params object, result []byte, revision uint64) {
	t.Helper()
	hash, err := gateattest.RequestHash(marshal(t, params))
	check(t, err)
	record := h.receiptReadback(t, step, by, key)
	if record == nil || record.ResponsePending || record.RequestHash != hash || record.Commit.Revision.String() != revisionText(revision) ||
		len(record.Commit.Results) != 1 || record.Commit.Results[0].Ref.ID != gateID || !bytes.Equal(record.Commit.Results[0].Record, result) {
		t.Fatalf("%s: the %s receipt scope of %s under its key does not hold the original result at revision %d (found %t)",
			step, gateattest.Method, principalKey(by), revision, record != nil)
	}
}

// requireNoAdmission requires that no fence admission began since tickets.
func requireNoAdmission(t testing.TB, step string, fx *attestFixture, tickets int) {
	t.Helper()
	if begun := fx.fence.count() - tickets; begun != 0 {
		t.Fatalf("%s: the call began %d fence admissions, want none", step, begun)
	}
}

// replayExpect sends one request that must replay original: the result
// member byte-identical to the original's, the response the original's
// envelope with _meta.replayed, an identical logical digest and head around
// the call, and no fence admission.
func (h *host) replayExpect(t testing.TB, step string, fx *attestFixture, by model.PrincipalRef, params object, original rpcResult) rpcResult {
	t.Helper()
	before := h.digest(t, step+"/before")
	tickets := fx.fence.count()
	replay := h.call(t, step, by, gateattest.Method, params)
	after := h.digest(t, step+"/after")
	h.assertReplayBytes(t, step, original, replay)
	h.assertZeroWrite(t, step, "a write on the replay path", before, after)
	requireNoAdmission(t, step, fx, tickets)
	return replay
}

// revokePermit revokes one explicit attest permit tuple of the test
// adapter (fixture authority state, not store state) and requires that it
// was held.
func (h *host) revokePermit(t testing.TB, step string, fx *attestFixture, tuple permitTuple) {
	t.Helper()
	if !fx.permits.revoke(tuple) {
		t.Fatalf("%s: the attest permit tuple %+v was not held", step, tuple)
	}
	h.rec.fixture(t, h.cell, step, "test adapter attest permit tuple revoked (fixture authority state, not store state)", object{
		"actor": tuple.Actor, "gate_type": tuple.GateType, "project": tuple.Project, "statement": tuple.Statement, "issuer": tuple.Issuer,
		"held": true, "remaining_tuples": len(fx.permits.list()),
	})
}

// TestAT4ReplayCold is the AT4-replay-cold cell. On each engine, through the
// public loopback route of the stock fixed host with the gate.attest
// extension, one idempotency key K1 is used by two principals on review-1:
//  1. original: user:reviewer's approve P1 with challenge C1 is pending and
//     returns the original bytes B1; the reviewer's receipt holds B1;
//  2. replay-identical: P1 again returns B1 byte for byte with
//     _meta.replayed, writing nothing;
//  3. replay-fresh-proof: P1 carrying a fresh, valid challenge C7 bound to
//     the same request returns B1, writing nothing; C7 stays unconsumed
//     (the human proof is not part of the request hash);
//  4. changed-payload: K1 with statement ci_pass is idempotency_key_reused,
//     writing nothing;
//  5. other-actor-scope: service:ci's ci_pass under the same K1 runs in its
//     own receipt scope and settles the gate (accepted, head+1), returning
//     B2; both scopes now hold their own receipt;
//  6. replay-after-settle: the reviewer's replay still returns the pending
//     B1 although the gate is accepted, writing nothing;
//  7. cold-reopen: the server, lease and store are closed, the same DSN is
//     reopened, the host rebuilt and fresh keys issued; the logical digest
//     is equal and a key of the closed host no longer authenticates;
//  8. replay-after-reopen: both scopes replay B1 and B2 byte for byte,
//     writing nothing;
//  9. replay-revoked-visible: with the reviewer's approve permit tuple
//     revoked, the replay is reauthorized and refused forbidden
//     (attest_permit), writing nothing;
//  10. replay-revoked-hidden: service:ci2's ci_pass K10 on review-10 is
//     pending and replays while permitted; with its tuple revoked the
//     replay is not_found, indistinguishable from an unknown gate (a
//     service principal cannot see beads under CP7), writing nothing.
func TestAT4ReplayCold(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		const cell = "AT4-replay-cold"
		rec.cell(t, cell, "gate.attest over loopback HTTP JSON-RPC through the gate.attest host extension and labelled test adapters; replay across receipt scopes and a cold reopen of the same store", func(t *testing.T) {
			h, fx := newAttestHost(t, e, rec, cell)
			h.seedPair(t, "seed-pair-10", "10")
			h.sealGate(t, "seal-review-10", fx, "review-10", "release-10", author(), nil)
			events, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}
			requireSeedEvents(t, "events-before", events, 6)
			key := func(label string) string { return idempotencyKey(cell + "/" + e.name + "/" + label) }
			approve, ciPass := gateattest.StatementApprove, gateattest.StatementCIPass
			sub := func(name string, run func(t *testing.T, step string)) {
				rec.subcell(t, cell, name, func(t *testing.T) { run(t, name) })
			}
			planning := func(code string, details object, suspect string) refusalCase {
				return refusalCase{refusalWant: refusalWant{status: http.StatusOK, code: code, details: details}, phase: "planning", suspect: suspect}
			}

			// One idempotency key, two principals: the reviewer's approve P1
			// (with its fixture-confirmed challenge C1) and service:ci's
			// ci_pass P5.
			k1 := key("K1")
			p1 := attestParams("review-1", approve, k1, "at4-c1")
			c1 := h.confirmChallenge(t, "confirm-c1", fx, "at4-c1", reviewer(), p1, 5*time.Minute)
			p5 := attestParams("review-1", ciPass, k1, "")
			h0 := h.digest(t, "seeded").Head
			var b1, b2 rpcResult
			var haveB1, haveB2, reopened bool

			sub("original", func(t *testing.T, step string) {
				result, call := h.requirePending(t, step, fx, reviewer(), approve, p1, []string{gateattest.LeafHumanApproval}, true)
				if result.Revision.String() != revisionText(h0) {
					t.Fatalf("%s: want the pending answer at H0=%d, got %s", step, h0, result.Revision)
				}
				requireChallengeState(t, h, step+"/challenge", c1, 2, challengeConsumed)
				h.requireReceipt(t, step+"/receipt", reviewer(), k1, "review-1", p1, call.Result, h0)
				b1, haveB1 = call, true
				h.rec.readback(t, h.cell, step+"/b1", "original result bytes B1", object{
					"result_sha256": sha256Hex(call.Result), "response_sha256": sha256Hex(call.Response), "status": result.Status, "revision": result.Revision,
				})
			})

			sub("replay-identical", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, haveB1, "sub-cell original did not record B1")
				h.replayExpect(t, step, fx, reviewer(), p1, b1)
				requireChallengeState(t, h, step+"/challenge", c1, 2, challengeConsumed)
			})

			sub("replay-fresh-proof", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, haveB1, "sub-cell original did not record B1")
				// C7 is a fresh, valid challenge bound to the same request: the
				// binding covers the params without humanPresence, so it equals
				// C1's binding digest.
				withC7 := attestParams("review-1", approve, k1, "at4-c7")
				c7 := h.confirmChallenge(t, step+"/confirm-c7", fx, "at4-c7", reviewer(), withC7, 5*time.Minute)
				fresh := requireChallengeState(t, h, step+"/challenge-c7-before", c7, 1, challengeConfirmed)
				consumed := requireChallengeState(t, h, step+"/challenge-c1", c1, 2, challengeConsumed)
				if fresh.BindingDigest != consumed.BindingDigest {
					t.Fatalf("%s: C7 is not bound to the request P1 (binding %s, C1 %s)", step, fresh.BindingDigest, consumed.BindingDigest)
				}
				h.replayExpect(t, step, fx, reviewer(), withC7, b1)
				requireChallengeState(t, h, step+"/challenge-c7-after", c7, 1, challengeConfirmed)
			})

			sub("changed-payload", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, haveB1, "sub-cell original did not record the reviewer's K1 receipt")
				h.refuse(t, fx, step, planning(string(gateattest.CodeIdempotencyKeyReused), nil, "a changed request under a used key"),
					func() rpcResult {
						return h.call(t, step, reviewer(), gateattest.Method, attestParams("review-1", ciPass, k1, ""))
					})
				h.requireReceipt(t, step+"/receipt", reviewer(), k1, "review-1", p1, b1.Result, h0)
			})

			sub("other-actor-scope", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, haveB1, "sub-cell original did not record the reviewer's approval the decision needs")
				if record := h.receiptReadback(t, step+"/receipt-before", ciService(), k1); record != nil {
					t.Fatalf("%s: service:ci already holds a receipt under K1", step)
				}
				result, _, call := h.requireTerminalCall(t, step, fx, terminalWant{
					gate: "review-1", subject: "release-1", statement: ciPass, by: ciService(), key: k1,
					outcome: gateattest.OutcomeSuccess, action: gateattest.ActionAuthorizeRelease, to: gateattest.StatusAccepted,
					fromRevision: h.beads["review-1"].Revision,
					entries:      []decisionEntry{{reviewer(), approve, true}, {ciService(), ciPass, true}},
					leaves: []gateattest.LeafResult{
						{ID: gateattest.LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(reviewer())}},
						{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService())}},
						{ID: gateattest.LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
					},
					contributors: []model.PrincipalRef{reviewer()},
				}, p5)
				if result.Revision.String() != revisionText(h0+1) || bytes.Equal(call.Result, b1.Result) {
					t.Fatalf("%s: want a fresh terminal answer at H0+1=%d distinct from B1, got %s", step, h0+1, call.Result)
				}
				// Both principals now hold their own receipt under the one key.
				h.requireReceipt(t, step+"/receipt-reviewer", reviewer(), k1, "review-1", p1, b1.Result, h0)
				h.requireReceipt(t, step+"/receipt-ci", ciService(), k1, "review-1", p5, call.Result, h0+1)
				events = h.requireDecisionEvent(t, step+"/events", events, h0+1, "review-1", gateattest.StatusAccepted, ciService())
				b2, haveB2 = call, true
				h.rec.readback(t, h.cell, step+"/b2", "service:ci's original result bytes B2 under the same key", object{
					"result_sha256": sha256Hex(call.Result), "response_sha256": sha256Hex(call.Response), "status": result.Status, "revision": result.Revision,
				})
			})

			sub("replay-after-settle", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, haveB1 && haveB2, "sub-cells original and other-actor-scope did not both complete")
				view, _ := h.beadGet(t, step+"/get", reviewer(), "review-1")
				if view.Status != gateattest.StatusAccepted || view.Revision != h0+1 {
					t.Fatalf("%s: want review-1 accepted at %d before the replay, got %+v", step, h0+1, view)
				}
				replay := h.replayExpect(t, step, fx, reviewer(), p1, b1)
				if answer := attestResult(t, step, replay); answer.Status != gateattest.StatusPending || answer.Decision != nil {
					t.Fatalf("%s: the replay is not the original pending answer: %s", step, replay.Result)
				}
			})

			sub("cold-reopen", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, haveB1 && haveB2, "sub-cells original and other-actor-scope did not both complete")
				// A bearer of the closed host's key provider; never recorded.
				stale, ok := h.tokens[principalKey(reviewer())]
				if !ok {
					t.Fatalf("%s: no key was issued to the reviewer before the reopen", step)
				}
				binds, eventCount := h.binds, len(events)
				before, after := h.coldReopen(t, step)
				h.assertZeroWrite(t, step, "open-time migration or lease bookkeeping outside the excluded lease tables", before, after)
				if h.binds != binds+1 || len(h.tokens) != 0 || fx.writer() == nil {
					t.Fatalf("%s: the host was not rebuilt with a fresh key provider and a bound writer (binds %d -> %d, keys %d)", step, binds, h.binds, len(h.tokens))
				}
				h.refuse(t, fx, step+"/stale-bearer", refusalCase{refusalWant: refusalWant{status: http.StatusUnauthorized, code: string(gateattest.CodeUnauthenticated)},
					phase: "transport", suspect: "a write by a request with a key of the closed host"},
					func() rpcResult {
						return h.rpc.call(t, h.ctx, h.cell, step+"/stale-bearer", "pre-reopen-bearer", stale, gateattest.Method, p1)
					})
				reread, err := h.eventsDiagnostic(t, step+"/events")
				if err != nil {
					t.Fatalf("%s: the engine events reader cannot read the reopened log: %s", step, redactText(err.Error()))
				}
				if len(reread) != eventCount {
					t.Fatalf("%s: the reopened log reads %d events, want %d", step, len(reread), eventCount)
				}
				reopened = true
			})

			sub("replay-after-reopen", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, haveB1 && haveB2 && reopened, "sub-cells original, other-actor-scope and cold-reopen did not all complete")
				h.replayExpect(t, step+"/reviewer", fx, reviewer(), p1, b1)
				h.replayExpect(t, step+"/ci", fx, ciService(), p5, b2)
				h.rec.readback(t, h.cell, step+"/keys", "both replays authenticated with keys issued by the rebuilt host's provider", object{
					"bind": h.binds, "keys_issued_since_reopen": len(h.tokens),
				})
				if len(h.tokens) != 2 {
					t.Fatalf("%s: want two keys issued since the reopen, got %d", step, len(h.tokens))
				}
			})

			sub("replay-revoked-visible", func(t *testing.T, step string) {
				rec.requirePrior(t, cell, step, haveB1, "sub-cell original did not record the reviewer's K1 receipt")
				h.revokePermit(t, step+"/revoke", fx, permitTuple{Actor: actorKeyOf(reviewer()), GateType: gateattest.ReviewGateType, Project: project,
					Statement: approve, Issuer: gateattest.IssuerPeople})
				h.refuse(t, fx, step, planning(string(gateattest.CodeForbidden), object{"reason": string(gateattest.ReasonAttestPermit)}, "a write by a replay without the attest permit"),
					func() rpcResult { return h.call(t, step, reviewer(), gateattest.Method, p1) })
				// The receipt still exists, so the writer took its replay path
				// and refused while reauthorizing it.
				h.requireReceipt(t, step+"/receipt", reviewer(), k1, "review-1", p1, b1.Result, h0)
			})

			sub("replay-revoked-hidden", func(t *testing.T, step string) {
				k10 := key("K10")
				p10 := attestParams("review-10", ciPass, k10, "")
				result, b10 := h.requirePending(t, step+"/ci2-ci-pass", fx, ciService2(), ciPass, p10, []string{gateattest.LeafVerification}, false)
				pendingRevision, err := result.Revision.Uint64()
				check(t, err)
				h.rec.readback(t, h.cell, step+"/ci2-ci-pass", "authorized setup write, asserted pending (checkpoints and receipt only); excluded from the zero-write claims", object{
					"gate": "review-10", "observation": result.Observation.Key,
				})
				h.replayExpect(t, step+"/replay-permitted", fx, ciService2(), p10, b10)
				h.revokePermit(t, step+"/revoke", fx, permitTuple{Actor: actorKeyOf(ciService2()), GateType: gateattest.ReviewGateType, Project: project,
					Statement: ciPass, Issuer: gateattest.IssuerBuild})
				notFound := planning(string(gateattest.CodeNotFound), nil, "a write by a replay of a gate the caller can no longer reach")
				hidden := h.refuse(t, fx, step+"/replay-revoked", notFound, func() rpcResult {
					return h.call(t, step+"/replay-revoked", ciService2(), gateattest.Method, p10)
				})
				unknown := h.refuse(t, fx, step+"/unknown-gate", notFound, func() rpcResult {
					return h.call(t, step+"/unknown-gate", ciService2(), gateattest.Method, attestParams("v1attest-missing", ciPass, key("unknown"), ""))
				})
				h.requireSameRefusal(t, step, []string{"replay-revoked", "unknown-gate"}, hidden, unknown)
				h.requireReceipt(t, step+"/receipt", ciService2(), k10, "review-10", p10, b10.Result, pendingRevision)
			})

			// The log stays readable and holds exactly the one decision event.
			after, err := h.eventsDiagnostic(t, "events-after")
			if err != nil {
				t.Fatalf("events-after: the engine events reader failed: %s", redactText(err.Error()))
			}
			if len(after) != len(events) {
				t.Fatalf("events-after: replays, refusals and the reopen must publish no event: %d -> %d events", len(events), len(after))
			}
			final := h.digest(t, "final")
			decisions := slices.IndexFunc(after, func(e model.DurableEvent) bool { return e.Type == model.EventBeadUpdated }) >= 0
			h.rec.readback(t, h.cell, "summary", "AT4 replay and cold reopen outcome", object{
				"engine": e.name, "h0": h0, "head": final.Head, "receipts": final.Receipts, "checkpoints": final.Checkpoints,
				"events": len(after), "decision_event": decisions, "fence_tickets": fx.fence.count(), "binds": h.binds,
				"b1_result_sha256": sha256Hex(b1.Result), "b2_result_sha256": sha256Hex(b2.Result),
			})
		})
	})
}

package v1attest_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// at3Subcells lists the AT3-refusals sub-cells in execution and report
// order. Each refuses one public request between two complete store
// digests.
func at3Subcells() []string {
	return []string{
		"unauthenticated-missing-bearer",
		"unauthenticated-invalid-bearer",
		"forbidden-outsider",
		"not-found-unknown",
		"not-found-hidden-agent",
		"not-found-non-gate",
		"epoch-mismatch",
		"ineligible-principal-type",
		"ineligible-excluded-author",
		"ineligible-excluded-sponsor",
		"ineligible-inactive",
		"ineligible-membership",
		"ineligible-field",
		"presence-required",
		"proof-missing",
		"proof-stale-expired",
		"proof-stale-mismatched",
		"invalid-carrier",
		"invalid-params-credential-key",
		"proof-replayed-consumed",
		"duplicate-observation",
		"idempotency-key-reused",
		"exclusive-group-conflict",
		"expect-non-gate",
		"epoch-settled",
		"fence-denied",
	}
}

// refusalWant is the exact public refusal of one request.
type refusalWant struct {
	status  int    // HTTP status of the exchange
	code    string // error.data.code
	details object // exact error.data.details; nil or empty means none
	hint    string // exact error.data.hint when hinted
	hinted  bool
}

// requireExactRefusal requires a JSON-RPC error with exactly the wanted
// HTTP status, code, details (no member more or less) and, when hinted,
// hint, flagged not retryable.
func requireExactRefusal(t testing.TB, step string, r rpcResult, want refusalWant) {
	t.Helper()
	if r.ParseErr != "" || r.Error == nil || len(r.Result) != 0 || r.Status != want.status || r.Code != want.code || r.Error.Data.Retryable {
		t.Fatalf("%s: want HTTP %d %s %v, got HTTP %d %s", step, want.status, want.code, want.details, r.Status, redactText(string(r.Response)))
	}
	if len(want.details) == 0 && len(r.Details) != 0 || len(want.details) != 0 && !reflect.DeepEqual(r.Details, map[string]any(want.details)) {
		t.Fatalf("%s: want details %v exactly, got %s", step, want.details, string(r.Error.Data.Details))
	}
	if want.hinted && r.Error.Data.Hint != want.hint {
		t.Fatalf("%s: want hint %q, got %q", step, want.hint, r.Error.Data.Hint)
	}
}

// refusalShape is a refusal's response envelope without its request id and
// its per-response trace ID: what a caller can compare across requests.
func refusalShape(t testing.TB, step string, r rpcResult) string {
	t.Helper()
	var envelope map[string]any
	dec := json.NewDecoder(bytes.NewReader(r.Response))
	dec.UseNumber()
	if err := dec.Decode(&envelope); err != nil {
		t.Fatalf("%s: the refusal envelope is not JSON (was the earlier sub-cell run?): %v", step, err)
	}
	delete(envelope, "id")
	if e, ok := envelope["error"].(map[string]any); ok {
		if data, ok := e["data"].(map[string]any); ok {
			delete(data, "traceId")
		}
	}
	return string(marshal(t, envelope))
}

// requireSameRefusal requires two refusals to be indistinguishable: the
// same HTTP status and the same envelope apart from the request id and the
// trace ID (code, message, hint and details).
func (h *host) requireSameRefusal(t testing.TB, step string, names []string, results ...rpcResult) {
	t.Helper()
	shapes := make([]string, len(results))
	statuses := make([]int, len(results))
	for i, r := range results {
		shapes[i], statuses[i] = refusalShape(t, step, r), r.Status
	}
	same := true
	for i := range results {
		same = same && shapes[i] == shapes[0] && statuses[i] == statuses[0]
	}
	h.rec.readback(t, h.cell, step+"/indistinguishable", "refusal envelopes without request id and trace ID", object{
		"requests": names, "shapes": shapes, "http_statuses": statuses, "identical": same,
	})
	if !same {
		t.Fatalf("%s: the refusals of %v are distinguishable: %v", step, names, shapes)
	}
}

// refusalCase is the expectation of one AT3 sub-cell.
type refusalCase struct {
	refusalWant
	// phase labels where the writer's ordered refusals are expected to stop
	// the call: transport (before the writer), planning (before any write
	// transaction), locked (under the planned locks) or fence (inside the
	// publication boundary). It labels the lock placeholder record only.
	phase string
	// tickets is the number of fence admissions the refused call begins.
	tickets int
	// suspect names what a logical change would most likely come from.
	suspect string
}

// refuse runs one refused public request between two complete store
// digests. It records the PostgreSQL lock placeholder digest (physical,
// excluded from the logical digest) and requires the exact refusal, an
// identical logical digest and head, and exactly the expected fence
// admissions.
func (h *host) refuse(t testing.TB, fx *attestFixture, step string, want refusalCase, call func() rpcResult) rpcResult {
	t.Helper()
	before := h.digest(t, step+"/before")
	tickets := fx.fence.count()
	r := call()
	after := h.digest(t, step+"/after")
	begun := fx.fence.count() - tickets
	locks := object{"expected_phase": want.phase, "physical_changed": physicalChanged(before, after)}
	if h.e.name == "postgres" {
		locks["locks_before"], locks["locks_after"] = before.Physical["locks"], after.Physical["locks"]
	} else {
		locks["note"] = "SQLite keeps no lock placeholder table; nothing physical to record"
	}
	h.rec.readback(t, h.cell, step+"/physical-locks", "PostgreSQL lock placeholder rows (physical digest, excluded from the logical digest; recorded, not asserted)", locks)
	refusal := object{"http_status": r.Status, "code": r.Code, "details": r.Details, "fence_admissions": begun,
		"want_http_status": want.status, "want_code": want.code, "want_details": want.details}
	if r.Error != nil {
		refusal["message"], refusal["hint"], refusal["retryable"] = r.Error.Message, r.Error.Data.Hint, r.Error.Data.Retryable
	}
	h.rec.readback(t, h.cell, step+"/refusal", "public refusal of the request", refusal)
	requireExactRefusal(t, step, r, want.refusalWant)
	h.assertZeroWrite(t, step, want.suspect, before, after)
	if begun != want.tickets {
		t.Fatalf("%s: the refused request began %d fence admissions, want %d", step, begun, want.tickets)
	}
	return r
}

// TestAT3Refusals is the AT3-refusals cell. On each engine, every refusal
// of the gate.attest writer goes through the public loopback route between
// two complete store digests and proves an identical logical digest and
// head, the exact code and details, and no fence admission (one aborted
// admission for the fence refusal); the PostgreSQL lock placeholder digest
// is recorded for every sub-cell. The setup writes some refusals need (a
// present approval, a pending ci_pass and the settling ci_pass) are asserted
// as authorized writes and are excluded from the zero-write claims.
func TestAT3Refusals(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		const cell = "AT3-refusals"
		rec.cell(t, cell, "gate.attest over loopback HTTP JSON-RPC through the gate.attest host extension and labelled test adapters; every refusal between two complete store digests", func(t *testing.T) {
			h, fx := newAttestHost(t, e, rec, cell)
			for _, suffix := range []string{"3", "4"} {
				h.seedPair(t, "seed-pair-"+suffix, suffix)
				h.sealGate(t, "seal-review-"+suffix, fx, "review-"+suffix, "release-"+suffix, author(), nil)
			}
			events, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}
			requireSeedEvents(t, "events-before", events, 8)
			key := func(label string) string { return idempotencyKey(cell + "/" + e.name + "/" + label) }
			approve := gateattest.StatementApprove
			sub := func(name string, run func(t *testing.T, step string)) {
				rec.subcell(t, cell, name, func(t *testing.T) { run(t, name) })
			}
			planning := func(code string, details object, suspect string) refusalCase {
				return refusalCase{refusalWant: refusalWant{status: http.StatusOK, code: code, details: details}, phase: "planning", suspect: suspect}
			}
			forbidden := string(gateattest.CodeForbidden)
			precondition := string(gateattest.CodePreconditionFailed)
			presence := string(gateattest.CodeHumanPresenceRequired)
			ineligible := func(class gateattest.Class) object {
				return object{"reason": string(gateattest.ReasonIneligible), "class": string(class)}
			}

			// Fixture-confirmed challenges (labelled fixture seeding), each
			// bound to exactly one request below. Seeding changes checkpoints,
			// so it all happens before the first sub-cell's digest.
			challenge := func(handle string, p model.PrincipalRef, gateID, label string, lifetime time.Duration) (object, string) {
				params := attestParams(gateID, approve, key(label), handle)
				return params, h.confirmChallenge(t, "confirm-"+handle, fx, handle, p, params, lifetime)
			}
			authorParams, authorChallenge := challenge("at3-author", author(), "review-1", "author", 5*time.Minute)
			sponsorParams, sponsorChallenge := challenge("at3-sponsor", reviewer(), "review-s", "sponsor", 5*time.Minute)
			expiredParams, expiredChallenge := challenge("at3-expired", reviewer(), "review-3", "expired", time.Second)
			_, mismatchChallenge := challenge("at3-mismatch", reviewer(), "review-3", "mismatch-bound", 5*time.Minute)
			setupParams, setupChallenge := challenge("at3-c1", reviewer(), "review-1", "setup-approve", 5*time.Minute)
			duplicateParams, duplicateChallenge := challenge("at3-c5", reviewer(), "review-1", "duplicate", 5*time.Minute)
			fenceParams, fenceChallenge := challenge("at3-fence", reviewer2(), "review-3", "fence", 5*time.Minute)
			// The mismatched request differs from the one its challenge is
			// bound to only in its idempotency key.
			mismatchParams := attestParams("review-3", approve, key("mismatch-sent"), "at3-mismatch")

			// Unauthenticated requests never reach the writer.
			unauthenticated := refusalCase{refusalWant: refusalWant{status: http.StatusUnauthorized, code: string(gateattest.CodeUnauthenticated)},
				phase: "transport", suspect: "a write by an unauthenticated request"}
			sub("unauthenticated-missing-bearer", func(t *testing.T, step string) {
				h.refuse(t, fx, step, unauthenticated, func() rpcResult {
					return h.exchange(t, step, "no-authorization-header", "", gateattest.Method,
						attestParams("review-1", approve, key("unauthenticated-missing"), ""))
				})
			})
			sub("unauthenticated-invalid-bearer", func(t *testing.T, step string) {
				h.refuse(t, fx, step, unauthenticated, func() rpcResult {
					return h.exchange(t, step, "malformed-bearer", "v1attest-malformed-bearer", gateattest.Method,
						attestParams("review-1", approve, key("unauthenticated-invalid"), ""))
				})
			})

			// A visible gate without the attest permit is forbidden.
			sub("forbidden-outsider", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(forbidden, object{"reason": string(gateattest.ReasonAttestPermit)}, "a write by a caller without the attest permit"),
					func() rpcResult {
						return h.call(t, step, outsider(), gateattest.Method, attestParams("review-1", approve, key("outsider"), ""))
					})
			})

			// Unknown, hidden and non-gate refs are indistinguishable.
			notFound := planning(string(gateattest.CodeNotFound), nil, "a write by a request for a gate the caller cannot reach")
			var unknownGate, hiddenGate rpcResult
			sub("not-found-unknown", func(t *testing.T, step string) {
				unknownGate = h.refuse(t, fx, step, notFound, func() rpcResult {
					return h.call(t, step, reviewer(), gateattest.Method, attestParams("v1attest-missing", approve, key("unknown"), ""))
				})
			})
			sub("not-found-hidden-agent", func(t *testing.T, step string) {
				hiddenGate = h.refuse(t, fx, step, notFound, func() rpcResult {
					return h.call(t, step, hiddenAgent(), gateattest.Method, attestParams("review-1", approve, key("hidden"), ""))
				})
				h.requireSameRefusal(t, step, []string{"not-found-unknown", step}, unknownGate, hiddenGate)
			})
			sub("not-found-non-gate", func(t *testing.T, step string) {
				nonGate := h.refuse(t, fx, step, notFound, func() rpcResult {
					return h.call(t, step, reviewer(), gateattest.Method, attestParams("release-1", approve, key("non-gate"), ""))
				})
				h.requireSameRefusal(t, step, []string{"not-found-unknown", "not-found-hidden-agent", step}, unknownGate, hiddenGate, nonGate)
			})

			sub("epoch-mismatch", func(t *testing.T, step string) {
				params := attestParams("review-1", approve, key("epoch"), "")
				params["epoch"] = 2
				h.refuse(t, fx, step, planning(precondition, object{"reason": string(gateattest.ReasonEpochMismatch)}, "a write by a request for another epoch"),
					func() rpcResult { return h.call(t, step, reviewer(), gateattest.Method, params) })
			})

			// Ineligible submissions: each refused class.
			sub("ineligible-principal-type", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(forbidden, ineligible(gateattest.ClassPrincipalType), "a write by an ineligible principal type"),
					func() rpcResult {
						return h.call(t, step, builder(), gateattest.Method, attestParams("review-1", gateattest.StatementCIPass, key("builder"), ""))
					})
			})
			sub("ineligible-excluded-author", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(forbidden, ineligible(gateattest.ClassExcluded), "a write by the excluded author"),
					func() rpcResult { return h.call(t, step, author(), gateattest.Method, authorParams) })
				requireChallengeState(t, h, step+"/challenge", authorChallenge, 1, challengeConfirmed)
			})
			sub("ineligible-excluded-sponsor", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(forbidden, ineligible(gateattest.ClassExcluded), "a write by the author's issuing sponsor"),
					func() rpcResult { return h.call(t, step, reviewer(), gateattest.Method, sponsorParams) })
				requireChallengeState(t, h, step+"/challenge", sponsorChallenge, 1, challengeConfirmed)
			})
			sub("ineligible-inactive", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(forbidden, ineligible(gateattest.ClassInactive), "a write by an inactive principal"),
					func() rpcResult {
						return h.call(t, step, retired(), gateattest.Method, attestParams("review-1", approve, key("retired"), ""))
					})
			})
			sub("ineligible-membership", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(forbidden, ineligible(gateattest.ClassMembership), "a write by a non-member verifier"),
					func() rpcResult {
						return h.call(t, step, ciOutside(), gateattest.Method, attestParams("review-1", gateattest.StatementCIPass, key("ci-outside"), ""))
					})
			})
			sub("ineligible-field", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(forbidden, ineligible(gateattest.ClassField), "a write by a principal failing a protected field"),
					func() rpcResult {
						return h.call(t, step, former(), gateattest.Method, attestParams("review-1", approve, key("former"), ""))
					})
			})

			// Human presence: required, then every stale proof class.
			sub("presence-required", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(presence, object{"class": gateattest.PresenceClassRequired, "reason": string(gateattest.ReasonPresenceLeaf)}, "a write by an approval without a proof"),
					func() rpcResult {
						return h.call(t, step, reviewer(), gateattest.Method, attestParams("review-1", approve, key("no-proof"), ""))
					})
			})
			sub("proof-missing", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(presence, object{"class": "missing", "reason": "challenge_unknown"}, "a write by an approval with an unknown proof"),
					func() rpcResult {
						return h.call(t, step, reviewer(), gateattest.Method, attestParams("review-1", approve, key("unknown-proof"), "at3-unknown"))
					})
			})
			locked := func(details object, suspect string) refusalCase {
				return refusalCase{refusalWant: refusalWant{status: http.StatusOK, code: presence, details: details}, phase: "locked", suspect: suspect}
			}
			sub("proof-stale-expired", func(t *testing.T, step string) {
				before := requireChallengeState(t, h, step+"/challenge-before", expiredChallenge, 1, challengeConfirmed)
				for !fx.clock.Now().After(before.ExpiresAt.Add(100 * time.Millisecond)) {
					time.Sleep(50 * time.Millisecond)
				}
				h.rec.readback(t, h.cell, step+"/clock", "the fixture clock is past the challenge's expiry", object{"expires_at": before.ExpiresAt, "clock": fx.clock.Now()})
				h.refuse(t, fx, step, locked(object{"class": "stale", "reason": "challenge_expired"}, "the expired proof's consumption"),
					func() rpcResult { return h.call(t, step, reviewer(), gateattest.Method, expiredParams) })
				requireChallengeState(t, h, step+"/challenge", expiredChallenge, 1, challengeConfirmed)
			})
			sub("proof-stale-mismatched", func(t *testing.T, step string) {
				h.refuse(t, fx, step, locked(object{"class": "stale", "reason": "binding_mismatch"}, "the mismatched proof's consumption"),
					func() rpcResult { return h.call(t, step, reviewer(), gateattest.Method, mismatchParams) })
				requireChallengeState(t, h, step+"/challenge", mismatchChallenge, 1, challengeConfirmed)
			})

			sub("invalid-carrier", func(t *testing.T, step string) {
				params := attestParams("review-3", gateattest.StatementCIPass, key("carrier"), "at3-carrier")
				want := planning(string(gateattest.CodeInvalidParams), nil, "a write by a ci_pass carrying a presence proof")
				want.hint, want.hinted = "this statement takes no humanPresence proof", true
				h.refuse(t, fx, step, want, func() rpcResult { return h.call(t, step, ciService(), gateattest.Method, params) })
			})

			// An idempotency key that both the wire's and the pipeline's key
			// rules accept, but that carries an API-key token prefix (in either
			// letter case), would be copied into the protected records, whose
			// encoder refuses credential-shaped text. It is refused from the
			// request alone, before any read, as invalid params; the request is
			// otherwise one the writer would record (service:ci's ci_pass).
			sub("invalid-params-credential-key", func(t *testing.T, step string) {
				want := planning(string(gateattest.CodeInvalidParams), nil, "a write by a request whose key carries credential-shaped text")
				want.hint, want.hinted = "the idempotency key must not contain credential-shaped text", true
				names := []string{"lower-case-prefix", "upper-case-prefix"}
				var refused []rpcResult
				for i, k := range []string{"plg_k_AAAAAAAAAAAAAAAAAAAAAA", "PLG_K_AAAAAAAAAAAAAAAAAAAAAA"} {
					label := step + "/" + names[i]
					params := attestParams("review-3", gateattest.StatementCIPass, k, "")
					refused = append(refused, h.refuse(t, fx, label, want, func() rpcResult {
						return h.call(t, label, ciService(), gateattest.Method, params)
					}))
				}
				h.requireSameRefusal(t, step, names, refused...)
			})

			// Authorized setup write 1 (excluded from the zero-write claims):
			// the reviewer's present approval on review-1 consumes C1.
			setup, _ := h.requirePending(t, "setup-approve-review-1", fx, reviewer(), approve, setupParams, []string{gateattest.LeafHumanApproval}, true)
			requireChallengeState(t, h, "setup-approve-review-1/challenge", setupChallenge, 2, challengeConsumed)
			h.rec.readback(t, h.cell, "setup-approve-review-1", "authorized setup write, asserted pending (checkpoints and receipt only); excluded from the zero-write claims", object{
				"observation": setup.Observation.Key, "challenge": setupChallenge,
			})

			sub("proof-replayed-consumed", func(t *testing.T, step string) {
				h.refuse(t, fx, step, locked(object{"class": "replayed", "reason": "challenge_consumed"}, "a second consumption of a consumed proof"),
					func() rpcResult {
						return h.call(t, step, reviewer(), gateattest.Method, attestParams("review-3", approve, key("replayed"), "at3-c1"))
					})
				requireChallengeState(t, h, step+"/challenge", setupChallenge, 2, challengeConsumed)
			})
			sub("duplicate-observation", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(precondition, object{"reason": string(gateattest.ReasonDuplicateObservation)}, "a second observation of one actor and statement"),
					func() rpcResult { return h.call(t, step, reviewer(), gateattest.Method, duplicateParams) })
				requireChallengeState(t, h, step+"/challenge", duplicateChallenge, 1, challengeConfirmed)
			})
			sub("idempotency-key-reused", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(string(gateattest.CodeIdempotencyKeyReused), nil, "a changed request under a used key"),
					func() rpcResult {
						return h.call(t, step, reviewer(), gateattest.Method, attestParams("review-1", gateattest.StatementCIPass, key("setup-approve"), ""))
					})
			})

			// Authorized setup write 2: service:ci's ci_pass on review-4 claims
			// the ci_result exclusive group.
			h.requirePending(t, "setup-ci-pass-review-4", fx, ciService(), gateattest.StatementCIPass,
				attestParams("review-4", gateattest.StatementCIPass, key("setup-group"), ""), []string{gateattest.LeafVerification}, false)
			h.rec.readback(t, h.cell, "setup-ci-pass-review-4", "authorized setup write, asserted pending (checkpoints and receipt only); excluded from the zero-write claims", object{"gate": "review-4"})
			sub("exclusive-group-conflict", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(precondition, object{"reason": string(gateattest.ReasonExclusiveGroupConflict)}, "a second statement of one exclusive group"),
					func() rpcResult {
						return h.call(t, step, ciService(), gateattest.Method, attestParams("review-4", gateattest.StatementCIFail, key("group-conflict"), ""))
					})
			})

			// Expectations name the gate only. service:ci holds the attest
			// permit on review-4 and has its own pending ci_pass there (setup
			// write 2), but the fixed chain shows it no bead: bead.get of the
			// subject release-4 is not_found. Expectations on the subject at
			// its exact revision and at another one, on another release and on
			// an unknown ID are refused alike from the request alone, so no
			// refusal tells the caller which node is the gate's subject,
			// whether it exists or its revision.
			sub("expect-non-gate", func(t *testing.T, step string) {
				hidden := h.call(t, step+"/subject-hidden", ciService(), "bead.get", object{"id": object{"id": "release-4"}, "_meta": object{"project": project}})
				requireRefusal(t, step+"/subject-hidden", hidden, string(gateattest.CodeNotFound), nil)
				want := planning(string(gateattest.CodeInvalidParams), nil, "a write by a request expecting a node other than the gate")
				want.hint, want.hinted = "expect takes revision preconditions on the gate only", true
				probes := []struct {
					name     string
					id       string
					revision uint64
				}{
					{"subject-at-its-revision", "release-4", h.beads["release-4"].Revision},
					{"subject-at-another-revision", "release-4", 999},
					{"another-release", "release-3", h.beads["release-3"].Revision},
					{"unknown-node", "v1attest-missing", 1},
				}
				names := make([]string, len(probes))
				refused := make([]rpcResult, len(probes))
				for i, probe := range probes {
					label := step + "/" + probe.name
					params := attestParams("review-4", gateattest.StatementCIPass, key("expect-"+probe.name), "")
					params["expect"] = []object{{"ref": object{"id": probe.id}, "revision": probe.revision}}
					names[i] = probe.name
					refused[i] = h.refuse(t, fx, label, want, func() rpcResult { return h.call(t, label, ciService(), gateattest.Method, params) })
				}
				h.requireSameRefusal(t, step, names, refused...)
				h.rec.readback(t, h.cell, step+"/probes", "expectation probes on nodes other than the gate (the subject's true revision is fixture data)", object{
					"subject": "release-4", "subject_revision": h.beads["release-4"].Revision, "another_release": "release-3", "caller": actorKeyOf(ciService()),
				})
			})

			// Authorized setup write 3: service:ci's ci_pass settles review-1.
			settled, _ := h.requireTerminal(t, "setup-settle-review-1", fx, terminalWant{
				gate: "review-1", subject: "release-1", statement: gateattest.StatementCIPass, by: ciService(), key: key("setup-settle"),
				outcome: gateattest.OutcomeSuccess, action: gateattest.ActionAuthorizeRelease, to: gateattest.StatusAccepted,
				fromRevision: h.beads["review-1"].Revision,
				entries:      []decisionEntry{{reviewer(), approve, true}, {ciService(), gateattest.StatementCIPass, true}},
				leaves: []gateattest.LeafResult{
					{ID: gateattest.LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(reviewer())}},
					{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService())}},
					{ID: gateattest.LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
				},
				contributors: []model.PrincipalRef{reviewer()},
			}, attestParams("review-1", gateattest.StatementCIPass, key("setup-settle"), ""))
			settledRevision, err := settled.Revision.Uint64()
			check(t, err)
			events = h.requireDecisionEvent(t, "setup-settle-review-1/events", events, settledRevision, "review-1", gateattest.StatusAccepted, ciService())
			h.rec.readback(t, h.cell, "setup-settle-review-1", "authorized setup write, asserted as one decision commit; excluded from the zero-write claims", object{
				"gate": "review-1", "revision": settledRevision,
			})
			sub("epoch-settled", func(t *testing.T, step string) {
				h.refuse(t, fx, step, planning(precondition, object{"reason": string(gateattest.ReasonEpochSettled)}, "a write on a settled epoch"),
					func() rpcResult {
						return h.call(t, step, ciService2(), gateattest.Method, attestParams("review-1", gateattest.StatementCIFail, key("settled"), ""))
					})
			})

			// The publication fence refuses a stopped actor inside the
			// driver's publication boundary; the staged consumption of its
			// proof is never published.
			sub("fence-denied", func(t *testing.T, step string) {
				check(t, fx.fence.stop(h.ctx, actorKeyOf(reviewer2())))
				h.rec.fixture(t, h.cell, step+"/stop", "test adapter admission fence stops an actor (fence state, not store state)", object{"actor": actorKeyOf(reviewer2())})
				ticket := fx.fence.count() + 1
				h.refuse(t, fx, step, refusalCase{refusalWant: refusalWant{status: http.StatusOK, code: forbidden, details: object{"reason": "stopped"}},
					phase: "fence", tickets: 1, suspect: "a publication past a refused fence admission"},
					func() rpcResult { return h.call(t, step, reviewer2(), gateattest.Method, fenceParams) })
				trace := fx.fence.events(ticket)
				intent := fx.fence.intent(ticket)
				h.rec.readback(t, h.cell, step+"/fence", "admission fence trace of the refused commit", object{
					"ticket": ticket, "events": trace, "intent_terminal": intent.Terminal, "actor": actorKeyOf(intent.Actor),
				})
				if !slices.Equal(trace, []string{"begin", "acquire", "aborted"}) || intent.Terminal || actorKeyOf(intent.Actor) != actorKeyOf(reviewer2()) {
					t.Fatalf("%s: fence ticket %d trace %v terminal %t actor %s", step, ticket, trace, intent.Terminal, actorKeyOf(intent.Actor))
				}
				requireChallengeState(t, h, step+"/challenge", fenceChallenge, 1, challengeConfirmed)
			})

			// The log stays readable after every refusal.
			after, err := h.eventsDiagnostic(t, "events-after-refusals")
			if err != nil {
				t.Fatalf("events-after-refusals: the engine events reader failed: %s", redactText(err.Error()))
			}
			if len(after) != len(events) {
				t.Fatalf("events-after-refusals: refusals must publish no event: %d -> %d events", len(events), len(after))
			}
			final := h.digest(t, "final")
			h.rec.readback(t, h.cell, "summary", "AT3 refusals outcome", object{
				"engine": e.name, "head": final.Head, "receipts": final.Receipts, "checkpoints": final.Checkpoints,
				"events": len(after), "fence_tickets": fx.fence.count(), "subcells": len(at3Subcells()),
			})
		})
	})
}

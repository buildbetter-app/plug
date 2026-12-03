package v1vertical_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Typed refusals of V-REFUSE-attest on the public wire: error.data.code and
// the details members the cases require (attest.md section 2.3, verified
// against the code cited at each use).
const (
	vcRefuseCodeForbidden    = string(gateattest.CodeForbidden)
	vcRefuseCodeNotFound     = string(gateattest.CodeNotFound)
	vcRefuseCodePrecondition = string(gateattest.CodePreconditionFailed)
	vcRefuseCodePresence     = string(presence.CodeHumanPresenceRequired)
	vcRefuseCodeUnauth       = string(gateattest.CodeUnauthenticated)
	// vcRefuseCodeProtected is the ordinary writer's refusal of host-owned
	// gate state: pipeline protectedRefusal (typed_layer.go:93-95) and the
	// edition-2 touched-path violation (ontology edition2_runtime.go:144-146).
	vcRefuseCodeProtected = "protected_record"

	// Presence refusal reasons, passed through gate.attest unchanged
	// (presence service.go:628-651, bindingDifference :715-722).
	vcRefuseChallengeUnknown  = "challenge_unknown"
	vcRefuseChallengeConsumed = "challenge_consumed"
	vcRefuseChallengeExpired  = "challenge_expired"
	vcRefuseRequestMismatch   = "request_mismatch"

	// The pipeline's protected_record reasons of a caller create of the
	// generated gate type and of any ordinary operation on a generated gate
	// node (pipeline typed_layer.go:108 and :116; unexported literals).
	vcRefuseGeneratedGate = "generated_gate"
	vcRefuseProtectedGate = "protected_gate"
	// vcRefuseTypedCreateDenied is the one hint of a typed create the
	// explicit permits do not admit (authzrpc typed_authz.go:50, :267, :473).
	vcRefuseTypedCreateDenied = "typed create is not permitted"
	// vcRefuseUnknownGate names no node of the store.
	vcRefuseUnknownGate = "v1-refuse-unknown-gate"
	// vcRefuseCasesFile records every refusal of the cell, one JSON line each.
	vcRefuseCasesFile = "refusal-cases.jsonl"
)

// vcRunRefuseAttest is cell V-REFUSE-attest (brief 80 item 3; clauses C10b
// and X1) on the full Profile I host with gate.attest composed and the
// fixture clock as the host clock (vcOptions{Attest, HostClock}). Every case
// is refused with its typed error between two full store digests with a zero
// write; a refused gate.attest also leaves no receipt in its caller's scope
// (vcRefuseAttest). Four guarded releases give each case family a fresh
// pending gate:
//
//   - vote: the author's own approve is excluded, with and without a valid
//     proof; the reviewer's approve without humanPresence needs presence;
//     after the reviewer's admitted approve (setup) a second approve under a
//     new key is a duplicate vote, and another actor sending the reviewer's
//     exact request and key gets no disclosure and writes nothing; CI's
//     ci_pass then settles the gate (setup) and every statement is refused
//     on the settled epoch;
//   - proof: the reviewer's proofs bound to another idempotency key, gate,
//     epoch or statement, then the proof the vote gate consumed;
//   - group: CI's ci_pass (setup), then its ci_fail;
//   - authority: an actor without read authority, ordinary create, update and
//     tx.apply on the reserved decision, duty, epoch and workload fields, an
//     expired proof (the fixture clock advanced past the challenge lifetime,
//     never rewound), and lost eligibility (a retired binding, a revoked
//     credential).
//
// The order keeps every precondition: no case runs after the state that
// would refuse it first (a duplicate or a settled epoch), the duplicate vote
// and the exclusive group conflict run on pending gates, the consumed proof
// is presented on a different pending gate, the clock advance follows the
// last admitted attestation, and lost eligibility runs last because a
// retired binding is never reactivated (principal registry.go:362-363, :372).
// Every gate.attest case that passes authority also needs the generated
// review gate to be a node shape the attest GateNode port settles
// (gateattest node.go:323-339), or the writer refuses unsupported first
// (writer.go:396-398).
//
// The gate.attest expectations depend on the attest adapters
// (internal/server/v1attestcompose, brief 70; composed by vcAttestComposer)
// where noted: the Principals adapter resolves users, the CI service and the
// sponsored agent to their transport principals (principals.go:71, :194;
// writer.go:283-291); the Presence adapter builds the binding exactly as
// auth.stepUp.begin does, with no scope (presence.go:125-139; presence
// service.go:270-277), and lets the seam's own clock decide expiry
// (presence.go:91-99); the Authority adapter permits through the explicit
// tuples (vcPermits) and decides visibility through the CP7 bead.get read,
// which admits users only (authority.go:139-184; authzfixed
// rules.go:38-39); the Policies adapter serves the edition-2 deploy_review
// under the sealed digest; the Instances adapter reports a bead without a
// sealed instance as absent (instances.go:55); the writer's clock is
// AttestParts.Now, the fixture clock (compose.go:268, :208). The
// ordinary-write, admission and registry expectations depend on the
// ordinary, presence and fence leaves only.
func vcRunRefuseAttest(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "releases", "exclusion", "presence-required", "approve", "duplicate-vote", "other-actor-key",
		"proof-binding", "consumed-proof", "group-conflict", "settle", "settled-epoch", "no-read-authority",
		"ordinary-writes", "expired-proof", "lost-eligibility", "records", "evidence", "all-released")
	var (
		fx                                            *vcFullHost
		s                                             session
		refuseStart                                   uint64
		refuseWire                                    int
		author, reviewer, reviewer2, ci, agent        *v1host.Credential
		gateVote, gateProof, gateGroup, gateAuthority vcRefuseGate
		approveProof                                  vcProof
		approveX                                      v1host.Exchange
		proofs                                        []vcProof
		cases                                         []vcRefuseCase
	)
	params := func(g vcRefuseGate, statement string) map[string]any {
		return vcAttestParams(g.rel.Gate, vcSealedEpoch, statement)
	}
	// stepUp is one human presence proof (vcStepUp: auth.stepUp.begin, the
	// role's virtual authenticator, auth.stepUp.complete), kept for the
	// final challenge readback.
	stepUp := func(t *testing.T, label, role string, b vcBinding) vcProof {
		t.Helper()
		proof := vcStepUp(t, s, fx, label, role, b)
		proofs = append(proofs, proof)
		return proof
	}
	// record keeps one refusal of the cell and appends it to the suite's
	// refusal evidence as it happens.
	record := func(label string, cred *v1host.Credential, x v1host.Exchange) {
		rc := vcRefuseCaseOf(label, cred, x)
		cases = append(cases, rc)
		rec.Append(vcRefuseCasesFile, map[string]any{"cell": c.ID(), "case": rc})
	}
	// refuse sends one gate.attest the cell expects refused under the key of
	// its own label (vcRefuseAttest) and records the case.
	refuse := func(t *testing.T, label string, cred *v1host.Credential, p map[string]any, status int, code, reason, class string) v1host.Exchange {
		t.Helper()
		x := vcRefuseAttest(t, s, label, cred, p, vcAttestKey(s, label), status, code, reason, class)
		record(label, cred, x)
		return x
	}
	// resend sends original's exact request bytes (the same JSON-RPC id,
	// params, idempotency key and humanPresence carrier) as another actor
	// between two full store digests, requires the typed refusal and a zero
	// write, and reads back that actor's receipt scope under key, which must
	// hold nothing.
	resend := func(t *testing.T, label string, cred *v1host.Credential, original v1host.Exchange, key, code, reason, class string) v1host.Exchange {
		t.Helper()
		var x v1host.Exchange
		s.zeroAround(t, label, func() {
			x = vcRetry(t, s, label, func(step string) v1host.Exchange { return s.resend(step, cred, original) })
			vcRefused(t, s, label, x, http.StatusOK, code, reason, class)
		})
		if receipt := vcReceipt(t, s, label+"/receipt", cred.Principal, gateattest.Method, key); receipt != nil {
			t.Fatalf("%s: the refused resend left a %s receipt in the scope of %s", label, gateattest.Method, cred.Role)
		}
		record(label, cred, x)
		return x
	}
	// ordinary sends one ordinary write the cell expects refused
	// (vcRefuseOrdinary) and records the case.
	ordinary := func(t *testing.T, label string, cred *v1host.Credential, method string, p map[string]any, code, reason, path string) v1host.Exchange {
		t.Helper()
		x := vcRefuseOrdinary(t, s, label, cred, method, p, code, reason, path)
		record(label, cred, x)
		return x
	}

	c.Step("open", func(t *testing.T) {
		fx, s = openVCFullHost(ctx, t, c, rec, e, vcOptions{Attest: true, HostClock: true, CountStore: true})
		refuseStart, refuseWire = fx.trace.Mark(), wireSeqNow(t, rec)
		author, reviewer, reviewer2 = fx.Host.Credential(vcRoleAuthor), fx.Host.Credential(vcRoleReviewer), fx.Host.Credential(vcRoleReviewer2)
		ci, agent = fx.Host.Credential(vcRoleCI), fx.Host.Credential(vcRoleAgent)
		d := s.digest(t, "open", "after")
		if d.Head != 1 || d.Receipts != 0 || d.Records != 1 {
			t.Fatalf("opened full host store: head %d receipts %d records %d; want 1, 0, 1 (the seeded V1 ontology source)", d.Head, d.Receipts, d.Records)
		}
		app := fx.App()
		if app.Profile() != v1compose.ProfileI || app.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest || !app.Fence().Serving() {
			t.Fatalf("full host: profile %q layer %s serving %t", app.Profile(), app.Layer().Layer.Digest, app.Fence().Serving())
		}
		c.Note("v-refuse-open", map[string]any{"head": d.Head, "profile": app.Profile(), "layerDigest": app.Layer().Layer.Digest,
			"hostClock": true, "clock": fx.clock.now()})
	})

	c.Step("releases", func(t *testing.T) {
		gateVote = vcRefuseRelease(t, s, fx, "release-vote", 0xa1)
		gateProof = vcRefuseRelease(t, s, fx, "release-proof", 0xb2)
		gateGroup = vcRefuseRelease(t, s, fx, "release-group", 0xc3)
		gateAuthority = vcRefuseRelease(t, s, fx, "release-authority", 0xd4)
		var ids []string
		for _, g := range []vcRefuseGate{gateVote, gateProof, gateGroup, gateAuthority} {
			ids = append(ids, g.rel.Gate, g.rel.Subject)
		}
		if sorted := slices.Compact(slices.Sorted(slices.Values(ids))); len(sorted) != len(ids) || slices.Contains(ids, vcRefuseUnknownGate) {
			t.Fatalf("the four releases and their gates are not eight distinct nodes: %v", ids)
		}
		c.Note("v-refuse-gates", map[string]any{"vote": gateVote.rel, "proof": gateProof.rel, "group": gateGroup.rel, "authority": gateAuthority.rel})
	})

	c.Step("exclusion", func(t *testing.T) {
		// The author holds an approve permit (vcPermits), so authority admits
		// the call (writer.go:336-341). Admission then applies the sealed
		// creator duty: guarded_subject_author keyed by
		// person_or_issuing_user_sponsor is the author's own actor key for a
		// sponsorless user (DutyKeys, evaluate.go:99-131), admitLeaf returns
		// ClassExcluded (evaluate.go:251-257), and admitCaller refuses it
		// (writer.go:745-746) before presence is required (:748-749) or
		// planned (:472): the exclusion holds with or without a valid proof,
		// and the proof stays unconsumed.
		p := params(gateVote, gateattest.StatementApprove)
		reason, class := string(gateattest.ReasonIneligible), string(gateattest.ClassExcluded)
		refuse(t, "exclusion-bare", author, p, http.StatusOK, vcRefuseCodeForbidden, reason, class)
		proof := stepUp(t, "exclusion-proof/stepup", vcRoleAuthor, vcBindingFor(t, gateVote.sealed, p, vcAttestKey(s, "exclusion-proof")))
		refuse(t, "exclusion-proof", author, vcWithPresence(p, proof.ChallengeID), http.StatusOK, vcRefuseCodeForbidden, reason, class)
		vcRefuseUnconsumed(t, s, "exclusion-proof/challenge", proof)
	})

	c.Step("presence-required", func(t *testing.T) {
		// The human_approval leaf requires presence (edition-2 deploy_review,
		// testdata/v1_extension.json), Admit records NeedsPresence for a
		// request without a carrier (evaluate.go:219-222), and admitCaller
		// refuses human_presence_required {class required, reason
		// presence_leaf} (writer.go:748-749, errors.go:195-198).
		refuse(t, "presence-required", reviewer, params(gateVote, gateattest.StatementApprove), http.StatusOK, vcRefuseCodePresence,
			string(gateattest.ReasonPresenceLeaf), gateattest.PresenceClassRequired)
	})

	c.Step("approve", func(t *testing.T) {
		// Setup: the reviewer's admitted approve (a pending observation, a
		// receipt-only no-op commit) consumes its proof once.
		p := params(gateVote, gateattest.StatementApprove)
		key := vcAttestKey(s, "approve")
		approveProof = stepUp(t, "approve/stepup", vcRoleReviewer, vcBindingFor(t, gateVote.sealed, p, key))
		r, x := vcAttestWrite(t, s, "approve", reviewer, vcWithPresence(p, approveProof.ChallengeID), key, false)
		approveX = x
		if !slices.Equal(r.Observation.Leaves, []string{gateattest.LeafHumanApproval}) {
			t.Fatalf("approve: observation leaves %v, want [%s]", r.Observation.Leaves, gateattest.LeafHumanApproval)
		}
		set := vcGateRecords(t, s, "approve/records", gateVote.sealed, vcSealedEpoch)
		obs, ok := set.Observation(vcActorKey(t, reviewer.Principal), gateattest.StatementApprove)
		if !ok || set.Tally.Generation != 1 || len(set.Observations) != 1 || set.Decision.Present() {
			t.Fatalf("approve: tally generation %d with %d observations (the reviewer's %t), decision %t; want one pending approve",
				set.Tally.Generation, len(set.Observations), ok, set.Decision.Present())
		}
		vcRequireProofConsumed(t, "approve/proof", obs, vcChallenge(t, s, "approve/challenge", approveProof.ChallengeID), approveProof)
	})

	c.Step("duplicate-vote", func(t *testing.T) {
		// The vote gate is still pending. epochRefusal finds the reviewer's
		// approve observation under another idempotency key (so not this
		// request's own, writer.go:705-707) and refuses duplicate_observation
		// before admission and presence: a fresh proof bound to the new
		// request stays unconsumed, and a bare second approve is refused the
		// same way rather than human_presence_required.
		p := params(gateVote, gateattest.StatementApprove)
		reason := string(gateattest.ReasonDuplicateObservation)
		proof := stepUp(t, "duplicate-proof/stepup", vcRoleReviewer, vcBindingFor(t, gateVote.sealed, p, vcAttestKey(s, "duplicate-proof")))
		refuse(t, "duplicate-proof", reviewer, vcWithPresence(p, proof.ChallengeID), http.StatusOK, vcRefuseCodePrecondition, reason, "")
		vcRefuseUnconsumed(t, s, "duplicate-proof/challenge", proof)
		refuse(t, "duplicate-bare", reviewer, p, http.StatusOK, vcRefuseCodePrecondition, reason, "")
		set := vcGateRecords(t, s, "duplicate-vote/records", gateVote.sealed, vcSealedEpoch)
		if set.Tally.Generation != 1 || len(set.Observations) != 1 || set.Decision.Present() {
			t.Fatalf("duplicate-vote: tally generation %d with %d observations, decision %t; want the one pending approve",
				set.Tally.Generation, len(set.Observations), set.Decision.Present())
		}
	})

	c.Step("other-actor-key", func(t *testing.T) {
		// The receipt scope is the caller's principal key (writer.go:202), so
		// another actor sending the reviewer's exact request and key runs a
		// fresh call in its own scope: never the reviewer's result bytes and
		// never the replay marker. The second reviewer reaches the presence
		// seam, which refuses another actor's challenge exactly like a handle
		// no begin issued (missing/challenge_unknown, presence
		// service.go:628-634): the two refusals are byte-identical apart from
		// the trace ID. CI holds no approve permit and cannot read the gate,
		// so it gets not_found (writer.go:336-339; adapter-dependent
		// visibility).
		key := vcAttestKey(s, "approve")
		original, err := gateattest.DecodeResult(approveX.Result)
		if err != nil {
			t.Fatalf("other-actor-key: decode the original result: %v", err)
		}
		missing := string(presence.ClassMissing)
		peer := resend(t, "other-actor-reviewer2", reviewer2, approveX, key, vcRefuseCodePresence, vcRefuseChallengeUnknown, missing)
		unissued := refuse(t, "other-actor-unissued", reviewer2, vcWithPresence(params(gateVote, gateattest.StatementApprove), vcRefuseUnissuedHandle(t)),
			http.StatusOK, vcRefuseCodePresence, vcRefuseChallengeUnknown, missing)
		vcRefuseSameShape(t, s, "other-actor-no-disclosure", peer, unissued)
		service := resend(t, "other-actor-ci", ci, approveX, key, vcRefuseCodeNotFound, "", "")
		for _, x := range []v1host.Exchange{peer, service} {
			if bytes.Contains(x.Response, approveX.Result) || bytes.Contains(x.Response, []byte(original.Observation.Key)) {
				t.Fatalf("other-actor-key: the refusal to %s discloses the original result", x.Role)
			}
		}
		receipt := vcReceipt(t, s, "other-actor-key/original-receipt", reviewer.Principal, gateattest.Method, key)
		if receipt == nil || receipt.ResponsePending || len(receipt.Commit.Results) != 1 || !vcRefuseSameJSON(receipt.Commit.Results[0].Record, approveX.Result) {
			t.Fatal("other-actor-key: the reviewer's receipt no longer holds the original result")
		}
		set := vcGateRecords(t, s, "other-actor-key/records", gateVote.sealed, vcSealedEpoch)
		obs, ok := set.Observation(vcActorKey(t, reviewer.Principal), gateattest.StatementApprove)
		if !ok || set.Tally.Generation != 1 || len(set.Observations) != 1 {
			t.Fatalf("other-actor-key: tally generation %d with %d observations; want only the reviewer's approve", set.Tally.Generation, len(set.Observations))
		}
		vcRequireProofConsumed(t, "other-actor-key/proof", obs, vcChallenge(t, s, "other-actor-key/challenge", approveProof.ChallengeID), approveProof)
	})

	c.Step("proof-binding", func(t *testing.T) {
		// Each proof is the reviewer's own confirmed, unexpired challenge
		// (sameIdentity holds, presence service.go:632, :708-711), bound
		// through the same begin route to another request than the
		// gate.attest presenting it, on a gate where the reviewer has no
		// observation. Consume refuses stale/request_mismatch
		// (bindingDifference, service.go:715-722; :650-651) inside the
		// writer's locked half (writer.go:957-962), so the rolled back
		// transaction leaves each challenge confirmed and unconsumed.
		p := params(gateProof, gateattest.StatementApprove)
		for _, tc := range []struct {
			label string
			bind  func(key string) vcBinding
		}{
			{"proof-other-key", func(string) vcBinding {
				return vcBindingFor(t, gateProof.sealed, p, vcAttestKey(s, "proof-other-key/bound"))
			}},
			{"proof-other-gate", func(key string) vcBinding {
				return vcBindingFor(t, gateVote.sealed, params(gateVote, gateattest.StatementApprove), key)
			}},
			{"proof-other-epoch", func(key string) vcBinding {
				b := vcBindingFor(t, gateProof.sealed, p, key)
				b.Params["epoch"], b.Gate.Epoch = vcSealedEpoch+1, vcSealedEpoch+1
				return b
			}},
			{"proof-other-statement", func(key string) vcBinding {
				b := vcBindingFor(t, gateProof.sealed, p, key)
				b.Params["statement"], b.Gate.Statement = gateattest.StatementCIPass, gateattest.StatementCIPass
				return b
			}},
		} {
			proof := stepUp(t, tc.label+"/stepup", vcRoleReviewer, tc.bind(vcAttestKey(s, tc.label)))
			refuse(t, tc.label, reviewer, vcWithPresence(p, proof.ChallengeID), http.StatusOK, vcRefuseCodePresence,
				vcRefuseRequestMismatch, string(presence.ClassStale))
			vcRefuseUnconsumed(t, s, tc.label+"/challenge", proof)
		}
		if set := vcGateRecords(t, s, "proof-binding/records", gateProof.sealed, vcSealedEpoch); set.Tally.Present() || set.Decision.Present() {
			t.Fatal("proof-binding: a refused attestation left a tally or a decision on the proof gate")
		}
	})

	c.Step("consumed-proof", func(t *testing.T) {
		// The vote gate's approve consumed approveProof. Its own reviewer
		// presents it on the proof gate, where the reviewer has no
		// observation, under a new key: Consume checks the state before the
		// expiry and the binding (presence service.go:635-651), so the
		// refusal is replayed/challenge_consumed, not request_mismatch. On the
		// vote gate the duplicate observation would refuse first
		// (writer.go:705-707).
		refuse(t, "consumed-proof", reviewer, vcWithPresence(params(gateProof, gateattest.StatementApprove), approveProof.ChallengeID),
			http.StatusOK, vcRefuseCodePresence, vcRefuseChallengeConsumed, string(presence.ClassReplayed))
		set := vcGateRecords(t, s, "consumed-proof/vote-records", gateVote.sealed, vcSealedEpoch)
		obs, ok := set.Observation(vcActorKey(t, reviewer.Principal), gateattest.StatementApprove)
		if !ok {
			t.Fatal("consumed-proof: the reviewer's approve observation is gone")
		}
		vcRequireProofConsumed(t, "consumed-proof/proof", obs, vcChallenge(t, s, "consumed-proof/challenge", approveProof.ChallengeID), approveProof)
		if set := vcGateRecords(t, s, "consumed-proof/records", gateProof.sealed, vcSealedEpoch); set.Tally.Present() {
			t.Fatal("consumed-proof: the refused attestation left a tally on the proof gate")
		}
	})

	c.Step("group-conflict", func(t *testing.T) {
		// Setup: CI's ci_pass alone leaves the group gate pending (no human
		// approval). Its ci_fail under a new key finds its own ci_result
		// group claim with another statement (writer.go:709-713) and is
		// refused exclusive_group_conflict while the gate is still pending; on
		// a settled gate epoch_settled would come first (:702-703).
		r, _ := vcAttestWrite(t, s, "group-pass", ci, params(gateGroup, gateattest.StatementCIPass), vcAttestKey(s, "group-pass"), false)
		if !slices.Equal(r.Observation.Leaves, []string{gateattest.LeafVerification}) {
			t.Fatalf("group-pass: observation leaves %v, want [%s]", r.Observation.Leaves, gateattest.LeafVerification)
		}
		refuse(t, "group-fail", ci, params(gateGroup, gateattest.StatementCIFail), http.StatusOK, vcRefuseCodePrecondition,
			string(gateattest.ReasonExclusiveGroupConflict), "")
		set := vcGateRecords(t, s, "group-conflict/records", gateGroup.sealed, vcSealedEpoch)
		ciKey := vcActorKey(t, ci.Principal)
		_, failed := set.Observation(ciKey, gateattest.StatementCIFail)
		if set.Tally.Generation != 1 || len(set.Groups) != 1 || set.Groups[0].Value.Statement != gateattest.StatementCIPass || failed || set.Decision.Present() {
			t.Fatalf("group-conflict: tally generation %d, %d group claims, a ci_fail observation %t, decision %t; want only CI's ci_pass and its claim",
				set.Tally.Generation, len(set.Groups), failed, set.Decision.Present())
		}
	})

	c.Step("settle", func(t *testing.T) {
		// Setup: CI's ci_pass settles the vote gate accepted. The decision
		// counts exactly the reviewer's approve and CI's ci_pass, and records
		// the exclusion that kept the author out (writer.go:1187-1200).
		r, _ := vcAttestWrite(t, s, "settle", ci, params(gateVote, gateattest.StatementCIPass), vcAttestKey(s, "settle"), true)
		if r.Status != gateattest.StatusAccepted || r.Decision == nil || r.Decision.Outcome != gateattest.OutcomeSuccess {
			t.Fatalf("settle: status %s, want accepted with a success decision", r.Status)
		}
		set := vcGateRecords(t, s, "settle/records", gateVote.sealed, vcSealedEpoch)
		if !set.Decision.Present() {
			t.Fatal("settle: no decision record")
		}
		d := set.Decision.Value
		var counted []string
		for _, o := range d.Observations {
			counted = append(counted, o.ActorKey)
		}
		want := []string{vcActorKey(t, reviewer.Principal), vcActorKey(t, ci.Principal)}
		if !slices.Equal(counted, want) || d.ToStatus != gateattest.StatusAccepted {
			t.Fatalf("settle: decision observations %v to %s, want %v to accepted", counted, d.ToStatus, want)
		}
		if len(d.Exclusions) != 1 || d.Exclusions[0].Duty != gateattest.DutySubjectAuthor ||
			!slices.Equal(d.Exclusions[0].Keys, []string{vcActorKey(t, author.Principal)}) {
			t.Fatalf("settle: decision exclusions %+v, want the author under %s", d.Exclusions, gateattest.DutySubjectAuthor)
		}
	})

	c.Step("settled-epoch", func(t *testing.T) {
		// epochRefusal refuses epoch_settled once a decision exists or the
		// gate left pending (writer.go:702-703), before a duplicate, an
		// exclusive group, admission (the author's exclusion) and presence:
		// every statement by every actor, and a valid fresh proof stays
		// unconsumed.
		approve := params(gateVote, gateattest.StatementApprove)
		reason := string(gateattest.ReasonEpochSettled)
		proof := stepUp(t, "settled-approve-proof/stepup", vcRoleReviewer2, vcBindingFor(t, gateVote.sealed, approve, vcAttestKey(s, "settled-approve-proof")))
		refuse(t, "settled-approve-proof", reviewer2, vcWithPresence(approve, proof.ChallengeID), http.StatusOK, vcRefuseCodePrecondition, reason, "")
		vcRefuseUnconsumed(t, s, "settled-approve-proof/challenge", proof)
		refuse(t, "settled-approve-reviewer", reviewer, approve, http.StatusOK, vcRefuseCodePrecondition, reason, "")
		refuse(t, "settled-approve-author", author, approve, http.StatusOK, vcRefuseCodePrecondition, reason, "")
		refuse(t, "settled-ci-pass", ci, params(gateVote, gateattest.StatementCIPass), http.StatusOK, vcRefuseCodePrecondition, reason, "")
		refuse(t, "settled-ci-fail", ci, params(gateVote, gateattest.StatementCIFail), http.StatusOK, vcRefuseCodePrecondition, reason, "")
	})

	c.Step("no-read-authority", func(t *testing.T) {
		// CP7 grants bead reads to users only (authzfixed rules.go:38-39) and
		// the agent holds no attest permit, so the gate is neither visible
		// nor permitted: not_found with no hint or details (writer.go:337-339,
		// errors.go:129-133; adapter-dependent visibility). An unknown gate
		// (writer.go:313-314) and a bead with no sealed instance, the release
		// itself (:320-321), are refused identically before authority, so the
		// refusal discloses nothing. A visible caller without the permit is
		// told forbidden attest_permit (:340-341).
		approve := gateattest.StatementApprove
		hidden := refuse(t, "no-read-gate", agent, params(gateAuthority, approve), http.StatusOK, vcRefuseCodeNotFound, "", "")
		unknown := refuse(t, "no-read-unknown", agent, vcAttestParams(vcRefuseUnknownGate, vcSealedEpoch, approve), http.StatusOK, vcRefuseCodeNotFound, "", "")
		subject := refuse(t, "no-read-subject", agent, vcAttestParams(gateAuthority.rel.Subject, vcSealedEpoch, approve), http.StatusOK, vcRefuseCodeNotFound, "", "")
		vcRefuseSameShape(t, s, "no-read-no-disclosure", hidden, unknown, subject)
		refuse(t, "visible-no-permit", reviewer, params(gateAuthority, gateattest.StatementCIPass), http.StatusOK, vcRefuseCodeForbidden,
			string(gateattest.ReasonAttestPermit), "")
	})

	c.Step("ordinary-writes", func(t *testing.T) {
		// Profile I keeps every ordinary route away from the gate state:
		//   - a create needs the explicit typed Create permit, refused
		//     "typed create is not permitted" otherwise (typed_authz.go:267);
		//     the permitted author's release create touching a reserved
		//     member is refused protected_field at that path
		//     (edition2_runtime.go:53, :253-263, after AuthorizeBefore,
		//     callbacks.go:196 then :308); a caller create of the gate type is
		//     parked generated_gate (typed_layer.go:105-108, prepare.go:374,
		//     :905) and released after AuthorizeBefore admits the author's
		//     review Create permit (apply.go:248-258);
		//   - CP7 grants bead.update only to a user-sponsored agent of an
		//     involved project (authzfixed rules.go:42-46, :59-61), so the
		//     author's update is an authorization refusal; the agent's update
		//     of the gate is parked protected_gate (typed_layer.go:115-116),
		//     and of the release reaches the protected_field check;
		//   - CP7 grants no tx.apply patch at all, so a batch patch is refused
		//     forbidden by authorization for every caller (checker.go:440).
		gate, subject := gateAuthority.rel.Gate, gateAuthority.rel.Subject
		forged := fx.Host.Principal(vcRoleReviewer)
		reserved := []struct {
			name  string
			value any
		}{
			{"decision", gateattest.StatusAccepted},
			{"duty", map[string]any{"name": gateattest.DutySubjectAuthor, "actor": map[string]any{"kind": forged.Kind, "id": forged.ID}}},
			{"epoch", vcSealedEpoch + 1},
			{"workload", map[string]any{edition2.V1WorkloadField: vcArtifactDigest(0xee)}},
		}
		all := map[string]any{}
		for _, member := range reserved {
			all[member.name] = member.value
		}
		release := func(digestByte byte, extra map[string]any) map[string]any {
			fields := map[string]any{edition2.V1WorkloadField: vcArtifactDigest(digestByte)}
			for name, value := range extra {
				fields[name] = value
			}
			return fields
		}
		create := func(digestByte byte, extra map[string]any) map[string]any {
			return map[string]any{"type": edition2.V1ReleaseType, "fields": release(digestByte, extra)}
		}
		decision := map[string]any{"decision": gateattest.StatusAccepted}
		protectedField := ontology.ReasonProtectedField

		x := ordinary(t, "ordinary-create-unpermitted", reviewer, "bead.create", create(0xe1, decision), vcRefuseCodeForbidden, "", "")
		if x.Error.Data.Hint != vcRefuseTypedCreateDenied {
			t.Fatalf("ordinary-create-unpermitted: hint %q, want %q", x.Error.Data.Hint, vcRefuseTypedCreateDenied)
		}
		for i, member := range reserved {
			ordinary(t, "ordinary-create-"+member.name, author, "bead.create", create(0xe2+byte(i), map[string]any{member.name: member.value}),
				vcRefuseCodeProtected, protectedField, "fields."+member.name)
		}
		ordinary(t, "ordinary-create-gate", author, "bead.create", map[string]any{"type": edition2.V1ReviewType, "fields": decision},
			vcRefuseCodeProtected, vcRefuseGeneratedGate, "")
		ordinary(t, "ordinary-batch-create", author, "tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{
			map[string]any{"kind": "create", "type": edition2.V1ReleaseType, "fields": release(0xe7, decision)},
		}}}, vcRefuseCodeProtected, protectedField, "fields.decision")
		ordinary(t, "ordinary-update-gate-user", author, "bead.update", map[string]any{"id": map[string]any{"id": gate}, "fields": all},
			vcRefuseCodeForbidden, "", "")
		ordinary(t, "ordinary-update-gate-agent", agent, "bead.update", map[string]any{"id": map[string]any{"id": gate}, "fields": all},
			vcRefuseCodeProtected, vcRefuseProtectedGate, "")
		// The touched reserved paths sorted: fields.decision is the first.
		ordinary(t, "ordinary-update-subject-agent", agent, "bead.update", map[string]any{"id": map[string]any{"id": subject}, "fields": all},
			vcRefuseCodeProtected, protectedField, "fields.decision")
		patch := map[string]any{"changeSet": map[string]any{"ops": []any{
			map[string]any{"kind": "patch", "target": map[string]any{"id": gate}, "fields": all},
		}}}
		ordinary(t, "ordinary-batch-patch-user", author, "tx.apply", patch, vcRefuseCodeForbidden, "", "")
		ordinary(t, "ordinary-batch-patch-agent", agent, "tx.apply", patch, vcRefuseCodeForbidden, "", "")

		if again := vcSealed(t, s, "ordinary-writes/sealed", gate); !jsonEqual(t, again, gateAuthority.sealed) {
			t.Fatal("ordinary-writes: the refused writes changed the authority gate's sealed instance")
		}
		if set := vcGateRecords(t, s, "ordinary-writes/records", gateAuthority.sealed, vcSealedEpoch); set.Tally.Present() || set.Decision.Present() {
			t.Fatal("ordinary-writes: the authority gate holds attestation records")
		}
	})

	c.Step("expired-proof", func(t *testing.T) {
		// The presence service decides expiry on its own clock inside the
		// writer's transaction (presence service.go:646-648), which is the
		// fixture clock under vcOptions.HostClock (v1compose host.go:176). A
		// challenge lives min(now + presence.MaxLifetime, credential expiry)
		// (service.go:318-321). The clock advances once, past this
		// challenge's expiry, after the cell's last admitted attestation and
		// never rewinds; it also feeds the registry and provider (credential
		// expiry at admission, v1compose host.go:158, :164), the owner
		// journal timestamps (:209) and AttestParts.Now (:197), while the
		// admission copy's TTL uses the wall clock (registry.go:109, :147).
		// Every credential expires v1host.CredentialLifetime after its issue
		// on the fixture clock (vcIssuer.Issue), so the cell requires at
		// least an hour of validity left after the advance.
		p := params(gateAuthority, gateattest.StatementApprove)
		label := "expired-proof"
		proof := stepUp(t, label+"/stepup", vcRoleReviewer2, vcBindingFor(t, gateAuthority.sealed, p, vcAttestKey(s, label)))
		remaining := proof.Begun.ExpiresAt.Sub(fx.clock.now())
		if remaining <= 0 || remaining > presence.MaxLifetime {
			t.Fatalf("%s: the challenge has %s left, want positive and at most %s", label, remaining, presence.MaxLifetime)
		}
		advance := remaining + time.Second
		fx.clock.advance(advance)
		now := fx.clock.now()
		if now.Before(proof.Begun.ExpiresAt) {
			t.Fatalf("%s: the fixture clock %s is still before the challenge expiry %s", label, now, proof.Begun.ExpiresAt)
		}
		for _, role := range vcRoles() {
			if left := fx.CredentialRecord(role).ExpiresAt.Sub(now); left < time.Hour {
				t.Fatalf("%s: the %s credential has only %s left after the clock advance", label, role, left)
			}
		}
		c.Note("v-refuse-clock-advance", map[string]any{"step": label, "advance": advance.String(), "now": now,
			"challengeIssuedAt": proof.Begun.IssuedAt, "challengeExpiresAt": proof.Begun.ExpiresAt})
		refuse(t, label, reviewer2, vcWithPresence(p, proof.ChallengeID), http.StatusOK, vcRefuseCodePresence,
			vcRefuseChallengeExpired, string(presence.ClassStale))
		vcRefuseUnconsumed(t, s, label+"/challenge", proof)
	})

	c.Step("lost-eligibility", func(t *testing.T) {
		// Trusted host operations on the bind's protected registry: retire
		// the reviewer's binding target (registry.go:382-393) and revoke CI's
		// credential (:479-497), each a checkpoint-only write that updates
		// its record in place and installs it in the admission copy at once
		// (write-through, registry.go:253-255). The binding-aware provider
		// then resolves the caller inactive (reason retired, resolve.go
		// Evaluate) and refuses it unauthenticated (principalauthn
		// provider.go:110-115): HTTP 401 at transport admission
		// (httpjson handler.go:59-64), before dispatch, with zero write. The
		// reviewer's proof, bound to this exact request and confirmed while
		// it was eligible, stays unconsumed.
		approve := params(gateAuthority, gateattest.StatementApprove)
		label := "eligibility-reviewer"
		proof := stepUp(t, label+"/stepup", vcRoleReviewer, vcBindingFor(t, gateAuthority.sealed, approve, vcAttestKey(s, label)))
		if caller := vcRefuseResolve(t, s, fx, label+"/resolve-before", vcRoleReviewer); !caller.Active {
			t.Fatalf("%s: the reviewer resolves inactive (%s) before the retirement", label, caller.Reason)
		}
		record, node := fx.CredentialRecord(vcRoleReviewer), fx.Node(vcRoleReviewer)
		vcRefuseRegistryWrite(t, s, label+"/retire-binding", func(ctx context.Context) error {
			binding, err := fx.App().Registry().RetireTarget(ctx, record.Issuer, record.Subject, record.Kind, node)
			if err != nil {
				return err
			}
			if len(binding.Targets) != 1 || binding.Targets[0].Principal.ID != node.ID || binding.Targets[0].Status != principal.StatusRetired {
				return fmt.Errorf("binding targets %+v, want only %s retired", binding.Targets, node.ID)
			}
			return nil
		})
		if caller := vcRefuseResolve(t, s, fx, label+"/resolve-after", vcRoleReviewer); caller.Active || caller.Reason != principal.ReasonRetired {
			t.Fatalf("%s: the reviewer resolves active %t (%s), want inactive retired", label, caller.Active, caller.Reason)
		}
		refuse(t, label, reviewer, vcWithPresence(approve, proof.ChallengeID), http.StatusUnauthorized, vcRefuseCodeUnauth, "", "")
		vcRefuseUnconsumed(t, s, label+"/challenge", proof)

		label = "eligibility-ci"
		if caller := vcRefuseResolve(t, s, fx, label+"/resolve-before", vcRoleCI); !caller.Active {
			t.Fatalf("%s: CI resolves inactive (%s) before the revocation", label, caller.Reason)
		}
		ciRecord := fx.CredentialRecord(vcRoleCI)
		vcRefuseRegistryWrite(t, s, label+"/revoke-credential", func(ctx context.Context) error {
			revoked, err := fx.App().Registry().RevokeCredential(ctx, ciRecord.Issuer, ciRecord.ID)
			if err != nil {
				return err
			}
			if revoked.ID != ciRecord.ID || revoked.Status != principal.StatusRetired {
				return fmt.Errorf("revoked credential status %s, want %s", revoked.Status, principal.StatusRetired)
			}
			return nil
		})
		if caller := vcRefuseResolve(t, s, fx, label+"/resolve-after", vcRoleCI); caller.Active || caller.Reason != principal.ReasonRetired {
			t.Fatalf("%s: CI resolves active %t (%s), want inactive retired", label, caller.Active, caller.Reason)
		}
		refuse(t, label, ci, params(gateAuthority, gateattest.StatementCIPass), http.StatusUnauthorized, vcRefuseCodeUnauth, "", "")
		if set := vcGateRecords(t, s, "lost-eligibility/records", gateAuthority.sealed, vcSealedEpoch); set.Tally.Present() || set.Decision.Present() {
			t.Fatal("lost-eligibility: the authority gate holds attestation records")
		}
	})

	c.Step("records", func(t *testing.T) {
		// Labelled readback of what every refusal left: the vote gate holds
		// exactly the reviewer's approve and CI's ci_pass and their decision,
		// the group gate only CI's ci_pass and its claim, the proof and
		// authority gates nothing; each sealed instance is unchanged; the
		// one consumed proof is the vote gate's, at generation 3, and every
		// other proof is still confirmed at generation 2. The public status
		// of each gate is read by the second reviewer.
		reviewerKey, ciKey := vcActorKey(t, reviewer.Principal), vcActorKey(t, ci.Principal)
		vote := vcGateRecords(t, s, "records/vote", gateVote.sealed, vcSealedEpoch)
		obs, approved := vote.Observation(reviewerKey, gateattest.StatementApprove)
		_, passed := vote.Observation(ciKey, gateattest.StatementCIPass)
		if vote.Tally.Generation != 2 || len(vote.Observations) != 2 || !approved || !passed || !vote.Decision.Present() ||
			vote.Decision.Value.Outcome != gateattest.OutcomeSuccess || vote.Consumption.Present() {
			t.Fatalf("records: vote gate tally generation %d with %d observations, decision %t; want the approve, the ci_pass and a success",
				vote.Tally.Generation, len(vote.Observations), vote.Decision.Present())
		}
		group := vcGateRecords(t, s, "records/group", gateGroup.sealed, vcSealedEpoch)
		if _, ok := group.Observation(ciKey, gateattest.StatementCIPass); !ok || group.Tally.Generation != 1 || len(group.Groups) != 1 || group.Decision.Present() {
			t.Fatalf("records: group gate tally generation %d with %d group claims, decision %t", group.Tally.Generation, len(group.Groups), group.Decision.Present())
		}
		gates := []struct {
			name   string
			gate   vcRefuseGate
			status string
		}{
			{"vote", gateVote, gateattest.StatusAccepted}, {"proof", gateProof, gateattest.StatusPending},
			{"group", gateGroup, gateattest.StatusPending}, {"authority", gateAuthority, gateattest.StatusPending},
		}
		for _, g := range []struct {
			name string
			gate vcRefuseGate
		}{{"proof", gateProof}, {"authority", gateAuthority}} {
			if set := vcGateRecords(t, s, "records/"+g.name, g.gate.sealed, vcSealedEpoch); set.Tally.Present() || set.Decision.Present() {
				t.Fatalf("records: the %s gate holds attestation records", g.name)
			}
		}
		for _, g := range gates {
			if again := vcSealed(t, s, "records/sealed-"+g.name, g.gate.rel.Gate); !jsonEqual(t, again, g.gate.sealed) {
				t.Fatalf("records: the %s gate's sealed instance changed", g.name)
			}
		}
		vcRequireProofConsumed(t, "records/approve-proof", obs, vcChallenge(t, s, "records/approve-challenge", approveProof.ChallengeID), approveProof)
		for i, proof := range proofs {
			if proof.ChallengeID != approveProof.ChallengeID {
				vcRefuseUnconsumed(t, s, fmt.Sprintf("records/proof-%d", i), proof)
			}
		}
		for _, g := range gates {
			label := "records/gate-get-" + g.name
			var x v1host.Exchange
			s.zeroAround(t, label, func() {
				x = vcRetry(t, s, label, func(step string) v1host.Exchange {
					return s.call(step, reviewer2, "bead.get", map[string]any{"id": map[string]any{"id": g.gate.rel.Gate}}, s.project())
				})
			})
			v1host.RequireOK(t, x)
			var got beadGetResult
			decodeResult(t, x, &got)
			if got.Bead.ID != g.gate.rel.Gate || got.Bead.Type != edition2.V1ReviewType || got.Bead.Status != g.status {
				t.Fatalf("records: the %s gate reads as type %q status %q, want %s", g.name, got.Bead.Type, got.Bead.Status, g.status)
			}
		}
	})

	c.Step("evidence", func(t *testing.T) {
		// No exchange of the cell was answered as a replay, and every refusal
		// is in the evidence, in order, both as its typed-refusal note
		// (vcRefused) and as its refusal case line.
		if n := checkReplayEvidence(t, rec, c.ID()); n != 0 {
			t.Fatalf("wire.jsonl holds %d replays for %s, want none", n, c.ID())
		}
		labels := make([]string, 0, len(cases))
		for _, rc := range cases {
			labels = append(labels, rc.Label)
		}
		var noted []string
		for _, line := range readJSONL[noteRecord](t, rec, v1host.NotesFile) {
			if line.Cell != c.ID() || line.Kind != "typed-refusal" {
				continue
			}
			var v struct {
				Step string `json:"step"`
			}
			if err := json.Unmarshal(line.Value, &v); err != nil {
				t.Fatalf("an undecodable typed-refusal note: %v", err)
			}
			noted = append(noted, v.Step)
		}
		if !slices.Equal(noted, labels) {
			t.Fatalf("typed-refusal notes %v, want the cell's refusals %v", noted, labels)
		}
		var listed []string
		for _, line := range readJSONL[struct {
			Cell string       `json:"cell"`
			Case vcRefuseCase `json:"case"`
		}](t, rec, vcRefuseCasesFile) {
			if line.Cell == c.ID() {
				listed = append(listed, line.Case.Label)
			}
		}
		if !slices.Equal(listed, labels) {
			t.Fatalf("%s lists %v, want the cell's refusals %v", vcRefuseCasesFile, listed, labels)
		}
		c.Note("v-refuse-summary", map[string]any{"refusals": len(cases), "proofs": len(proofs), "labels": strings.Join(labels, ",")})
	})

	c.Step("all-released", func(t *testing.T) {
		// Every typed refusal and every admitted write of the cell was
		// released through the owner fence, each in its own trace window
		// with no store write and no floor call. Transport refusals (HTTP
		// 401 at admission) are never dispatched and so are not counted.
		fx.allReleasedWindows(t, rec, c, "all-released", refuseStart, refuseWire, true)
	})
}

// vcRefuseGate is one guarded release of the cell and its sealed gate.
type vcRefuseGate struct {
	rel    vcReleased
	sealed gatestate.Instance
}

// vcRefuseRelease creates one guarded release as the author (vcRelease: the
// exact digest delta, the create's receipt and the reviewer's public read of
// the pending gate) and reads its sealed gate back (vcSealed,
// vcRequireSealed).
func vcRefuseRelease(t *testing.T, s session, fx *vcFullHost, label string, digestByte byte) vcRefuseGate {
	t.Helper()
	rel := vcRelease(t, s, fx, label, digestByte)
	sealed := vcSealed(t, s, label+"/sealed", rel.Gate)
	vcRequireSealed(t, fx, label+"/sealed", sealed, rel)
	return vcRefuseGate{rel: rel, sealed: sealed}
}

// vcRefuseCase is one refused request of the cell as evidence: its label,
// role, method and wire sequence, the refusal it was required to be, and the
// SHA-256 of its exact request and response bytes.
type vcRefuseCase struct {
	Label          string `json:"label"`
	Role           string `json:"role"`
	Method         string `json:"method"`
	Seq            int    `json:"seq"`
	HTTPStatus     int    `json:"httpStatus"`
	Code           string `json:"code"`
	Reason         string `json:"reason,omitempty"`
	Class          string `json:"class,omitempty"`
	Path           string `json:"path,omitempty"`
	RequestSHA256  string `json:"requestSha256"`
	ResponseSHA256 string `json:"responseSha256"`
}

func vcRefuseCaseOf(label string, cred *v1host.Credential, x v1host.Exchange) vcRefuseCase {
	rc := vcRefuseCase{Label: label, Role: cred.Role, Method: x.Method, Seq: x.Seq, HTTPStatus: x.HTTPStatus, Code: x.ErrorCode,
		RequestSHA256: vcSHA256(x.Request), ResponseSHA256: vcSHA256(x.Response)}
	if x.Error != nil {
		rc.Reason, _ = x.Error.Data.Details["reason"].(string)
		rc.Class, _ = x.Error.Data.Details["class"].(string)
		rc.Path, _ = x.Error.Data.Details["path"].(string)
	}
	return rc
}

// vcRefuseAttest sends one gate.attest the cell expects refused:
// vcAttestRefused (the typed refusal between two full store digests with a
// zero write) and then the labelled readback of the caller's receipt scope
// under key (vcReceipt), which must hold nothing. A refused call publishes
// nothing (writer.go:88), so resending it re-executes it.
func vcRefuseAttest(t *testing.T, s session, label string, cred *v1host.Credential, params map[string]any, key string, status int, code, reason, class string) v1host.Exchange {
	t.Helper()
	x := vcAttestRefused(t, s, label, cred, params, key, status, code, reason, class)
	if receipt := vcReceipt(t, s, label+"/receipt", cred.Principal, gateattest.Method, key); receipt != nil {
		t.Fatalf("%s: the refused %s left a receipt in the scope of %s", label, gateattest.Method, cred.Role)
	}
	return x
}

// vcRefuseOrdinary sends one ordinary write (bead.create, bead.update or
// tx.apply under the key of label, s.keyed) as cred between two full store
// digests and requires the typed refusal (vcRefused: HTTP 200, code,
// details.reason reason, no details.class), details.path equal to path (""
// requires it absent) and a zero write.
func vcRefuseOrdinary(t *testing.T, s session, label string, cred *v1host.Credential, method string, params map[string]any, code, reason, path string) v1host.Exchange {
	t.Helper()
	var x v1host.Exchange
	s.zeroAround(t, label, func() {
		x = vcRetry(t, s, label, func(step string) v1host.Exchange { return s.call(step, cred, method, params, s.keyed(label)) })
		vcRefused(t, s, label, x, http.StatusOK, code, reason, "")
	})
	got, present := x.Error.Data.Details["path"]
	switch {
	case path == "" && present:
		t.Fatalf("%s: %s details.path is %v, want none", label, method, got)
	case path != "" && got != path:
		t.Fatalf("%s: %s details.path is %v, want %s", label, method, got, path)
	}
	return x
}

// vcRefuseUnconsumed requires proof's challenge, read back after a refusal
// (vcChallenge), to be exactly what auth.stepUp.complete left: confirmed at
// generation 2 under the begin's binding digest with the confirmed
// assurance and no consumption mark. Presence stages the consumption only
// inside the writer's transaction (presence service.go:682-690), which a
// refusal rolls back.
func vcRefuseUnconsumed(t *testing.T, s session, label string, proof vcProof) {
	t.Helper()
	read := vcChallenge(t, s, label, proof.ChallengeID)
	ch := read.Challenge
	switch {
	case read.Generation != 2 || ch.State != presence.StateConfirmed || ch.Consumption != nil || ch.Assurance == nil:
		t.Fatalf("%s: challenge at generation %d in state %s (consumed %t), want confirmed and unconsumed at generation 2",
			label, read.Generation, ch.State, ch.Consumption != nil)
	case ch.BindingDigest != proof.Begun.BindingDigest || !ch.Assurance.ConfirmedAt.Equal(proof.Confirmed.ConfirmedAt):
		t.Fatalf("%s: the challenge's binding or confirmation changed after the refusal", label)
	}
}

// vcRefusalShape is everything a refusal discloses on the wire except its
// trace ID: the HTTP status, the JSON-RPC code and message, and the error
// data's code, retryability, retry delay, hint and details.
type vcRefusalShape struct {
	HTTPStatus int            `json:"httpStatus"`
	RPCCode    int            `json:"rpcCode"`
	Message    string         `json:"message"`
	Code       string         `json:"code"`
	Retryable  bool           `json:"retryable"`
	RetryAfter any            `json:"retryAfterMs"`
	Hint       string         `json:"hint"`
	Details    map[string]any `json:"details"`
}

func vcRefusalShapeOf(t *testing.T, x v1host.Exchange) vcRefusalShape {
	t.Helper()
	if x.Error == nil {
		t.Fatalf("%s %s (seq %d) is not a refusal", x.Method, x.Step, x.Seq)
	}
	return vcRefusalShape{HTTPStatus: x.HTTPStatus, RPCCode: x.Error.Code, Message: x.Error.Message, Code: x.Error.Data.Code,
		Retryable: x.Error.Data.Retryable, RetryAfter: x.Error.Data.RetryAfterMS, Hint: x.Error.Data.Hint, Details: x.Error.Data.Details}
}

// vcRefuseSameShape requires the refusals xs to disclose exactly the same
// thing (vcRefusalShape) and records the shape as a note.
func vcRefuseSameShape(t *testing.T, s session, label string, xs ...v1host.Exchange) {
	t.Helper()
	first := vcRefusalShapeOf(t, xs[0])
	seqs := []int{xs[0].Seq}
	for _, x := range xs[1:] {
		if got := vcRefusalShapeOf(t, x); !jsonEqual(t, got, first) {
			t.Fatalf("%s: refusal seq %d discloses %+v, seq %d %+v", label, x.Seq, got, xs[0].Seq, first)
		}
		seqs = append(seqs, x.Seq)
	}
	s.c.Note("refusal-shape", map[string]any{"step": label, "seqs": seqs, "shape": first})
}

// vcRefuseUnissuedHandle is a well-formed challenge handle no begin issued:
// 32 random bytes in unpadded base64url, the shape of every handle
// presence.Service.Begin issues (presence service.go:294).
func vcRefuseUnissuedHandle(t *testing.T) string {
	t.Helper()
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	handle := base64.RawURLEncoding.EncodeToString(raw[:])
	if !presence.ValidChallengeID(handle) {
		t.Fatalf("%q is not a challenge handle", handle)
	}
	return handle
}

// vcRefuseSameJSON reports whether a and b are the same JSON bytes after
// compaction.
func vcRefuseSameJSON(a, b []byte) bool {
	var x, y bytes.Buffer
	return json.Compact(&x, a) == nil && json.Compact(&y, b) == nil && bytes.Equal(x.Bytes(), y.Bytes())
}

// vcRefuseRegistryWrite runs one trusted host operation on the bind's
// protected principal registry between two full store digests and requires
// a checkpoint-only write (vcRequireCheckpointOnly) that updates its record
// in place: no new checkpoint row.
func vcRefuseRegistryWrite(t *testing.T, s session, label string, write func(context.Context) error) {
	t.Helper()
	before := s.digest(t, label, "before")
	if err := write(s.ctx); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	after := s.digest(t, label, "after")
	if added := vcRequireCheckpointOnly(t, label, before, after); added != 0 {
		t.Fatalf("%s: the registry write added %d checkpoint rows, want 0 (an update in place)", label, added)
	}
	s.c.Note("registry-write", map[string]any{"step": label, "head": after.Head})
}

// vcRefusePlane is the read half of the harness's raw checkpoint plane as a
// driver.CheckpointStore for principal.Load; it refuses every save.
type vcRefusePlane struct{ reader vcCheckpointReader }

func (p vcRefusePlane) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	return p.reader.LoadCheckpoint(ctx, key)
}

func (vcRefusePlane) SaveCheckpoint(context.Context, driver.ActiveLease, string, uint64, []byte) (driver.Checkpoint, error) {
	return driver.Checkpoint{}, errors.New("v1vertical: a resolution readback never writes")
}

var _ driver.CheckpointStore = vcRefusePlane{}

// vcRefuseResolve is the labelled readback of role's protected resolution:
// principal.Load of the protected records of role's issued credential
// (issuer, credential ID, subject and kind; the expiry is left out, so
// Evaluate does not compare it) from the harness's raw store, then
// principal.Evaluate at the fixture clock, which is the registry's clock
// under vcOptions.HostClock. It is the decision the binding-aware provider
// takes at admission (principalauthn provider.go:106-115), read without the
// admission copy. The note never names the credential.
func vcRefuseResolve(t *testing.T, s session, fx *vcFullHost, label, role string) principal.Caller {
	t.Helper()
	reader, ok := s.h.Store().(vcCheckpointReader)
	if !ok {
		t.Fatalf("%s: the host's store %T has no checkpoint plane (or the host is closed)", label, s.h.Store())
	}
	record := fx.CredentialRecord(role)
	verified := principal.Verified{Issuer: record.Issuer, CredentialID: record.ID, Subject: record.Subject, Kind: record.Kind}
	records, generations, err := principal.Load(s.ctx, vcRefusePlane{reader: reader}, vcInstallation, verified)
	if err != nil {
		t.Fatalf("%s: load the protected records of %s: %v", label, role, err)
	}
	caller := principal.Evaluate(vcInstallation, verified, records, fx.clock.now())
	s.c.Note("principal-resolution-readback", map[string]any{"step": label, "source": v1host.SourceReadback, "role": role,
		"issuer": record.Issuer, "active": caller.Active, "reason": caller.Reason, "bindingGeneration": caller.BindingGeneration,
		"credentialGeneration": caller.CredentialGeneration, "factGenerations": len(generations)})
	return caller
}

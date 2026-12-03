package v1vertical_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// vcVetoEvidenceFile is the cell's extra evidence: one line per settled
// gate with its sealed decision's outcome, gate action, leaf counts and
// counted observations.
const vcVetoEvidenceFile = "attest-veto.jsonl"

// vcRunAttestVeto is cell V-ATTEST-veto (brief 80 item 5): an eligible
// ci_fail on a fresh pending gate resolves to declined, because failure
// takes precedence. It runs on the full Profile I host with the gate.attest
// route and the decision-consuming obligation hook composed
// (vcOptions.Attest), and checks every write and every refusal with a full
// store digest. File:line citations without a directory are in
// internal/core/gateattest.
//
//   - release-a, veto-a, readback-a: the author's guarded release create
//     seals a fresh pending review gate A (no tally, observation, group,
//     decision or consumption record). CI's gate.attest ci_fail without
//     humanPresence counts toward the veto leaf alone (gateattest.Admit,
//     evaluate.go:182-231; adverse at :216-218) and settles epoch 1 in one
//     commit at head+1 with one receipt and no new live record
//     (writer.go:1019-1070, 1096-1122): status declined, a decision failure
//     by the settlement action reject_release (the policy's on_failure,
//     writer.go:1026-1029). The reviewer's public image of the gate is
//     declined at the decision revision. The labelled readback
//     (vcGateRecords) shows epoch 1 decided: a settled tally naming the
//     sealed decision, which holds CI's ci_fail observation (adverse, not
//     live, writer.go:1045-1049) with the leaf counts human_approval 0,
//     verification 0, veto 1 (evaluate.go:355-371) and the author exclusion
//     (writer.go:1187-1202). The settling receipt holds the answered bytes,
//     and its changeset is CI's write at that revision: one /status patch
//     of the gate and one bead.updated event with the gate.attest
//     provenance (gateattest.RecordGateNode.Stage, node.go:185-202).
//   - release-b, approve-b, veto-b, readback-b: precedence shown
//     explicitly. On a second fresh gate B the reviewer approves first,
//     with the presence proof of that exact request (auth.stepUp.begin, the
//     reviewer's virtual authenticator, auth.stepUp.complete): a pending
//     observation that consumes exactly that proof and leaves the public
//     gate pending at its creation revision. CI's ci_fail then still
//     declines: the decision counts the live approval (human_approval
//     satisfied) and the veto, and the evaluator decides the failure tree
//     first (evaluate.go:387-393).
//   - deploy-declined: the author's node.transition deploy on each declined
//     subject passes the typed dispatch (the release is still staged,
//     internal/core/ontology/edition2_runtime.go:84-96) and is refused by
//     the obligation hook before any transaction
//     (internal/core/pipeline/typed_obligation.go:18-76,
//     internal/core/pipeline/apply.go:307-309) with the decision consumer's
//     refusal for a decision that is not a success: precondition_failed
//     {reason: obligation_unsatisfied, class: decision_failed} (consume.go:243,
//     298-320, 313-314; errors.go:168-189), decided before any contributor's
//     liveness (consume.go:254-272), with zero write, no receipt and no
//     consumption record.
//   - settled: every statement after settlement, by every permitted caller,
//     is precondition_failed {reason: epoch_settled} with zero write
//     (writer.go:698-716). Settlement is refused before a duplicate
//     observation, an exclusive group conflict, the policy admission and the
//     presence plan (writer.go:428-478), so an approve carrying a valid
//     proof bound to that exact request leaves the proof confirmed and
//     unconsumed.
//
// The expectations that depend on the attest adapters
// (internal/server/v1attestcompose, brief 70; not merged, so the runner
// records this cell NOT_RUN while vcAttestComposer is nil) follow
// COMPOSITION.md section 6 and the attest map: the Policies adapter serves
// the edition-2 deploy_review only under the sealed digest and its
// assessment workflow (reject_release: pending to declined); the Principals
// adapter maps the registry caller field by field (installation production,
// issuer build_issuer, principal type ci_verifier) and reports the reviewer
// live at gate B's settlement; the Authority adapter permits the exact
// attest tuples of vcPermits; the Presence adapter binds exactly what
// auth.stepUp.begin bound; GateNode is gateattest.RecordGateNode; and the
// obligation hook plans with DecisionConsumer.Plan and passes its refusal
// through unchanged.
func vcRunAttestVeto(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "release-a", "veto-a", "readback-a", "release-b", "approve-b", "veto-b", "readback-b", "deploy-declined", "settled", "all-released")
	var (
		fx               *vcFullHost
		s                session
		relA, relB       vcReleased
		sealedA, sealedB gatestate.Instance
		vetoA, vetoB     vcVetoSettle
		start            uint64
		wireStart        int
	)

	c.Step("open", func(t *testing.T) {
		fx, s = openVCFullHost(ctx, t, c, rec, e, vcOptions{Attest: true, CountStore: true})
		start, wireStart = fx.trace.Mark(), wireSeqNow(t, rec)
		d := s.digest(t, "open", "after")
		// The composition writes nothing durable at bind: only the seeded V1
		// ontology source is a live record (adapter-dependent: the attest
		// composer reads the store at bind and writes nothing).
		if d.Head != 1 || d.Receipts != 0 || d.Records != 1 {
			t.Fatalf("opened full host store: head %d receipts %d records %d; want 1, 0, 1 (the seeded V1 ontology source)", d.Head, d.Receipts, d.Records)
		}
		app := fx.App()
		if app.Profile() != v1compose.ProfileI || app.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest || !app.Fence().Serving() {
			t.Fatalf("full host: profile %q layer %s serving %t", app.Profile(), app.Layer().Layer.Digest, app.Fence().Serving())
		}
		if fx.Authenticator(vcRoleReviewer) == nil {
			t.Fatal("the reviewer has no enrolled virtual authenticator")
		}
		c.Note("veto-open", map[string]any{"head": d.Head, "changesets": d.Changesets, "records": d.Records, "receipts": d.Receipts,
			"profile": app.Profile(), "layerDigest": app.Layer().Layer.Digest})
	})

	c.Step("release-a", func(t *testing.T) {
		relA = vcRelease(t, s, fx, "release-a", 0xa0)
		sealedA = vcSealed(t, s, "release-a/sealed", relA.Gate)
		vcRequireSealed(t, fx, "release-a/sealed", sealedA, relA)
		vcVetoRequireFresh(t, s, "release-a/records", sealedA)
	})

	c.Step("veto-a", func(t *testing.T) {
		vetoA = vcVetoCIFail(t, s, fx, "veto-a", relA)
		c.Note("veto-settled", map[string]any{"step": "veto-a", "gate": relA.Gate, "revision": vetoA.Head, "status": vetoA.Result.Status,
			"decision": vetoA.Result.Decision, "observation": vetoA.Result.Observation})
	})

	c.Step("readback-a", func(t *testing.T) {
		ci := vcActorKey(t, fx.Host.Principal(vcRoleCI))
		records := vcVetoReadback(t, s, fx, "readback-a", relA, sealedA, vetoA, []vcVetoEntry{
			{Statement: gateattest.StatementCIFail, ActorKey: ci, Leaf: gateattest.LeafVeto, Adverse: true, Live: false},
		})
		rec.Append(vcVetoEvidenceFile, vcVetoEvidence(c, "readback-a", relA, vetoA, records))
	})

	c.Step("release-b", func(t *testing.T) {
		relB = vcRelease(t, s, fx, "release-b", 0xb0)
		sealedB = vcSealed(t, s, "release-b/sealed", relB.Gate)
		vcRequireSealed(t, fx, "release-b/sealed", sealedB, relB)
		vcVetoRequireFresh(t, s, "release-b/records", sealedB)
	})

	c.Step("approve-b", func(t *testing.T) {
		reviewer := fx.Host.Credential(vcRoleReviewer)
		reviewerKey := vcActorKey(t, reviewer.Principal)
		params := vcAttestParams(relB.Gate, vcSealedEpoch, gateattest.StatementApprove)
		key := vcAttestKey(s, "approve-b")
		proof := vcStepUp(t, s, fx, "approve-b/stepup", vcRoleReviewer, vcBindingFor(t, sealedB, params, key))
		r, _ := vcAttestWrite(t, s, "approve-b", reviewer, vcWithPresence(params, proof.ChallengeID), key, false)
		if !slices.Equal(r.Observation.Leaves, []string{gateattest.LeafHumanApproval}) || !r.Observation.Presence {
			t.Fatalf("approve-b: observation leaves %v with presence %t, want [%s] with a consumed proof", r.Observation.Leaves, r.Observation.Presence,
				gateattest.LeafHumanApproval)
		}
		records := vcGateRecords(t, s, "approve-b/records", sealedB, vcSealedEpoch)
		obs, ok := records.Observation(reviewerKey, gateattest.StatementApprove)
		switch {
		case !ok || !records.Tally.Present() || records.Tally.Generation != 1 || records.Tally.Value.Settled || records.Decision.Present():
			t.Fatalf("approve-b: tally at generation %d settled %t with a decision %t and the approval recorded %t; want one pending approval",
				records.Tally.Generation, records.Tally.Value.Settled, records.Decision.Present(), ok)
		case obs.Adverse || !slices.Equal(obs.Leaves, []gateattest.Counted{{Leaf: gateattest.LeafHumanApproval, CountKey: reviewerKey}}):
			t.Fatalf("approve-b: the approval counts %v (adverse %t), want only %s by %s", obs.Leaves, obs.Adverse, gateattest.LeafHumanApproval, reviewerKey)
		}
		vcRequireProofConsumed(t, "approve-b/proof", obs, vcChallenge(t, s, "approve-b/challenge", proof.ChallengeID), proof)
		// A pending observation does not move the gate node: the public image
		// is still pending at the release's creation revision.
		b := vcVetoGateImage(t, s, fx, "approve-b/gate-get", relB)
		if b.Status != gateattest.StatusPending || b.Revision != relB.Revision {
			t.Fatalf("approve-b: public gate status %q at revision %d, want %s at the creation revision %d", b.Status, b.Revision,
				gateattest.StatusPending, relB.Revision)
		}
	})

	c.Step("veto-b", func(t *testing.T) {
		vetoB = vcVetoCIFail(t, s, fx, "veto-b", relB)
		c.Note("veto-settled", map[string]any{"step": "veto-b", "gate": relB.Gate, "revision": vetoB.Head, "status": vetoB.Result.Status,
			"decision": vetoB.Result.Decision, "observation": vetoB.Result.Observation})
	})

	c.Step("readback-b", func(t *testing.T) {
		reviewer, ci := vcActorKey(t, fx.Host.Principal(vcRoleReviewer)), vcActorKey(t, fx.Host.Principal(vcRoleCI))
		records := vcVetoReadback(t, s, fx, "readback-b", relB, sealedB, vetoB, []vcVetoEntry{
			{Statement: gateattest.StatementApprove, ActorKey: reviewer, Leaf: gateattest.LeafHumanApproval, Adverse: false, Live: true},
			{Statement: gateattest.StatementCIFail, ActorKey: ci, Leaf: gateattest.LeafVeto, Adverse: true, Live: false},
		})
		// Precedence: the success-tree leaf the approval satisfies did not
		// prevail over the satisfied failure tree (evaluate.go:387-393).
		approval, okApproval := records.DecisionLeaf(gateattest.LeafHumanApproval)
		veto, okVeto := records.DecisionLeaf(gateattest.LeafVeto)
		if !okApproval || !approval.Satisfied || !okVeto || !veto.Satisfied || records.Decision.Value.Outcome != gateattest.OutcomeFailure {
			t.Fatalf("readback-b: human_approval %+v and veto %+v decided %s; want both satisfied and the failure outcome", approval, veto,
				records.Decision.Value.Outcome)
		}
		c.Note("veto-precedence", map[string]any{"gate": relB.Gate, "humanApproval": approval, "veto": veto, "outcome": records.Decision.Value.Outcome,
			"gateAction": records.Decision.Value.GateAction})
		rec.Append(vcVetoEvidenceFile, vcVetoEvidence(c, "readback-b", relB, vetoB, records))
	})

	c.Step("deploy-declined", func(t *testing.T) {
		vcVetoDeployRefused(t, s, fx, "deploy-a", relA, sealedA)
		vcVetoDeployRefused(t, s, fx, "deploy-b", relB, sealedB)
	})

	c.Step("settled", func(t *testing.T) {
		hint := vcVetoHint(t, gateattest.RefusePrecondition(gateattest.ReasonEpochSettled))
		// On an open epoch each case would end differently; the settled
		// epoch refuses them all first (writer.go:698-716, 428-478).
		cases := []vcVetoLate{
			// Admitted, consuming its valid proof.
			{label: "settled-a-approve", rel: relA, sealed: sealedA, role: vcRoleReviewer, statement: gateattest.StatementApprove, proof: true},
			// exclusive_group_conflict: CI holds the ci_result claim of ci_fail.
			{label: "settled-a-ci-pass", rel: relA, sealed: sealedA, role: vcRoleCI, statement: gateattest.StatementCIPass},
			// duplicate_observation under a new key (the settling key replays).
			{label: "settled-a-ci-fail", rel: relA, sealed: sealedA, role: vcRoleCI, statement: gateattest.StatementCIFail},
			// duplicate_observation: the reviewer already approved gate B.
			{label: "settled-b-approve", rel: relB, sealed: sealedB, role: vcRoleReviewer, statement: gateattest.StatementApprove},
			// human_presence_required {required, presence_leaf}: no proof.
			{label: "settled-b-approve2", rel: relB, sealed: sealedB, role: vcRoleReviewer2, statement: gateattest.StatementApprove},
			// exclusive_group_conflict: CI holds the ci_result claim of ci_fail.
			{label: "settled-b-ci-pass", rel: relB, sealed: sealedB, role: vcRoleCI, statement: gateattest.StatementCIPass},
		}
		for _, k := range cases {
			params := vcAttestParams(k.rel.Gate, vcSealedEpoch, k.statement)
			key := vcAttestKey(s, k.label)
			sent := params
			var proof vcProof
			if k.proof {
				proof = vcStepUp(t, s, fx, k.label+"/stepup", k.role, vcBindingFor(t, k.sealed, params, key))
				sent = vcWithPresence(params, proof.ChallengeID)
			}
			x := vcAttestRefused(t, s, k.label, fx.Host.Credential(k.role), sent, key, http.StatusOK,
				string(gateattest.CodePreconditionFailed), string(gateattest.ReasonEpochSettled), "")
			vcVetoRequireHint(t, k.label, x, hint)
			if k.proof {
				ch := vcChallenge(t, s, k.label+"/challenge", proof.ChallengeID)
				cc := ch.Challenge
				if ch.Generation != 2 || cc.State != presence.StateConfirmed || cc.Consumption != nil || cc.Assurance == nil ||
					cc.BindingDigest != proof.Begun.BindingDigest {
					t.Fatalf("%s: the proof is at generation %d in state %s (consumed %t); want it confirmed at generation 2 and never consumed",
						k.label, ch.Generation, cc.State, cc.Consumption != nil)
				}
			}
		}
		c.Note("veto-settled-refusals", map[string]any{"cases": len(cases), "reason": gateattest.ReasonEpochSettled, "hint": hint})
	})

	c.Step("all-released", func(t *testing.T) {
		// Every response of the cell was released through the owner fence,
		// each in its own trace window with no store write and no floor call.
		fx.allReleasedWindows(t, rec, c, "all-released", start, wireStart, true)
	})
}

// vcVetoSettle is one gate's settling ci_fail: its params and idempotency
// key, the exchange, the decoded result and the decision revision (the new
// head).
type vcVetoSettle struct {
	Params map[string]any
	Key    string
	X      v1host.Exchange
	Result gateattest.AttestResult
	Head   uint64
}

// vcVetoEntry is one expected entry of a vetoed epoch, in submission order:
// the statement, the actor's key (under self collapse the counted key is the
// actor key), the one leaf the entry counts toward, whether that leaf is in
// the failure tree, and whether the sealed decision counted it live.
type vcVetoEntry struct {
	Statement string `json:"statement"`
	ActorKey  string `json:"actorKey"`
	Leaf      string `json:"leaf"`
	Adverse   bool   `json:"adverse"`
	Live      bool   `json:"live"`
}

// vcVetoLate is one statement sent after settlement: the gate, the caller's
// role, the statement, and whether it carries a valid presence proof bound
// to that exact request.
type vcVetoLate struct {
	label     string
	rel       vcReleased
	sealed    gatestate.Instance
	role      string
	statement string
	proof     bool
}

// vcVetoRequireFresh requires the labelled readback of a freshly sealed
// gate's epoch 1 to hold no attestation record at all: no tally,
// observation, group claim, decision or consumption.
func vcVetoRequireFresh(t *testing.T, s session, label string, sealed gatestate.Instance) {
	t.Helper()
	r := vcGateRecords(t, s, label, sealed, vcSealedEpoch)
	if r.Tally.Present() || len(r.Observations) != 0 || len(r.Groups) != 0 || r.Decision.Present() || r.Consumption.Present() {
		t.Fatalf("%s: gate %s is not fresh: tally %t, %d observations, %d group claims, decision %t, consumption %t", label, sealed.Gate.ID,
			r.Tally.Present(), len(r.Observations), len(r.Groups), r.Decision.Present(), r.Consumption.Present())
	}
}

// vcVetoCIFail sends CI's gate.attest ci_fail without humanPresence on rel's
// gate through vcAttestWrite as a terminal write (one commit at head+1, one
// receipt, no new live record, the decision's key and revision checked
// there) and requires the declined settlement (writer.go:1025-1085): status
// declined, decision failure by reject_release, and CI's own observation
// counted toward veto alone without presence.
func vcVetoCIFail(t *testing.T, s session, fx *vcFullHost, label string, rel vcReleased) vcVetoSettle {
	t.Helper()
	params := vcAttestParams(rel.Gate, vcSealedEpoch, gateattest.StatementCIFail)
	key := vcAttestKey(s, label)
	r, x := vcAttestWrite(t, s, label, fx.Host.Credential(vcRoleCI), params, key, true)
	head, err := r.Revision.Uint64()
	if err != nil {
		t.Fatalf("%s: result revision %s: %v", label, r.Revision, err)
	}
	var p []string
	if r.Status != gateattest.StatusDeclined {
		p = append(p, fmt.Sprintf("gate status %s, want %s", r.Status, gateattest.StatusDeclined))
	}
	if d := r.Decision; d == nil || d.Outcome != gateattest.OutcomeFailure || d.Action != gateattest.ActionRejectRelease {
		p = append(p, fmt.Sprintf("decision %+v, want %s by %s", d, gateattest.OutcomeFailure, gateattest.ActionRejectRelease))
	}
	if !slices.Equal(r.Observation.Leaves, []string{gateattest.LeafVeto}) || r.Observation.Presence {
		p = append(p, fmt.Sprintf("observation leaves %v with presence %t, want [%s] without presence", r.Observation.Leaves,
			r.Observation.Presence, gateattest.LeafVeto))
	}
	if len(p) != 0 {
		t.Fatalf("%s: CI's ci_fail on gate %s: %s", label, rel.Gate, strings.Join(p, "; "))
	}
	return vcVetoSettle{Params: params, Key: key, X: x, Result: r, Head: head}
}

// vcVetoGateImage is the reviewer's public bead.get of rel's gate between two
// digests (a zero write): it requires the gate's id, type review, project and
// host-derived title and returns the image for the caller's status and
// revision checks (the revision is the gate record's,
// internal/core/service/graph.go:602).
func vcVetoGateImage(t *testing.T, s session, fx *vcFullHost, label string, rel vcReleased) beadRecord {
	t.Helper()
	reviewer := fx.Host.Credential(vcRoleReviewer)
	var x v1host.Exchange
	s.zeroAround(t, label, func() {
		x = vcRetry(t, s, label, func(step string) v1host.Exchange {
			return s.call(step, reviewer, "bead.get", map[string]any{"id": map[string]any{"id": rel.Gate}}, s.project())
		})
	})
	v1host.RequireOK(t, x)
	var got beadGetResult
	decodeResult(t, x, &got)
	b := got.Bead
	if b.ID != rel.Gate || b.Type != edition2.V1ReviewType || b.Project != vcProject || b.Fields["title"] != vcGateTitle(rel.Subject) {
		t.Fatalf("%s: public gate id match %t type %q project %q title %v", label, b.ID == rel.Gate, b.Type, b.Project, b.Fields["title"])
	}
	s.c.Note("veto-gate-image", map[string]any{"step": label, "gate": rel.Gate, "status": b.Status, "revision": b.Revision})
	return b
}

// vcVetoReadback is the readback of one vetoed gate after its settling
// ci_fail: the reviewer's public image (declined at the decision revision),
// the epoch's records (vcVetoRequireDecision) and the settling receipt with
// its event (vcVetoRequireEvent). It returns the records.
func vcVetoReadback(t *testing.T, s session, fx *vcFullHost, label string, rel vcReleased, sealed gatestate.Instance, settle vcVetoSettle, want []vcVetoEntry) vcGateRecordSet {
	t.Helper()
	b := vcVetoGateImage(t, s, fx, label+"/gate-get", rel)
	if b.Status != gateattest.StatusDeclined || b.Revision != settle.Head {
		t.Fatalf("%s: public gate status %q at revision %d, want %s at the decision revision %d", label, b.Status, b.Revision,
			gateattest.StatusDeclined, settle.Head)
	}
	records := vcVetoRequireDecision(t, s, fx, label+"/records", rel, sealed, settle, want)
	vcVetoRequireEvent(t, s, fx, label+"/receipt", rel, settle)
	return records
}

// vcVetoRequireDecision requires the labelled readback of a vetoed epoch
// (vcGateRecords, which also checks the set's consistency) to show epoch 1
// decided by the settling ci_fail:
//
//   - a settled tally naming the decision, holding exactly the want entries;
//   - the sealed decision of the gate's deploy action: failure by
//     reject_release from pending to declined at the settle revision, sealed
//     at the result's decision instant, under the settling call's receipt;
//     its observations are the want entries in order with their counted
//     leaves and liveness (writer.go:1045-1049); its leaf counts are
//     human_approval (the live approvals), verification 0 and veto 1 by CI,
//     in declaration order (evaluate.go:355-371, policy.go:547-554); and it
//     records the author exclusion of human_approval with the author's key
//     (writer.go:1187-1202, evaluate.go:99-131);
//   - CI's one ci_result group claim, of ci_fail, and no consumption;
//   - CI's ci_fail observation: adverse, counted toward veto by CI's key, no
//     presence and no evidence, submitted at the result's instant, under the
//     settling call's receipt and request hash (gateattest.RequestHash), and
//     the identity of CI's registry binding (adapter-dependent: the
//     Principals adapter maps the resolved registry caller field by field).
func vcVetoRequireDecision(t *testing.T, s session, fx *vcFullHost, label string, rel vcReleased, sealed gatestate.Instance, settle vcVetoSettle, want []vcVetoEntry) vcGateRecordSet {
	t.Helper()
	records := vcGateRecords(t, s, label, sealed, vcSealedEpoch)
	gate := v1host.NodeRef(rel.Gate)
	ciKey := vcActorKey(t, fx.Host.Principal(vcRoleCI))
	authorKey := vcActorKey(t, fx.Host.Principal(vcRoleAuthor))
	decisionKey, err := gateattest.DecisionKey(gate, vcSealedEpoch)
	if err != nil {
		t.Fatalf("%s: decision key: %v", label, err)
	}
	if !records.Decision.Present() || records.Decision.Key != decisionKey {
		t.Fatalf("%s: gate %s epoch %d has no sealed decision at %s", label, rel.Gate, vcSealedEpoch, decisionKey)
	}
	receipt := gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: ciKey, IdempotencyKey: settle.Key}
	var p []string
	if tally := records.Tally; !tally.Present() || !tally.Value.Settled || tally.Value.DecisionKey != decisionKey || len(tally.Value.Entries) != len(want) {
		p = append(p, fmt.Sprintf("tally present %t settled %t naming the decision %t with %d entries, want settled with %d", tally.Present(),
			tally.Value.Settled, tally.Value.DecisionKey == decisionKey, len(tally.Value.Entries), len(want)))
	}
	d := records.Decision.Value
	if d.Epoch != vcSealedEpoch || d.Action != edition2.V1DeployAction || d.Outcome != gateattest.OutcomeFailure ||
		d.GateAction != gateattest.ActionRejectRelease || d.FromStatus != gateattest.StatusPending || d.ToStatus != gateattest.StatusDeclined {
		p = append(p, fmt.Sprintf("decision epoch %d of %s: %s by %s from %s to %s", d.Epoch, d.Action, d.Outcome, d.GateAction, d.FromStatus, d.ToStatus))
	}
	if !vcRevisionIs(d.Revision, settle.Head) || settle.Result.Decision == nil || !d.DecidedAt.Equal(settle.Result.Decision.DecidedAt) || d.Receipt != receipt {
		p = append(p, fmt.Sprintf("decision at revision %s (want %d), decided at the result's instant %t, receipt %+v (want %+v)", d.Revision,
			settle.Head, settle.Result.Decision != nil && d.DecidedAt.Equal(settle.Result.Decision.DecidedAt), d.Receipt, receipt))
	}
	var approvals []string
	if len(d.Observations) != len(want) {
		p = append(p, fmt.Sprintf("the decision holds %d observations, want %d", len(d.Observations), len(want)))
	} else {
		for i, w := range want {
			o := d.Observations[i]
			key, err := gateattest.ObservationKey(gate, vcSealedEpoch, w.ActorKey, w.Statement)
			if err != nil {
				t.Fatalf("%s: observation key: %v", label, err)
			}
			if o.Key != key || o.Statement != w.Statement || o.ActorKey != w.ActorKey || o.Adverse != w.Adverse || o.Live != w.Live ||
				!slices.Equal(o.Leaves, []gateattest.Counted{{Leaf: w.Leaf, CountKey: w.ActorKey}}) {
				p = append(p, fmt.Sprintf("decision observation %d is %s by %s counting %v (adverse %t, live %t), want %+v", i, o.Statement,
					o.ActorKey, o.Leaves, o.Adverse, o.Live, w))
			}
		}
	}
	for _, w := range want {
		if w.Leaf == gateattest.LeafHumanApproval && w.Live {
			approvals = append(approvals, w.ActorKey)
		}
	}
	slices.Sort(approvals)
	leaves := []gateattest.LeafResult{
		{ID: gateattest.LeafHumanApproval, Min: 1, Count: len(approvals), Satisfied: len(approvals) >= 1, Keys: approvals},
		{ID: gateattest.LeafVerification, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
		{ID: gateattest.LeafVeto, Min: 1, Count: 1, Satisfied: true, Keys: []string{ciKey}},
	}
	if !slices.EqualFunc(d.Leaves, leaves, func(a, b gateattest.LeafResult) bool {
		return a.ID == b.ID && a.Min == b.Min && a.Count == b.Count && a.Satisfied == b.Satisfied && slices.Equal(a.Keys, b.Keys)
	}) {
		p = append(p, fmt.Sprintf("decision leaves %+v, want %+v", d.Leaves, leaves))
	}
	if len(d.Exclusions) != 1 || d.Exclusions[0].Duty != gateattest.DutySubjectAuthor || d.Exclusions[0].Key != gateattest.ExcludePerson ||
		!slices.Equal(d.Exclusions[0].Keys, []string{authorKey}) {
		p = append(p, fmt.Sprintf("decision exclusions %+v, want %s by %s with [%s]", d.Exclusions, gateattest.DutySubjectAuthor,
			gateattest.ExcludePerson, authorKey))
	}
	if len(records.Groups) != 1 || records.Groups[0].Value.ActorKey != ciKey || records.Groups[0].Value.Statement != gateattest.StatementCIFail {
		p = append(p, fmt.Sprintf("%d group claims, want CI's one %s claim of %s", len(records.Groups), gateattest.GroupCIResult, gateattest.StatementCIFail))
	}
	if records.Consumption.Present() {
		p = append(p, "a consumption record exists")
	}
	raw, err := json.Marshal(settle.Params)
	if err != nil {
		t.Fatalf("%s: encode the ci_fail params: %v", label, err)
	}
	hash, err := gateattest.RequestHash(raw)
	if err != nil {
		t.Fatalf("%s: request hash of the ci_fail params: %v", label, err)
	}
	obs, ok := records.Observation(ciKey, gateattest.StatementCIFail)
	switch {
	case !ok:
		p = append(p, "CI's ci_fail observation is not recorded")
	case !obs.Adverse || obs.Presence != nil || len(obs.Evidence) != 0 ||
		!slices.Equal(obs.Leaves, []gateattest.Counted{{Leaf: gateattest.LeafVeto, CountKey: ciKey}}):
		p = append(p, fmt.Sprintf("CI's ci_fail counts %v (adverse %t, presence %t, %d evidence), want only %s by %s", obs.Leaves, obs.Adverse,
			obs.Presence != nil, len(obs.Evidence), gateattest.LeafVeto, ciKey))
	case obs.Receipt != receipt || obs.RequestHash != hash || !obs.SubmittedAt.Equal(settle.Result.Observation.SubmittedAt):
		p = append(p, fmt.Sprintf("CI's ci_fail receipt %+v (want %+v), request hash match %t, submitted at the result's instant %t", obs.Receipt,
			receipt, obs.RequestHash == hash, obs.SubmittedAt.Equal(settle.Result.Observation.SubmittedAt)))
	default:
		p = append(p, vcVetoCIIdentity(fx, obs.Identity)...)
	}
	if len(p) != 0 {
		t.Fatalf("%s: vetoed epoch of gate %s: %s", label, rel.Gate, strings.Join(p, "; "))
	}
	return records
}

// vcVetoCIIdentity lists how an observation's identity differs from CI's
// registry binding: installation production, issuer build_issuer, CI's
// subject and node of type ci_verifier, CI's bare actor without a sponsor,
// and CI's issued credential (adapter-dependent: Caller.Identity of the
// caller the Principals adapter resolves, gateattest ports.go:147-162).
func vcVetoCIIdentity(fx *vcFullHost, id gateattest.Identity) []string {
	ci, node, credential := fx.Host.Principal(vcRoleCI), fx.Node(vcRoleCI), fx.CredentialRecord(vcRoleCI)
	var p []string
	if id.Installation != vcInstallation || id.Issuer != gateattest.IssuerBuild || id.PrincipalType != gateattest.PrincipalTypeCIVerifier {
		p = append(p, fmt.Sprintf("identity installation %q issuer %q type %q, want %s %s %s", id.Installation, id.Issuer, id.PrincipalType,
			vcInstallation, gateattest.IssuerBuild, gateattest.PrincipalTypeCIVerifier))
	}
	if id.Kind != ci.Kind || id.Actor.Kind != ci.Kind || id.Actor.ID != ci.ID || id.Sponsor != nil || id.SponsorPresent ||
		id.Principal.ID != node.ID || !id.Principal.Branch.IsZero() {
		p = append(p, fmt.Sprintf("identity actor %s:%s of node %s, want %s:%s of node %s without a sponsor", id.Actor.Kind, id.Actor.ID,
			id.Principal.ID, ci.Kind, ci.ID, node.ID))
	}
	if id.Subject != credential.Subject || id.CredentialID != credential.ID || id.CredentialGeneration != credential.Generation {
		p = append(p, fmt.Sprintf("identity credential %s generation %d of subject %q, want CI's issued credential %s generation %d of %q",
			id.CredentialID, id.CredentialGeneration, id.Subject, credential.ID, credential.Generation, credential.Subject))
	}
	return p
}

// vcVetoRequireEvent reads back the settling call's receipt (vcReceipt in
// CI's scope under the call's key) and requires a final receipt at the
// decision revision holding exactly the answered result bytes, and its
// changeset: CI's write at that revision under the call's key with one
// /status patch of the gate and one bead.updated event of the gate whose
// provenance is gate.attest, setBy {status: gate.attest} and cause root the
// call's key (gateattest RecordGateNode.Stage, node.go:185-202; the commit
// header, writer.go:1090-1099).
func vcVetoRequireEvent(t *testing.T, s session, fx *vcFullHost, label string, rel vcReleased, settle vcVetoSettle) {
	t.Helper()
	ci := fx.Host.Principal(vcRoleCI)
	receipt := vcReceipt(t, s, label, ci, gateattest.Method, settle.Key)
	if receipt == nil {
		t.Fatalf("%s: no receipt of the settling ci_fail", label)
	}
	var p []string
	if receipt.ResponsePending || !vcRevisionIs(receipt.Commit.Revision, settle.Head) || len(receipt.Commit.Results) != 1 ||
		!bytes.Equal(receipt.Commit.Results[0].Record, settle.X.Result) {
		p = append(p, fmt.Sprintf("receipt pending %t at revision %s with %d results; want final at %d holding the answered bytes",
			receipt.ResponsePending, receipt.Commit.Revision, len(receipt.Commit.Results), settle.Head))
	}
	cs := receipt.Changeset
	if !vcRevisionIs(cs.Revision, settle.Head) || cs.Principal.Kind != ci.Kind || cs.Principal.ID != ci.ID || cs.IdempotencyKey != settle.Key {
		p = append(p, fmt.Sprintf("changeset at revision %s by %s:%s (key match %t), want CI's at %d", cs.Revision, cs.Principal.Kind,
			cs.Principal.ID, cs.IdempotencyKey == settle.Key, settle.Head))
	}
	if len(cs.Changes) != 1 || cs.Changes[0].Ref.ID != rel.Gate || cs.Changes[0].Op != model.OpPatch ||
		!slices.Equal(cs.Changes[0].ChangedPaths, []string{"/status"}) {
		p = append(p, fmt.Sprintf("changeset changes %+v, want one /status patch of gate %s", cs.Changes, rel.Gate))
	}
	if len(cs.Events) != 1 {
		p = append(p, fmt.Sprintf("changeset events %d, want one %s", len(cs.Events), model.EventBeadUpdated))
	} else if ev := cs.Events[0]; ev.Type != model.EventBeadUpdated || ev.Resource.Kind != "bead" || ev.Resource.Ref.ID != rel.Gate ||
		ev.Provenance.Method != gateattest.Method || len(ev.Provenance.SetBy) != 1 || ev.Provenance.SetBy["status"] != gateattest.Method ||
		ev.Provenance.Cause.Root != settle.Key {
		p = append(p, fmt.Sprintf("event %s of %s %s by %s (setBy %v, cause root match %t), want %s of the gate by %s", ev.Type,
			ev.Resource.Kind, ev.Resource.Ref.ID, ev.Provenance.Method, ev.Provenance.SetBy, ev.Provenance.Cause.Root == settle.Key,
			model.EventBeadUpdated, gateattest.Method))
	}
	if len(p) != 0 {
		t.Fatalf("%s: settling receipt of gate %s: %s", label, rel.Gate, strings.Join(p, "; "))
	}
}

// vcVetoDeployRefused sends the author's node.transition deploy of rel's
// declined subject under a fresh key between two digests and requires the
// decision consumer's refusal of a declined decision (consume.go:313-314):
// precondition_failed {reason: obligation_unsatisfied, class:
// decision_failed} with its hint, not retryable, a zero write, no
// node.transition receipt in the author's scope, and still no consumption
// of the epoch's failed decision. It is adapter-dependent: the obligation
// hook plans with DecisionConsumer.Plan and passes its refusal through
// unchanged (the ordinary default hook refuses without a class).
func vcVetoDeployRefused(t *testing.T, s session, fx *vcFullHost, label string, rel vcReleased, sealed gatestate.Instance) {
	t.Helper()
	author := fx.Host.Credential(vcRoleAuthor)
	hint := vcVetoHint(t, gateattest.RefuseObligation(gateattest.ObligationDecisionFailed))
	meta := s.keyed(label)
	params := map[string]any{"id": map[string]any{"id": rel.Subject}, "action": edition2.V1DeployAction}
	var x v1host.Exchange
	s.zeroAround(t, label, func() {
		x = vcRetry(t, s, label, func(step string) v1host.Exchange {
			return s.call(step, author, service.NodeTransitionMethod, params, meta)
		})
		vcRefused(t, s, label, x, http.StatusOK, string(gateattest.CodePreconditionFailed),
			string(gateattest.ReasonObligationUnsatisfied), string(gateattest.ObligationDecisionFailed))
	})
	vcVetoRequireHint(t, label, x, hint)
	if got := vcReceipt(t, s, label+"/receipt", author.Principal, service.NodeTransitionMethod, meta.IdempotencyKey); got != nil {
		t.Fatalf("%s: the refused deploy left a receipt at revision %s", label, got.Commit.Revision)
	}
	records := vcGateRecords(t, s, label+"/records", sealed, vcSealedEpoch)
	if records.Consumption.Present() || !records.Decision.Present() || records.Decision.Value.Outcome != gateattest.OutcomeFailure {
		t.Fatalf("%s: consumption %t of a decision present %t with outcome %s; want the failed decision unconsumed", label,
			records.Consumption.Present(), records.Decision.Present(), records.Decision.Value.Outcome)
	}
}

// vcVetoHint is the hint of a typed gateattest refusal (gateattest.RefusalOf),
// the exact text the wire carries (wire MapError keeps a typed error's hint
// and details, internal/api/wire/error.go:72-82).
func vcVetoHint(t *testing.T, err error) string {
	t.Helper()
	refusal, ok := gateattest.RefusalOf(err)
	if !ok || refusal.Hint == "" {
		t.Fatalf("not a typed gateattest refusal with a hint: %v", err)
	}
	return refusal.Hint
}

// vcVetoRequireHint requires x's error hint to be exactly hint.
func vcVetoRequireHint(t *testing.T, label string, x v1host.Exchange, hint string) {
	t.Helper()
	if x.Error == nil || x.Error.Data.Hint != hint {
		got := ""
		if x.Error != nil {
			got = x.Error.Data.Hint
		}
		t.Fatalf("%s: %s refusal hint %q, want %q", label, x.Method, got, hint)
	}
}

// vcVetoEvidence is one vcVetoEvidenceFile line: the settled gate, the
// settling call's revision and the sealed decision's outcome, gate action,
// target status, leaf counts and counted observations.
func vcVetoEvidence(c *v1host.Cell, step string, rel vcReleased, settle vcVetoSettle, records vcGateRecordSet) map[string]any {
	d := records.Decision.Value
	observations := make([]vcVetoEntry, 0, len(d.Observations))
	for _, o := range d.Observations {
		leaf := ""
		if len(o.Leaves) == 1 {
			leaf = o.Leaves[0].Leaf
		}
		observations = append(observations, vcVetoEntry{Statement: o.Statement, ActorKey: o.ActorKey, Leaf: leaf, Adverse: o.Adverse, Live: o.Live})
	}
	return map[string]any{"cell": c.ID(), "step": step, "gate": rel.Gate, "subject": rel.Subject, "revision": settle.Head,
		"decisionKey": records.Decision.Key, "outcome": d.Outcome, "gateAction": d.GateAction, "toStatus": d.ToStatus,
		"leaves": d.Leaves, "observations": observations}
}

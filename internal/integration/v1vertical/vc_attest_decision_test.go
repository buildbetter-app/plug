package v1vertical_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// vcRunAttestDecision is cell V-ATTEST-decision (brief 80 item 1; clauses
// C07 and C08). It runs on the full Profile I host composed with the
// gate.attest extension and the decision-consuming obligation hook of the
// attest adapters (vcOptions.Attest), with the counting store
// (vcOptions.CountStore) reporting every store call of the host to the same
// trace as the owner's release fence:
//
//   - release: the author's guarded release create (artifact_digest set) is
//     one changeset holding the release and its generated review gate. The
//     subject's public image, read back from the store, holds exactly one
//     link: review_gate to the gate (vcRelease). The labelled readback
//     through the checkpoint plane shows one sealed gate (the subject index
//     binds deploy to it), epoch 1, the recomputed workload commitment and
//     the single creator duty, and no attestation record and no presence
//     ceremony;
//   - step-up: the reviewer's auth.stepUp.begin binds the exact gate.attest
//     approve request (the method, the gate, epoch 1, statement approve, the
//     sealed policy digest and workload commitment, the call's idempotency
//     key and its params digest), and auth.stepUp.complete confirms it with
//     the reviewer's enrolled virtual authenticator;
//   - approve: the reviewer's gate.attest approve with humanPresence is a
//     receipt-only no-op commit that records one observation (and the epoch
//     tally) and consumes the challenge, and the gate stays pending (the
//     result and the reviewer's public bead.get);
//   - watch-open: the reviewer opens the owner watch before ci_pass;
//   - ci-pass: CI's gate.attest ci_pass, with no presence, settles epoch 1:
//     one changeset at head+1, status accepted with a success decision that
//     authorizes the release, and the decision's bead.updated event of the
//     gate arrives as one watch.delta frame from the snapshot cursor. Both
//     attest responses and that frame are released through the owner fence
//     with no store write inside their release windows;
//   - decision: the decision record holds both observations, in submission
//     order, with their distinct counted keys; the tally is settled at epoch
//     1; the settling call's receipt holds the gate's status patch and its
//     one bead.updated event; the sealed instance is unchanged; and the
//     gate's public image is accepted;
//   - readback: the exact proof consumption (the challenge consumed by
//     gate.attest under its begin binding, the assurance in the
//     observation's presence receipt), both observations (identity, leaves,
//     receipt scope, request hash), the decision record (leaves, exclusion,
//     receipt) and both receipts, as labelled readback through the
//     checkpoint plane and the receipt scope;
//   - all-released: every RPC dispatch of the cell was released through the
//     owner fence.
//
// The expectations follow internal/core/gateattest (writer.go stage
// 956-1139, stageRecords 1148-1183, node.go Stage 127-201), the edition-2
// deploy_review policy (internal/core/ontology/edition2/testdata/
// v1_extension.json) and the owner watch (internal/server/owner/watch.go
// readPolicy 405-415, internal/server/events/audit.go 15-138). Where the
// attest adapters (internal/server/v1attestcompose, brief 70) decide a
// value, the assertion says "adapter", follows COMPOSITION.md section 6 and
// cites the adapter: the composer only reads at bind (compose.go New 78-137,
// Ports 177-215); the Policies port serves the edition-2 deploy_review
// under the sealed digest (policies.go:348-366); the Principals port maps
// the registry-resolved caller field by field (principals.go toCaller
// 194-233) and reports a contributor live while active and unexpired
// (174-190); the Presence port binds exactly what auth.stepUp.begin bound
// and maps the consumed challenge to the receipt (presence.go bindingFor
// 125-157, receiptOf 163-173); the Authority port permits the explicit
// attest tuples on the typed chain (authority.go:139-200); and the Fence
// port gates the commit on the owner fence and makes no store call
// (fence.go Begin 88-106).
func vcRunAttestDecision(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "release", "step-up", "approve", "watch-open", "ci-pass", "decision", "readback", "all-released", "evidence")
	var (
		fx                        *vcFullHost
		s                         session
		windows                   *vcDecisionWindows
		start                     uint64
		wireStart                 int
		rel                       vcReleased
		sealed                    gatestate.Instance
		proof                     vcProof
		consumed                  vcChallengeRead
		approveParams, ciParams   map[string]any
		approveKey, ciKey         string
		approved, decided         gateattest.AttestResult
		approveX, ciX             v1host.Exchange
		approveHead, decisionHead uint64
		stream                    v1host.WatchStream
		snapshot                  vcFrameDoc
		deltaSHA256               string
	)
	// actors are the counted actor keys of the reviewer, CI and the author
	// under self collapse (gateattest.ActorKey, evaluate.go:69-75).
	actors := func(t *testing.T) (reviewer, ci, author string) {
		t.Helper()
		return vcActorKey(t, fx.Host.Principal(vcRoleReviewer)), vcActorKey(t, fx.Host.Principal(vcRoleCI)),
			vcActorKey(t, fx.Host.Principal(vcRoleAuthor))
	}

	c.Step("open", func(t *testing.T) {
		fx, s = openVCFullHost(ctx, t, c, rec, e, vcOptions{Attest: true, CountStore: true})
		windows = &vcDecisionWindows{fx: fx, rec: rec, c: c}
		start, wireStart = fx.trace.Mark(), wireSeqNow(t, rec)
		d := s.digest(t, "open", "after")
		// The seeded V1 ontology source is the only changeset; the registry
		// install, the enrollments and the owner journal are keyless
		// checkpoint commits, and the attest composition writes nothing at
		// bind (adapter: compose.go New reads the store once, Ports reads
		// nothing).
		if d.Head != 1 || d.Receipts != 0 || d.Records != 1 {
			t.Fatalf("opened full host store: head %d receipts %d records %d; want 1, 0, 1 (the seeded V1 ontology source)", d.Head, d.Receipts, d.Records)
		}
		app := fx.App()
		if app.Profile() != v1compose.ProfileI || app.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest || !app.Fence().Serving() {
			t.Fatalf("full host: profile %q layer %s serving %t", app.Profile(), app.Layer().Layer.Digest, app.Fence().Serving())
		}
		c.Note("attest-decision-open", map[string]any{"head": d.Head, "changesets": d.Changesets, "records": d.Records, "receipts": d.Receipts,
			"profile": app.Profile(), "layerDigest": app.Layer().Layer.Digest, "attest": true, "countingStore": true})
	})

	c.Step("release", func(t *testing.T) {
		mark := fx.trace.Mark()
		// vcRelease: WriteDelta{Head: 1, Receipts: 1, Records: 2}, the result
		// links exactly the protected review_gate edge to the gate, exactly
		// two new checkpoint rows (the sealed instance and the subject index:
		// no presence or ceremony record), the author's final receipt, and
		// the reviewer's public bead.get of the gate pending.
		rel = vcRelease(t, s, fx, "release", 0xd1)
		windows.exchange(t, "release", mark, rel.X)
		requireReadOnly(t, "release/gate-get", windows.exchange(t, "release/gate-get", mark, rel.GateX))
		// One sealed gate at generation 1 whose payload names no presence,
		// ceremony or consumption member, bound by the subject index; action
		// deploy, policy deploy_review at the reviewed digest, epoch 1, the
		// recomputed workload commitment, the single creator duty
		// guarded_subject_author by the author, and the sealed statement
		// classes (pipeline/generated_gate.go, sealed at the release create).
		sealed = vcSealed(t, s, "release/sealed", rel.Gate)
		vcRequireSealed(t, fx, "release/sealed", sealed, rel)
		// Zero consumed ceremonies: the epoch has no tally, observation,
		// group claim, decision or consumption yet.
		none := vcGateRecords(t, s, "release/records", sealed, vcSealedEpoch)
		if none.Tally.Present() || len(none.Observations) != 0 || len(none.Groups) != 0 || none.Decision.Present() || none.Consumption.Present() {
			t.Fatalf("release: gate %s epoch %d already holds attestation records: tally %t, %d observations, %d groups, decision %t, consumption %t",
				rel.Gate, vcSealedEpoch, none.Tally.Present(), len(none.Observations), len(none.Groups), none.Decision.Present(), none.Consumption.Present())
		}
		c.Note("attest-decision-sealed", map[string]any{"subject": rel.Subject, "gate": rel.Gate, "edgeReadback": "attest-release-subject-readback",
			"epoch": sealed.Epoch, "policy": sealed.Policy, "policyDigest": sealed.PolicyDigest, "workloadCommitment": sealed.WorkloadCommitment,
			"duties": sealed.Duties, "creationRevision": sealed.CreationRevision})
	})

	c.Step("step-up", func(t *testing.T) {
		approveParams = vcAttestParams(rel.Gate, vcSealedEpoch, gateattest.StatementApprove)
		approveKey = vcAttestKey(s, "approve")
		mark := fx.trace.Mark()
		// The binding gate.attest builds for this exact request (writer.go
		// 464-479): method gate.attest, the params without humanPresence and
		// _meta, the call's idempotency key, and the gate context of the
		// sealed policy digest and workload commitment. vcStepUp requires the
		// begin's echo and the stored challenge to bind exactly that, then
		// confirms it with the reviewer's virtual authenticator.
		proof = vcStepUp(t, s, fx, "step-up", vcRoleReviewer, vcBindingFor(t, sealed, approveParams, approveKey))
		windows.exchange(t, "step-up/begin", mark, proof.BeginX)
		windows.exchange(t, "step-up/complete", mark, proof.CompleteX)
		paramsDigest, _ := vcRequestDigests(t, approveParams)
		bound, g := proof.Begun.Binding, proof.Begun.Binding.Gate
		if bound.Method != gateattest.Method || bound.IdempotencyKey != approveKey || bound.ParamsDigest != paramsDigest || bound.Scope != "" ||
			g == nil || g.Ref.ID != rel.Gate || g.Epoch != vcSealedEpoch || g.Statement != gateattest.StatementApprove ||
			g.PolicyDigest != vcDeployReviewDigest || g.WorkloadDigest != sealed.WorkloadCommitment {
			t.Fatalf("step-up: the begin binding %+v is not the exact gate.attest approve request on gate %s epoch %d", bound, rel.Gate, vcSealedEpoch)
		}
		c.Note("attest-decision-binding", map[string]any{"challengeKey": presence.ChallengeKey(proof.ChallengeID), "binding": bound,
			"bindingDigest": proof.Begun.BindingDigest, "confirmedAt": proof.Confirmed.ConfirmedAt, "assurance": proof.Confirmed.Assurance})
	})

	c.Step("approve", func(t *testing.T) {
		reviewer := fx.Host.Credential(vcRoleReviewer)
		reviewerActor, _, _ := actors(t)
		outer := s.digest(t, "approve", "outer-before")
		mark := fx.trace.Mark()
		// A pending observation: a receipt-only no-op commit (CommitNoop,
		// writer.go:1124) answered with status pending, no decision, the
		// unchanged head, the reviewer's observation key and presence true.
		approved, approveX = vcAttestWrite(t, s, "approve", reviewer, vcWithPresence(approveParams, proof.ChallengeID), approveKey, false)
		after := s.digest(t, "approve", "outer-after")
		approveHead = after.Head
		if approveHead != rel.Revision {
			t.Fatalf("approve: head %d, want the release revision %d (step-up and the pending observation commit no changeset)", approveHead, rel.Revision)
		}
		// stageRecords (writer.go:1148-1183) publishes the new observation and
		// the new epoch tally; the challenge is consumed in place.
		if added := vcRowsAdded(outer, after, vcCheckpointTable(after.Engine)); added != 2 {
			t.Fatalf("approve: %d new checkpoint rows, want 2 (the observation and the epoch tally)", added)
		}
		if !slices.Equal(approved.Observation.Leaves, []string{gateattest.LeafHumanApproval}) || !approved.Observation.Presence {
			t.Fatalf("approve: result observation leaves %v presence %t, want [%s] with presence", approved.Observation.Leaves,
				approved.Observation.Presence, gateattest.LeafHumanApproval)
		}
		// The response is released through the fence with no store write in
		// its window; the request's own write transaction is in its stream.
		if w := windows.exchange(t, "approve", mark, approveX); !slices.Contains(w.Request, vcStoreWriteOpen) {
			t.Fatalf("approve: the request stream %s shows no write transaction: %v", w.Stream, w.Request)
		}
		// One observation, and the challenge consumed by it.
		consumed = vcChallenge(t, s, "approve/challenge", proof.ChallengeID)
		records := vcGateRecords(t, s, "approve/records", sealed, vcSealedEpoch)
		obs, ok := records.Observation(reviewerActor, gateattest.StatementApprove)
		switch {
		case !ok || !records.Tally.Present() || records.Tally.Generation != 1 || len(records.Observations) != 1 ||
			records.Observations[0].Key != approved.Observation.Key || records.Tally.Value.Settled:
			t.Fatalf("approve: tally generation %d with %d observations, want exactly the reviewer's approve %s, unsettled",
				records.Tally.Generation, len(records.Observations), approved.Observation.Key)
		case len(records.Groups) != 0 || records.Decision.Present() || records.Consumption.Present():
			t.Fatalf("approve: %d group claims, decision %t, consumption %t after a pending approve", len(records.Groups),
				records.Decision.Present(), records.Consumption.Present())
		case !jsonEqual(t, obs.Leaves, []gateattest.Counted{{Leaf: gateattest.LeafHumanApproval, CountKey: reviewerActor}}) || obs.Adverse || obs.Arm != gateattest.ArmSelf:
			t.Fatalf("approve: observation leaves %+v adverse %t arm %q, want human_approval counted as %s", obs.Leaves, obs.Adverse, obs.Arm, reviewerActor)
		}
		vcRequireProofConsumed(t, "approve/proof", obs, consumed, proof)
		// The gate is still pending (and its record unchanged).
		vcDecisionGate(t, s, windows, "approve/gate", rel, gateattest.StatusPending, rel.Revision)
	})

	c.Step("watch-open", func(t *testing.T) {
		s.zeroAround(t, "watch-open", func() {
			stream, snapshot = vcDecisionWatch(ctx, t, windows, "watch-open", fx.Host.Credential(vcRoleReviewer))
		})
		c.Note("attest-decision-watch", map[string]any{"subscriptionId": snapshot.SubscriptionID, "cursor": snapshot.Cursor,
			"snapshotEvents": len(snapshot.Events)})
	})

	c.Step("ci-pass", func(t *testing.T) {
		defer func() { _ = stream.Close() }()
		ci := fx.Host.Credential(vcRoleCI)
		_, ciActor, _ := actors(t)
		ciParams = vcAttestParams(rel.Gate, vcSealedEpoch, gateattest.StatementCIPass)
		ciKey = vcAttestKey(s, "ci-pass")
		outer := s.digest(t, "ci-pass", "outer-before")
		mark := fx.trace.Mark()
		// A settling observation: one changeset at head+1 with one receipt and
		// no new live record (tx.Commit, writer.go:1114), its decision key and
		// revision, and the CI's observation key with presence false.
		decided, ciX = vcAttestWrite(t, s, "ci-pass", ci, ciParams, ciKey, true)
		after := s.digest(t, "ci-pass", "outer-after")
		decisionHead = after.Head
		if decisionHead != approveHead+1 {
			t.Fatalf("ci-pass: head %d, want %d", decisionHead, approveHead+1)
		}
		// stageRecords: the new observation, the CI's ci_result group claim
		// and the decision; the tally is updated in place.
		if added := vcRowsAdded(outer, after, vcCheckpointTable(after.Engine)); added != 3 {
			t.Fatalf("ci-pass: %d new checkpoint rows, want 3 (the observation, the group claim and the decision)", added)
		}
		// deploy_review: all_of(human_approval, verification) holds and veto
		// does not, so the outcome is success and on_success authorize_release
		// moves the gate pending -> accepted (evaluate.go:328-401).
		d := decided.Decision
		if decided.Status != gateattest.StatusAccepted || d == nil || d.Outcome != gateattest.OutcomeSuccess || d.Action != gateattest.ActionAuthorizeRelease ||
			!slices.Equal(decided.Observation.Leaves, []string{gateattest.LeafVerification}) || decided.Observation.Presence {
			t.Fatalf("ci-pass: status %s decision %+v leaves %v presence %t, want accepted by a success authorize_release with leaves [%s] and no presence",
				decided.Status, d, decided.Observation.Leaves, decided.Observation.Presence, gateattest.LeafVerification)
		}
		if w := windows.exchange(t, "ci-pass", mark, ciX); !slices.Contains(w.Request, vcStoreWriteOpen) {
			t.Fatalf("ci-pass: the request stream %s shows no write transaction: %v", w.Stream, w.Request)
		}
		// The decision's event as one watch.delta frame from the snapshot
		// cursor (watch/manager.go step 593-648 and enqueue 902-923;
		// watch/types.go WireEvents 205-238). Its durable event is the
		// changeset's descriptor (events/audit.go 15-138; gateattest
		// node.go:185-201) with the images the owner's read policy passes
		// through (owner/watch.go:405-415); a status patch has no relation
		// path to mask (core/events/relation_visibility.go:95-127).
		frame := vcNextFrame(ctx, t, stream, "ci-pass/delta")
		delta := vcDecisionParseDelta(t, frame)
		if delta.SubscriptionID != snapshot.SubscriptionID || delta.FromCursor != snapshot.Cursor || delta.ToCursor != delta.Cursor || len(delta.Events) != 1 {
			t.Fatalf("ci-pass: the frame after the decision is not one delta from the snapshot cursor: subscription match %t, from match %t, to match %t, %d events",
				delta.SubscriptionID == snapshot.SubscriptionID, delta.FromCursor == snapshot.Cursor, delta.ToCursor == delta.Cursor, len(delta.Events))
		}
		ev := delta.Events[0]
		ciPrincipal := ci.Principal
		if ev.Type != string(model.EventBeadUpdated) || ev.Resource != "bead/"+rel.Gate || !vcRevisionIs(ev.Revision, decisionHead) ||
			!slices.Equal(ev.Changed, []string{"/status"}) || !maps.Equal(ev.SetBy, map[string]string{"status": gateattest.Method}) ||
			ev.Principal.Kind != ciPrincipal.Kind || ev.Principal.ID != ciPrincipal.ID || ev.Cause.Root != ciKey || !vcRevisionIs(ev.Cause.Depth, 0) ||
			vcDecisionImageStatus(ev.Before) != gateattest.StatusPending || vcDecisionImageStatus(ev.After) != gateattest.StatusAccepted {
			t.Fatalf("ci-pass: delta event %s %s at %s changed %v setBy %v by %s:%s (cause root match %t), status %q -> %q; want bead.updated of gate %s at %d by %s pending -> accepted",
				ev.Type, ev.Resource, ev.Revision, ev.Changed, ev.SetBy, ev.Principal.Kind, ev.Principal.ID, ev.Cause.Root == ciKey,
				vcDecisionImageStatus(ev.Before), vcDecisionImageStatus(ev.After), rel.Gate, decisionHead, ciActor)
		}
		windows.frame(t, "ci-pass/delta", mark, frame)
		deltaSHA256 = vcSHA256(frame.Bytes)
		c.Note("attest-decision-delta", map[string]any{"subscriptionId": delta.SubscriptionID, "fromCursor": delta.FromCursor,
			"toCursor": delta.ToCursor, "type": ev.Type, "resource": ev.Resource, "revision": ev.Revision, "frameSHA256": deltaSHA256})
	})

	c.Step("decision", func(t *testing.T) {
		reviewerActor, ciActor, authorActor := actors(t)
		decisionKey, err := gateattest.DecisionKey(v1host.NodeRef(rel.Gate), vcSealedEpoch)
		if err != nil {
			t.Fatal(err)
		}
		records := vcGateRecords(t, s, "decision/records", sealed, vcSealedEpoch)
		tally, decision := records.Tally, records.Decision
		order := []string{approved.Observation.Key, decided.Observation.Key}
		var p []string
		// Epoch 1 decided: the tally holds both entries and names the sealed
		// decision (writer.go:1064), which is present at generation 1.
		if !tally.Present() || tally.Generation != 2 || !tally.Value.Settled || tally.Value.DecisionKey != decisionKey || len(tally.Value.Entries) != 2 {
			p = append(p, fmt.Sprintf("tally generation %d settled %t naming the decision %t with %d entries", tally.Generation,
				tally.Value.Settled, tally.Value.DecisionKey == decisionKey, len(tally.Value.Entries)))
		}
		if !decision.Present() || decision.Key != decisionKey || decision.Value.Epoch != vcSealedEpoch || decided.Decision.Key != decisionKey {
			p = append(p, fmt.Sprintf("decision present %t at epoch %d (key match %t)", decision.Present(), decision.Value.Epoch, decision.Key == decisionKey))
		}
		d := decision.Value
		if d.Outcome != gateattest.OutcomeSuccess || d.GateAction != gateattest.ActionAuthorizeRelease || d.FromStatus != gateattest.StatusPending ||
			d.ToStatus != gateattest.StatusAccepted || !vcRevisionIs(d.Revision, decisionHead) || d.Subject.ID != rel.Subject || d.Action != edition2.V1DeployAction {
			p = append(p, fmt.Sprintf("decision %s by %s %s -> %s at %s for %s %s", d.Outcome, d.GateAction, d.FromStatus, d.ToStatus, d.Revision, d.Subject.ID, d.Action))
		}
		// Both observations, in submission order, each live at settlement
		// (writer.go:1046-1056), with the leaf and counted key recorded at
		// submission: the reviewer's approve and CI's ci_pass.
		if len(records.Observations) != 2 || records.Observations[0].Key != order[0] || records.Observations[1].Key != order[1] {
			p = append(p, fmt.Sprintf("%d observations, want the approve %s then the ci_pass %s", len(records.Observations), order[0], order[1]))
		}
		if len(d.Observations) != 2 {
			p = append(p, fmt.Sprintf("the decision holds %d observations, want 2", len(d.Observations)))
		} else {
			for i, want := range []struct {
				key, actor, statement string
				leaves                []gateattest.Counted
			}{
				{order[0], reviewerActor, gateattest.StatementApprove, []gateattest.Counted{{Leaf: gateattest.LeafHumanApproval, CountKey: reviewerActor}}},
				{order[1], ciActor, gateattest.StatementCIPass, []gateattest.Counted{{Leaf: gateattest.LeafVerification, CountKey: ciActor}}},
			} {
				o := d.Observations[i]
				if o.Key != want.key || o.ActorKey != want.actor || o.Statement != want.statement || !o.Live || o.Adverse || !jsonEqual(t, o.Leaves, want.leaves) {
					p = append(p, fmt.Sprintf("decision observation %d: %s by %s (%s) live %t adverse %t leaves %+v, want %s by %s counting %+v", i, o.Key,
						o.ActorKey, o.Statement, o.Live, o.Adverse, o.Leaves, want.statement, want.actor, want.leaves))
				}
			}
		}
		// Their distinct counted keys: one per positive leaf, the author's
		// key excluded and never counted.
		approvals, verifications := records.CountedKeys(gateattest.LeafHumanApproval), records.CountedKeys(gateattest.LeafVerification)
		if !slices.Equal(approvals, []string{reviewerActor}) || !slices.Equal(verifications, []string{ciActor}) || reviewerActor == ciActor ||
			slices.Contains(approvals, authorActor) || slices.Contains(verifications, authorActor) {
			p = append(p, fmt.Sprintf("counted keys human_approval %v verification %v, want [%s] and [%s]", approvals, verifications, reviewerActor, ciActor))
		}
		for _, want := range []gateattest.LeafResult{
			{ID: gateattest.LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{reviewerActor}},
			{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{ciActor}},
			{ID: gateattest.LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
		} {
			if got, ok := records.DecisionLeaf(want.ID); !ok || !jsonEqual(t, got, want) {
				p = append(p, fmt.Sprintf("decision leaf %s is %+v, want %+v", want.ID, got, want))
			}
		}
		// The CI's exclusive-group claim names its ci_pass observation.
		if len(records.Groups) != 1 || records.Groups[0].Value.ActorKey != ciActor || records.Groups[0].Value.Group != gateattest.GroupCIResult ||
			records.Groups[0].Value.Statement != gateattest.StatementCIPass || records.Groups[0].Value.ObservationKey != order[1] {
			p = append(p, fmt.Sprintf("%d group claims, want CI's %s claim of its ci_pass", len(records.Groups), gateattest.GroupCIResult))
		}
		if records.Consumption.Present() {
			p = append(p, "the decision is already consumed")
		}
		if len(p) != 0 {
			t.Fatalf("decision: gate %s epoch %d: %s", rel.Gate, vcSealedEpoch, strings.Join(p, "; "))
		}
		// The sealed instance and the subject index are unchanged: epoch 1
		// was decided on the instance sealed at the release create.
		if again := vcSealed(t, s, "decision/sealed", rel.Gate); !jsonEqual(t, again, sealed) {
			t.Fatalf("decision: the sealed instance of gate %s changed", rel.Gate)
		}
		vcDecisionEvent(t, s, "decision/receipt", fx.Host.Credential(vcRoleCI), ciKey, ciX, rel, decisionHead)
		// The gate's public image is accepted at the decision revision.
		vcDecisionGate(t, s, windows, "decision/gate", rel, gateattest.StatusAccepted, decisionHead)
		c.Note("attest-decision-decided", map[string]any{"decisionKey": decisionKey, "revision": d.Revision, "observations": order,
			"humanApproval": approvals, "verification": verifications})
	})

	c.Step("readback", func(t *testing.T) {
		reviewer := fx.Host.Credential(vcRoleReviewer)
		reviewerActor, ciActor, authorActor := actors(t)
		records := vcGateRecords(t, s, "readback/records", sealed, vcSealedEpoch)
		approveObs, ok := records.Observation(reviewerActor, gateattest.StatementApprove)
		ciObs, ciOK := records.Observation(ciActor, gateattest.StatementCIPass)
		if !ok || !ciOK || !records.Decision.Present() {
			t.Fatalf("readback: approve observation %t, ci_pass observation %t, decision %t", ok, ciOK, records.Decision.Present())
		}
		// The exact proof consumption: the challenge at generation 3,
		// consumed by gate.attest under its begin binding digest, unchanged
		// since the approve consumed it, and the assurance in the
		// observation's presence receipt (adapter: presence.go receiptOf
		// 163-173 maps the consumption field by field).
		ch := vcChallenge(t, s, "readback/challenge", proof.ChallengeID)
		if !jsonEqual(t, ch, consumed) || ch.Challenge.State != presence.StateConsumed {
			t.Fatalf("readback: challenge at generation %d in state %s, want the record the approve consumed", ch.Generation, ch.Challenge.State)
		}
		vcRequireProofConsumed(t, "readback/proof", approveObs, ch, proof)
		r := approveObs.Presence
		if r.Verifier != vcVerifierWebAuthn || !r.UserVerified || r.ChallengeKey != presence.ChallengeKey(proof.ChallengeID) ||
			r.BindingDigest != proof.Begun.BindingDigest || !r.ConfirmedAt.Equal(proof.Confirmed.ConfirmedAt) {
			t.Fatalf("readback: presence receipt %+v is not the reviewer's confirmed WebAuthn assurance", *r)
		}
		// The observations: identity (adapter: principals.go toCaller maps the
		// registry-resolved caller), leaves, receipt scope and request hash.
		vcDecisionIdentity(t, fx, "readback/approve", approveObs.Identity, vcRoleReviewer, gateattest.IssuerPeople, gateattest.PrincipalTypeHuman)
		vcDecisionIdentity(t, fx, "readback/ci-pass", ciObs.Identity, vcRoleCI, gateattest.IssuerBuild, gateattest.PrincipalTypeCIVerifier)
		raw, err := json.Marshal(ciParams)
		if err != nil {
			t.Fatal(err)
		}
		ciHash, err := gateattest.RequestHash(raw)
		if err != nil {
			t.Fatal(err)
		}
		var p []string
		if ciObs.Presence != nil || ciObs.Adverse || ciObs.Arm != gateattest.ArmSelf ||
			!jsonEqual(t, ciObs.Leaves, []gateattest.Counted{{Leaf: gateattest.LeafVerification, CountKey: ciActor}}) {
			p = append(p, fmt.Sprintf("ci_pass observation leaves %+v adverse %t presence %t", ciObs.Leaves, ciObs.Adverse, ciObs.Presence != nil))
		}
		if ciObs.Receipt != (gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: ciActor, IdempotencyKey: ciKey}) || ciObs.RequestHash != ciHash {
			p = append(p, fmt.Sprintf("ci_pass observation receipt %+v, request hash match %t", ciObs.Receipt, ciObs.RequestHash == ciHash))
		}
		if approveObs.Receipt != (gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: reviewerActor, IdempotencyKey: approveKey}) {
			p = append(p, fmt.Sprintf("approve observation receipt %+v", approveObs.Receipt))
		}
		if !approveObs.SubmittedAt.Equal(approved.Observation.SubmittedAt) || !ciObs.SubmittedAt.Equal(decided.Observation.SubmittedAt) {
			p = append(p, "an observation's submittedAt is not its result's")
		}
		// The decision record: the exclusion of the creator duty with the
		// author's key, the settling call's receipt, the decision instant
		// (the settling observation's), and the tally entries' identities.
		d := records.Decision.Value
		exclusion := []gateattest.DecisionExclusion{{Duty: gateattest.DutySubjectAuthor, Key: gateattest.ExcludePerson, Keys: []string{authorActor}}}
		if !jsonEqual(t, d.Exclusions, exclusion) {
			p = append(p, fmt.Sprintf("decision exclusions %+v, want %+v", d.Exclusions, exclusion))
		}
		if d.Receipt != ciObs.Receipt || !d.DecidedAt.Equal(decided.Decision.DecidedAt) || !d.DecidedAt.Equal(ciObs.SubmittedAt) {
			p = append(p, fmt.Sprintf("decision receipt %+v decided at %s, want the ci_pass receipt at %s", d.Receipt, d.DecidedAt, ciObs.SubmittedAt))
		}
		if len(d.Observations) != 2 || !jsonEqual(t, d.Observations[0].Identity, approveObs.Identity) || !jsonEqual(t, d.Observations[1].Identity, ciObs.Identity) {
			p = append(p, "the decision's observation identities are not the observations'")
		}
		if len(p) != 0 {
			t.Fatalf("readback: %s", strings.Join(p, "; "))
		}
		// The approve's receipt: final, at the unchanged head, holding the
		// exact result bytes (the dispatcher writes the handler's raw result,
		// rpc/server.go 569-583) under the observation's request hash, and no
		// changeset: a no-op receipt carries none (sqlite metadata.go
		// CommitNoop 123-176; postgres encoding.go encodeReceipt 132-138).
		receipt := vcReceipt(t, s, "readback/approve-receipt", reviewer.Principal, gateattest.Method, approveKey)
		if receipt == nil || receipt.ResponsePending || !vcRevisionIs(receipt.Commit.Revision, approveHead) || len(receipt.Commit.Results) != 1 ||
			!bytes.Equal(receipt.Commit.Results[0].Record, approveX.Result) || receipt.RequestHash != approveObs.RequestHash {
			t.Fatalf("readback: the approve's receipt is not a final receipt of the result bytes at head %d", approveHead)
		}
		if receipt.Changeset.Kind != "" || len(receipt.Changeset.Changes) != 0 || len(receipt.Changeset.Events) != 0 {
			t.Fatalf("readback: the approve's no-op receipt carries a %q changeset with %d changes and %d events", receipt.Changeset.Kind,
				len(receipt.Changeset.Changes), len(receipt.Changeset.Events))
		}
		c.Note("attest-decision-readback", map[string]any{"challengeKey": ch.Key, "challengeGeneration": ch.Generation,
			"consumedAt": ch.Challenge.Consumption.ConsumedAt, "presenceReceipt": approveObs.Presence,
			"observations": []string{approved.Observation.Key, decided.Observation.Key}, "decisionKey": records.Decision.Key})
	})

	c.Step("all-released", func(t *testing.T) {
		n := fx.allReleased(t, rec, c, "all-released", start, wireStart)
		c.Note("attest-decision-fence", map[string]any{"dispatches": n, "windows": windows.n, "stats": fx.App().Fence().Stats()})
	})

	c.Step("evidence", func(t *testing.T) {
		if got := checkReplayEvidence(t, rec, c.ID()); got != 0 {
			t.Fatalf("wire.jsonl holds %d replays for %s, want none", got, c.ID())
		}
		recorded := 0
		for _, l := range readJSONL[map[string]json.RawMessage](t, rec, vcTraceWindowsFile) {
			var cell string
			if json.Unmarshal(l["cell"], &cell) == nil && cell == c.ID() {
				recorded++
			}
		}
		if recorded != windows.n {
			t.Fatalf("%d trace windows recorded for %s, want the %d the cell released", recorded, c.ID(), windows.n)
		}
		found := false
		for _, l := range readJSONL[vcDecisionWatchLine](t, rec, v1host.WatchFile) {
			found = found || (l.Cell == c.ID() && l.FrameSHA256 == deltaSHA256)
		}
		if !found {
			t.Fatalf("watch.jsonl holds no frame of %s with the delta's SHA-256 %s", c.ID(), deltaSHA256)
		}
	})
}

// vcDecisionWindows releases exchanges and watch frames through the owner
// fence checks (vcFullHost.releasedExchange and releasedFrame) and counts the
// trace windows they record, so the evidence step can require exactly that
// many.
type vcDecisionWindows struct {
	fx  *vcFullHost
	rec *v1host.Recorder
	c   *v1host.Cell
	n   int
}

func (w *vcDecisionWindows) exchange(t *testing.T, step string, mark uint64, x v1host.Exchange) vcWindow {
	t.Helper()
	w.n++
	return w.fx.releasedExchange(t, w.rec, w.c, step, mark, x)
}

func (w *vcDecisionWindows) frame(t *testing.T, step string, mark uint64, frame v1host.WatchFrame) vcWindow {
	t.Helper()
	w.n++
	return w.fx.releasedFrame(t, w.rec, w.c, step, mark, frame)
}

// vcDecisionGate is the reviewer's public bead.get of rel's review gate as a
// zero write (a transient unavailability is resent by the host client under the v1host rules), released
// through the owner fence with a read-only request stream. It requires the
// public image: the gate's ID, type review, the wanted workflow status (the
// stored fields.status, service/graph.go beadValue 584-607), the
// host-derived title, v1-project and the record revision.
func vcDecisionGate(t *testing.T, s session, windows *vcDecisionWindows, label string, rel vcReleased, status string, revision uint64) {
	t.Helper()
	reviewer := windows.fx.Host.Credential(vcRoleReviewer)
	var x v1host.Exchange
	s.zeroAround(t, label, func() {
		mark := windows.fx.trace.Mark()
		x = vcSend(t, s, label, func(step string) v1host.Exchange {
			return s.call(step, reviewer, "bead.get", map[string]any{"id": map[string]any{"id": rel.Gate}}, s.project())
		})
		v1host.RequireOK(t, x)
		requireReadOnly(t, label, windows.exchange(t, label, mark, x))
	})
	var got beadGetResult
	decodeResult(t, x, &got)
	b := got.Bead
	if b.ID != rel.Gate || b.Type != edition2.V1ReviewType || b.Status != status || b.Project != vcProject ||
		b.Fields["title"] != vcGateTitle(rel.Subject) || b.Revision != revision {
		t.Fatalf("%s: public gate id match %t type %q status %q project %q title %v revision %d; want %s at revision %d", label,
			b.ID == rel.Gate, b.Type, b.Status, b.Project, b.Fields["title"], b.Revision, status, revision)
	}
	s.c.Note("attest-decision-gate", map[string]any{"step": label, "gate": b.ID, "status": b.Status, "revision": b.Revision,
		"responseSHA256": vcSHA256(x.Response)})
}

// vcDecisionWatch opens the owner watch as cred with an empty filter and
// returns the stream at its snapshot frame. A terminal watch.reset (on a
// store whose log starts with the ontology source, the first frame resets
// with ontology_changed) closes that stream and subscribes again from its
// snapshot cursor, at most four times. Every frame read is released through
// the owner fence.
func vcDecisionWatch(ctx context.Context, t *testing.T, windows *vcDecisionWindows, label string, cred *v1host.Credential) (v1host.WatchStream, vcFrameDoc) {
	t.Helper()
	from := ""
	for attempt := 1; attempt <= 4; attempt++ {
		params := map[string]any{"filter": map[string]any{}}
		if from != "" {
			params["from"] = from
		}
		step := fmt.Sprintf("%s-%d", label, attempt)
		mark := windows.fx.trace.Mark()
		st, err := windows.fx.Host.OpenWatch(ctx, step, cred, params)
		if err != nil {
			t.Fatalf("%s: open the owner watch: %v", step, err)
		}
		frame := vcNextFrame(ctx, t, st, step)
		doc := vcParseFrame(t, frame)
		windows.frame(t, step, mark, frame)
		reset, cursor := doc.reset()
		if !reset {
			return st, doc
		}
		_ = st.Close()
		if cursor == "" {
			t.Fatalf("%s: a terminal watch.reset without a snapshot cursor: %s", step, frame.Bytes)
		}
		from = cursor
	}
	t.Fatalf("%s: the owner watch kept resetting", label)
	return nil, vcFrameDoc{}
}

// vcDecisionWatchEvent is one durable event of a watch.delta frame: the
// model.DurableEvent members the cell asserts (its position revision, type,
// resource, changed paths, images, principal, status owner and cause).
type vcDecisionWatchEvent struct {
	Type      string             `json:"type"`
	Resource  string             `json:"resource"`
	Revision  model.Revision     `json:"revision"`
	Changed   []string           `json:"changed"`
	Before    map[string]any     `json:"before"`
	After     map[string]any     `json:"after"`
	Principal model.PrincipalRef `json:"principal"`
	SetBy     map[string]string  `json:"setBy"`
	Cause     model.EventCause   `json:"cause"`
}

// vcDecisionDelta is one watch frame holding exactly one watch.delta control
// event: the frame's subscription and cursor, the delta's from and to
// cursors, and its durable events.
type vcDecisionDelta struct {
	SubscriptionID string
	Cursor         string
	FromCursor     string
	ToCursor       string
	Events         []vcDecisionWatchEvent
}

// vcDecisionParseDelta decodes the exact frame bytes as one watch.delta
// (watch/types.go Frame.WireEvents and MarshalJSON, 205-254).
func vcDecisionParseDelta(t *testing.T, frame v1host.WatchFrame) vcDecisionDelta {
	t.Helper()
	var doc struct {
		SubscriptionID string `json:"subscriptionId"`
		Cursor         string `json:"cursor"`
		Events         []struct {
			Category string `json:"category"`
			Type     string `json:"type"`
			Details  struct {
				SubscriptionID string                 `json:"subscriptionId"`
				FromCursor     string                 `json:"fromCursor"`
				ToCursor       string                 `json:"toCursor"`
				Events         []vcDecisionWatchEvent `json:"events"`
			} `json:"details"`
		} `json:"events"`
	}
	if err := json.Unmarshal(frame.Bytes, &doc); err != nil {
		t.Fatalf("undecodable watch frame %d: %v", frame.Seq, err)
	}
	if len(doc.Events) != 1 || doc.Events[0].Category != string(model.EventControl) || doc.Events[0].Type != string(model.EventWatchDelta) {
		t.Fatalf("watch frame %d is not exactly one %s control event: %s", frame.Seq, model.EventWatchDelta, frame.Bytes)
	}
	details := doc.Events[0].Details
	if details.SubscriptionID != doc.SubscriptionID {
		t.Fatalf("watch frame %d: the delta names another subscription", frame.Seq)
	}
	return vcDecisionDelta{SubscriptionID: doc.SubscriptionID, Cursor: doc.Cursor, FromCursor: details.FromCursor,
		ToCursor: details.ToCursor, Events: details.Events}
}

// vcDecisionImageStatus is the stored status of a bead image, "" when
// absent. A gate RecordGateNode settles is a legacy unnamed document with no
// top-level status, whose status lives in fields.status (gateattest node.go
// nodeStatus and unsupportedShape, 317-339).
func vcDecisionImageStatus(image map[string]any) string {
	fields, _ := image["fields"].(map[string]any)
	status, _ := fields["status"].(string)
	return status
}

// vcDecisionEvent is the labelled readback of the settling call's receipt
// (vcReceipt) by cred under key: final, at the decision revision, holding
// the exact result bytes of x; its changeset by cred's principal at that
// revision patches only the gate's /status from its creation revision and
// carries exactly one bead.updated event of the gate whose provenance names
// gate.attest as the status owner and the call's idempotency key as its
// cause root (gateattest node.go Stage 185-201, writer.go 1090-1098).
func vcDecisionEvent(t *testing.T, s session, label string, cred *v1host.Credential, key string, x v1host.Exchange, rel vcReleased, revision uint64) {
	t.Helper()
	receipt := vcReceipt(t, s, label, cred.Principal, gateattest.Method, key)
	if receipt == nil || receipt.ResponsePending || !vcRevisionIs(receipt.Commit.Revision, revision) || len(receipt.Commit.Results) != 1 ||
		!bytes.Equal(receipt.Commit.Results[0].Record, x.Result) {
		t.Fatalf("%s: the settling call's receipt is not a final receipt of the result bytes at revision %d", label, revision)
	}
	set := receipt.Changeset
	var p []string
	if set.Kind != model.ChangesetWrite || !vcRevisionIs(set.Revision, revision) || set.Principal.Kind != cred.Principal.Kind || set.Principal.ID != cred.Principal.ID {
		p = append(p, fmt.Sprintf("changeset %s at %s by %s:%s", set.Kind, set.Revision, set.Principal.Kind, set.Principal.ID))
	}
	if len(set.Changes) != 1 || set.Changes[0].Ref.ID != rel.Gate || set.Changes[0].Op != model.OpPatch ||
		!slices.Equal(set.Changes[0].ChangedPaths, []string{"/status"}) || !vcRevisionIs(set.Changes[0].FromRevision, rel.Revision) {
		p = append(p, fmt.Sprintf("changes %+v, want the gate's /status patch from revision %d", set.Changes, rel.Revision))
	}
	if len(set.Events) != 1 {
		p = append(p, fmt.Sprintf("%d events, want one", len(set.Events)))
	} else {
		ev := set.Events[0]
		pv := ev.Provenance
		if ev.Type != model.EventBeadUpdated || ev.Resource.Kind != "bead" || ev.Resource.Ref.ID != rel.Gate || pv.Method != gateattest.Method ||
			!maps.Equal(pv.SetBy, map[string]string{"status": gateattest.Method}) || pv.Cause.Root != key || !vcRevisionIs(pv.Cause.Depth, 0) {
			p = append(p, fmt.Sprintf("event %s of %s %s by %s setBy %v (cause root match %t)", ev.Type, ev.Resource.Kind, ev.Resource.Ref.ID,
				pv.Method, pv.SetBy, pv.Cause.Root == key))
		}
	}
	if len(p) != 0 {
		t.Fatalf("%s: the decision's changeset: %s", label, strings.Join(p, "; "))
	}
}

// vcDecisionIdentity requires the persisted identity of role's observation
// (gateattest.Caller.Identity, ports.go:147-162): the production
// installation, the role's issuer and node type, the bare host-bound actor
// of the role's kind with no sponsor, the role's registry node, and the
// role's current issued credential (issuer subject, ID and generation) with
// positive binding, issuer and node generations. The values come from the
// Principals adapter's mapping of the registry-resolved caller
// (v1attestcompose principals.go Resolve 71-89 and toCaller 194-233;
// principal/resolve.go Evaluate 31-80).
func vcDecisionIdentity(t *testing.T, fx *vcFullHost, label string, id gateattest.Identity, role, issuer, principalType string) {
	t.Helper()
	actor, node, record := fx.Host.Principal(role), fx.Node(role), fx.CredentialRecord(role)
	var p []string
	if id.Installation != vcInstallation || id.Issuer != issuer || id.PrincipalType != principalType {
		p = append(p, fmt.Sprintf("installation %q issuer %q principal type %q", id.Installation, id.Issuer, id.PrincipalType))
	}
	if id.Actor.Kind != actor.Kind || id.Actor.ID != actor.ID || id.Kind != actor.Kind || id.Sponsor != nil || id.SponsorPresent {
		p = append(p, fmt.Sprintf("actor %s:%s of kind %q with a sponsor %t", id.Actor.Kind, id.Actor.ID, id.Kind, id.Sponsor != nil || id.SponsorPresent))
	}
	if id.Principal.ID != node.ID || !id.Principal.Branch.IsZero() {
		p = append(p, fmt.Sprintf("registry node %s, want %s", id.Principal.ID, node.ID))
	}
	if id.Subject != record.Subject || id.CredentialID != record.ID || id.CredentialGeneration != record.Generation {
		p = append(p, fmt.Sprintf("credential %s generation %d (subject match %t), want %s generation %d", id.CredentialID, id.CredentialGeneration,
			id.Subject == record.Subject, record.ID, record.Generation))
	}
	if id.BindingGeneration == 0 || id.IssuerGeneration == 0 || id.NodeGeneration == 0 {
		p = append(p, "a binding, issuer or node generation is zero")
	}
	if len(p) != 0 {
		t.Fatalf("%s: the observation identity of %s: %s", label, role, strings.Join(p, "; "))
	}
}

// vcDecisionWatchLine is the part of a watch.jsonl line the evidence step
// reads: the cell and the SHA-256 of the original frame bytes.
type vcDecisionWatchLine struct {
	Cell        string `json:"cell"`
	FrameSHA256 string `json:"frame_sha256"`
}

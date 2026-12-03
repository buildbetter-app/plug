package v1vertical_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// vcRunAttestDeploy is cell V-ATTEST-deploy (brief 80 item 4). On the full
// Profile I host with the gate.attest route and the decision-consuming
// obligation hook composed (vcOptions.Attest), the author, who holds the
// only release/deploy transition permit (authzrpc.V1OrdinaryPermits),
// dispatches node.transition deploy on its guarded release:
//
//   - before any decision (right after the create, and again while the gate
//     holds only the reviewer's pending approval) the deploy is refused
//     precondition_failed with details exactly {reason:
//     obligation_unsatisfied, class: decision_missing} and the decision
//     consumer's hint, a zero write and no receipt: the consumer finds the
//     subject's sealed gate but no decision record (gateattest
//     DecisionConsumer.Plan and verify, consume.go:186-245 and :304-306).
//     The refusing default gatestate.RefuseObligations gives no class and
//     another hint (obligation.go:121-140), so this proves the real hook is
//     bound;
//   - the cell then reaches the V-ATTEST-decision decision itself: the
//     reviewer's step-up bound to the exact approve request, the approve
//     with humanPresence (a pending observation that consumes the proof),
//     and CI's ci_pass, which settles the epoch accepted with a sealed
//     successful decision that counts both observations;
//   - the deploy then succeeds once: one pipeline commit (head +1, one
//     changeset, one receipt, no new live record) moving the release from
//     the shipment workflow's initial status to the deploy target (staged to
//     shipped), with exactly one checkpoint-plane change, the consumption
//     record at generation 1 staged inside the same transaction
//     (pipeline stageTypedEffects and consumeObligation,
//     generated_gate.go:359-387 and typed_obligation.go:84-90; gateattest
//     DecisionConsumer.Consume, consume.go:331-381). The gate records
//     (vcGateRecords) show that consumption naming this epoch's unchanged
//     decision; the release's public image is shipped and the gate stays
//     accepted at its decision revision;
//   - a second deploy with a new key is refused by typed dispatch before the
//     hook is consulted (edition2.Catalog.Dispatch, dispatch.go:49-51; the
//     service's typed mapping, edition2_runtime.go:157-158 and
//     service/ontology.go:159-171): precondition_failed with details exactly
//     {reason: equal_transition, violations: [the dispatch violation]}, no
//     class, no hint, a zero write and no receipt. The consumed class is not
//     reachable on the wire (attest.md trap 7);
//   - the first deploy's exact request bytes replay with _meta.replayed and
//     a zero write: the pipeline replays the receipt before any typed effect
//     (apply.go:218-221 against :307-309);
//   - every deploy response is released through the owner fence with no store
//     write inside its release window (refusals and the replay make no store
//     write at all), and every dispatch of the cell is released.
//
// The expected refusals are derived from the real constructors and the
// installed layer (vcDeployObligation, vcDeployEqualTransition), never
// spelled as literals.
//
// Adapter dependence: the obligation hook, the gate.attest writer's ports
// and so this whole cell need the attest adapters
// (internal/server/v1attestcompose, brief 70), which have not merged; the
// runner marks the cell NOT_RUN until vcAttestComposer is set. The
// expectations that depend on how those adapters are written are: the
// consumer's decision_missing refusal (class and hint) passing through the
// hook unchanged (COMPOSITION.md section 6: back both hook phases with the
// attest decision consumer); the consumption record's method node.transition
// and actor, the deploying author without caveats (the hook's DecisionUse,
// attest.md sections 3.2 and 5.2); its instant inside the deploy call (the
// consumer's clock, v1compose.AttestParts.Now, nil meaning time.Now with
// vcOptions.HostClock off); and the exact checkpoint delta, which assumes the
// Instances, Principals and Storage adapters only guard (ExpectCheckpoint)
// inside the deploy's transaction and stage nothing but the consumption.
func vcRunAttestDeploy(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "release", "deploy-unattested", "approve", "deploy-pending", "ci-pass", "decision", "deploy",
		"deploy-readback", "deploy-again", "deploy-replay", "all-released", "evidence")
	var (
		fx               *vcFullHost
		s                session
		start            uint64
		wireStart        int
		windows          int
		staged, shipped  string
		rel              vcReleased
		sealed           gatestate.Instance
		settled          gateattest.ResultDecision
		decided          vcStored[gateattest.Decision]
		tally            vcStored[gateattest.Tally]
		deployX          v1host.Exchange
		deployKey        string
		deployed         uint64
		image            pipeline.Document
		earliest, latest time.Time
	)

	c.Step("open", func(t *testing.T) {
		fx, s = openVCFullHost(ctx, t, c, rec, e, vcOptions{Attest: true, CountStore: true})
		start, wireStart = fx.trace.Mark(), wireSeqNow(t, rec)
		d := s.digest(t, "open", "after")
		if d.Head != 1 || d.Receipts != 0 || d.Records != 1 {
			t.Fatalf("opened full host store: head %d receipts %d records %d; want 1, 0, 1 (the seeded V1 ontology source)", d.Head, d.Receipts, d.Records)
		}
		app := fx.App()
		if app.Profile() != v1compose.ProfileI || app.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest || !app.Fence().Serving() {
			t.Fatalf("full host: profile %q layer %s serving %t", app.Profile(), app.Layer().Layer.Digest, app.Fence().Serving())
		}
		// The installed layer's deploy: one source status (the shipment
		// workflow's initial status), no guard, the deploy_review obligation
		// through the review_gate relation, and a default target the layer's
		// own dispatch selects from the initial status.
		layer := app.Layer().Layer
		workflow, hasWorkflow := layer.Workflow(edition2.V1ReleaseType)
		action, hasAction := layer.Action(edition2.V1ReleaseType, edition2.V1DeployAction)
		if !hasWorkflow || !hasAction || action.Obligation == nil || action.Obligation.Policy != vcDeployReviewPolicy ||
			action.Obligation.Gate.Self || action.Obligation.Gate.Relation != edition2.V1ReviewRelation || len(action.Guards) != 0 ||
			!slices.Equal(action.From, []string{workflow.Initial}) {
			t.Fatalf("the installed layer's %s/%s action is not the obligated single-source deploy: %+v", edition2.V1ReleaseType, edition2.V1DeployAction, action)
		}
		_, target, err := layer.Dispatch(edition2.V1ReleaseType, edition2.V1DeployAction, edition2.Row{Status: workflow.Initial})
		if err != nil || target != action.Default || target == workflow.Initial {
			t.Fatalf("the layer's dispatch of %s from %q: target %q (%v), want its default %q", edition2.V1DeployAction, workflow.Initial, target, err, action.Default)
		}
		staged, shipped = workflow.Initial, target
		// The author holds the only release/deploy transition permit.
		author := fx.Host.Principal(vcRoleAuthor)
		var holders []string
		for _, tuple := range vcPermits(v1host.NodeRef(vcProject)) {
			if tuple.Action == authz.Transition && tuple.Type == edition2.V1ReleaseType && tuple.TransitionAction == edition2.V1DeployAction {
				holders = append(holders, tuple.Principal.Kind+":"+tuple.Principal.ID)
			}
		}
		if !slices.Equal(holders, []string{author.Kind + ":" + author.ID}) {
			t.Fatalf("release/deploy transition permits held by %v, want only the author %s:%s", holders, author.Kind, author.ID)
		}
		c.Note("v-attest-deploy-open", map[string]any{"head": d.Head, "records": d.Records, "receipts": d.Receipts, "profile": app.Profile(),
			"layerDigest": layer.Digest, "from": staged, "to": shipped, "obligation": action.Obligation, "deployPermit": holders})
	})

	c.Step("release", func(t *testing.T) {
		rel = vcRelease(t, s, fx, "release", 0xd5)
		sealed = vcSealed(t, s, "release/sealed", rel.Gate)
		vcRequireSealed(t, fx, "release/sealed", sealed, rel)
		records := vcGateRecords(t, s, "release/records", sealed, vcSealedEpoch)
		if records.Tally.Present() || len(records.Observations) != 0 || records.Decision.Present() || records.Consumption.Present() {
			t.Fatalf("release: the fresh gate %s holds a tally at generation %d, %d observations, a decision at generation %d and a consumption at generation %d; want none",
				rel.Gate, records.Tally.Generation, len(records.Observations), records.Decision.Generation, records.Consumption.Generation)
		}
	})

	c.Step("deploy-unattested", func(t *testing.T) {
		vcDeployRefused(t, s, fx, rec, "deploy-unattested", rel.Subject, vcDeployObligation(t, gateattest.ObligationDecisionMissing))
		windows++
	})

	c.Step("approve", func(t *testing.T) {
		reviewer := fx.Host.Credential(vcRoleReviewer)
		params := vcAttestParams(rel.Gate, vcSealedEpoch, gateattest.StatementApprove)
		key := vcAttestKey(s, "approve")
		proof := vcStepUp(t, s, fx, "approve/stepup", vcRoleReviewer, vcBindingFor(t, sealed, params, key))
		r, _ := vcAttestWrite(t, s, "approve", reviewer, vcWithPresence(params, proof.ChallengeID), key, false)
		if !slices.Equal(r.Observation.Leaves, []string{gateattest.LeafHumanApproval}) {
			t.Fatalf("approve: the observation counts toward %v, want only %s", r.Observation.Leaves, gateattest.LeafHumanApproval)
		}
		records := vcGateRecords(t, s, "approve/records", sealed, vcSealedEpoch)
		obs, ok := records.Observation(vcActorKey(t, reviewer.Principal), gateattest.StatementApprove)
		if !ok || records.Tally.Generation != 1 || records.Decision.Present() || records.Consumption.Present() {
			t.Fatalf("approve: observation found %t, tally generation %d, decision %t, consumption %t; want the pending approval only",
				ok, records.Tally.Generation, records.Decision.Present(), records.Consumption.Present())
		}
		vcRequireProofConsumed(t, "approve/proof", obs, vcChallenge(t, s, "approve/challenge", proof.ChallengeID), proof)
	})

	c.Step("deploy-pending", func(t *testing.T) {
		// A pending observation is not a decision: the consumer reads the
		// decision key, which is still absent (consume.go:304-306).
		vcDeployRefused(t, s, fx, rec, "deploy-pending", rel.Subject, vcDeployObligation(t, gateattest.ObligationDecisionMissing))
		windows++
	})

	c.Step("ci-pass", func(t *testing.T) {
		ci := fx.Host.Credential(vcRoleCI)
		r, _ := vcAttestWrite(t, s, "ci-pass", ci, vcAttestParams(rel.Gate, vcSealedEpoch, gateattest.StatementCIPass), vcAttestKey(s, "ci-pass"), true)
		if r.Status != gateattest.StatusAccepted || r.Decision == nil || r.Decision.Outcome != gateattest.OutcomeSuccess ||
			r.Decision.Action != gateattest.ActionAuthorizeRelease || !slices.Equal(r.Observation.Leaves, []string{gateattest.LeafVerification}) {
			t.Fatalf("ci-pass: status %s with decision %+v and leaves %v, want accepted by a successful %s", r.Status, r.Decision, r.Observation.Leaves,
				gateattest.ActionAuthorizeRelease)
		}
		settled = *r.Decision
	})

	c.Step("decision", func(t *testing.T) {
		records := vcGateRecords(t, s, "decision/records", sealed, vcSealedEpoch)
		reviewerKey, ciKey := vcActorKey(t, fx.Host.Principal(vcRoleReviewer)), vcActorKey(t, fx.Host.Principal(vcRoleCI))
		d := records.Decision
		if !d.Present() || d.Generation != 1 {
			t.Fatalf("decision: the epoch's decision record is at generation %d, want 1", d.Generation)
		}
		settledAt, err := settled.Revision.Uint64()
		if err != nil {
			t.Fatalf("decision: settling revision %s: %v", settled.Revision, err)
		}
		v := d.Value
		var p []string
		if v.Action != edition2.V1DeployAction || v.Outcome != gateattest.OutcomeSuccess || v.GateAction != gateattest.ActionAuthorizeRelease ||
			v.FromStatus != gateattest.StatusPending || v.ToStatus != gateattest.StatusAccepted {
			p = append(p, fmt.Sprintf("decision %s/%s by %s from %s to %s", v.Action, v.Outcome, v.GateAction, v.FromStatus, v.ToStatus))
		}
		if d.Key != settled.Key || !vcRevisionIs(v.Revision, settledAt) || !v.DecidedAt.Equal(settled.DecidedAt) {
			p = append(p, "the decision record is not the one the ci_pass result named")
		}
		if records.Tally.Generation != 2 || len(v.Observations) != 2 {
			p = append(p, fmt.Sprintf("tally generation %d with %d decision observations, want 2 and 2", records.Tally.Generation, len(v.Observations)))
		}
		for _, o := range v.Observations {
			if !o.Live || o.Adverse {
				p = append(p, fmt.Sprintf("decision observation of %s %s: live %t adverse %t, want a live positive", o.ActorKey, o.Statement, o.Live, o.Adverse))
			}
		}
		if len(v.Leaves) != 3 {
			p = append(p, fmt.Sprintf("%d leaf results, want 3", len(v.Leaves)))
		}
		for _, want := range []struct {
			leaf      string
			count     int
			satisfied bool
			keys      []string
		}{
			{gateattest.LeafHumanApproval, 1, true, []string{reviewerKey}},
			{gateattest.LeafVerification, 1, true, []string{ciKey}},
			{gateattest.LeafVeto, 0, false, nil},
		} {
			got, ok := records.DecisionLeaf(want.leaf)
			if !ok || got.Min != 1 || got.Count != want.count || got.Satisfied != want.satisfied || !slices.Equal(got.Keys, want.keys) {
				p = append(p, fmt.Sprintf("leaf %s: %+v (found %t), want count %d satisfied %t keys %v", want.leaf, got, ok, want.count, want.satisfied, want.keys))
			}
		}
		if records.Consumption.Present() {
			p = append(p, fmt.Sprintf("the decision is already consumed (generation %d)", records.Consumption.Generation))
		}
		if len(p) != 0 {
			t.Fatalf("decision of gate %s: %s", rel.Gate, strings.Join(p, "; "))
		}
		// The decision moved the gate, not the subject.
		gate := vcDeployRead(t, s, fx, "decision/gate", rel.Gate)
		subject := vcDeployRead(t, s, fx, "decision/subject", rel.Subject)
		if gate.Status != gateattest.StatusAccepted || gate.Revision != settledAt {
			t.Fatalf("decision: public gate status %q at revision %d, want accepted at %d", gate.Status, gate.Revision, settledAt)
		}
		if subject.Status != staged || subject.Revision != rel.Revision {
			t.Fatalf("decision: public release status %q at revision %d, want %s at its create revision %d", subject.Status, subject.Revision, staged, rel.Revision)
		}
		decided, tally = d, records.Tally
	})

	c.Step("deploy", func(t *testing.T) {
		author := fx.Host.Credential(vcRoleAuthor)
		consumptionKey, err := gateattest.ConsumptionKey(v1host.NodeRef(rel.Subject), edition2.V1DeployAction, v1host.NodeRef(rel.Gate), vcSealedEpoch)
		if err != nil {
			t.Fatalf("deploy: consumption key: %v", err)
		}
		deployKey = s.keyed("deploy").IdempotencyKey
		headBefore, generationsBefore := vcDeployGenerations(t, s, "deploy/checkpoints-before")
		outer := s.digest(t, "deploy", "outer-before")
		mark := fx.trace.Mark()
		earliest = time.Now()
		x, commit := vcWrite(t, s, "deploy", author, service.NodeTransitionMethod, vcDeployParams(rel.Subject), v1host.WriteDelta{Head: 1, Receipts: 1})
		latest = time.Now()
		after := s.digest(t, "deploy", "outer-after")
		headAfter, generationsAfter := vcDeployGenerations(t, s, "deploy/checkpoints-after")
		fx.releasedExchange(t, rec, c, "deploy", mark, x)
		windows++
		deployX, deployed = x, commit.Revision
		table := vcCheckpointTable(after.Engine)
		delta := vcDeployDelta(generationsBefore, generationsAfter)
		c.Note("v-attest-deploy-delta", map[string]any{"step": "deploy", "source": v1host.SourceReadback, "headBefore": headBefore, "headAfter": headAfter,
			"checkpointDelta": delta, "durableTablesChanged": vcDurableChanged(outer, after), "checkpointRowsAdded": vcRowsAdded(outer, after, table)})
		var p []string
		if x.Replayed {
			p = append(p, "the deploy answered with a replay, want a fresh commit")
		}
		// The pipeline commit plus the consumption checkpoint: the head moved
		// by exactly this commit, and the only checkpoint-plane change is the
		// consumption key, created at generation 1 (every other key keeps its
		// generation: no instance, subject index, decision, tally, presence or
		// registry record was rewritten).
		if headBefore != outer.Head || headAfter != after.Head || headAfter != headBefore+1 || commit.Revision != headAfter {
			p = append(p, fmt.Sprintf("checkpoint readback heads %d -> %d, digests %d -> %d, commit revision %d", headBefore, headAfter, outer.Head, after.Head, commit.Revision))
		}
		if want := map[string][2]uint64{consumptionKey: {0, 1}}; !maps.Equal(delta, want) {
			p = append(p, fmt.Sprintf("checkpoint-plane changes %v, want exactly the consumption %s created at generation 1", delta, consumptionKey))
		}
		if added := vcRowsAdded(outer, after, table); added != 1 {
			p = append(p, fmt.Sprintf("the deploy added %d checkpoint rows, want 1 (the consumption)", added))
		}
		if changed := vcDurableChanged(outer, after); !slices.Contains(changed, table) || !slices.Contains(changed, vcReceiptTable(after.Engine)) {
			p = append(p, fmt.Sprintf("durable tables changed %v, want the checkpoint and receipt tables among them", changed))
		}
		// The request names the subject and the typed action only: no status,
		// no principal (node_transition.go:25-30).
		if members := sortedKeys(requestParams(t, x)); !slices.Equal(members, []string{"_meta", "action", "id"}) {
			p = append(p, fmt.Sprintf("the deploy request carries %v, want only _meta, action and id", members))
		}
		// One fresh result: the release, now shipped, everything else as
		// created.
		if len(commit.Results) != 1 || commit.Results[0].Ref.ID != rel.Subject || commit.Results[0].Revision != commit.Revision {
			p = append(p, fmt.Sprintf("%d results, want exactly the release at revision %d", len(commit.Results), commit.Revision))
		} else if doc, err := pipeline.DecodeDocument(commit.Results[0].Record); err != nil {
			p = append(p, fmt.Sprintf("undecodable release image: %v", err))
		} else {
			image = doc
			gates := 0
			for _, link := range doc.Links {
				if link.Kind == edition2.V1ReviewRelation && link.To.ID == rel.Gate {
					gates++
				}
			}
			if doc.ID != rel.Subject || doc.Type != edition2.V1ReleaseType || doc.Project != vcProject || doc.Fields["status"] != shipped ||
				doc.Fields[edition2.V1WorkloadField] != rel.Digest || len(doc.Links) != 1 || gates != 1 {
				p = append(p, fmt.Sprintf("release image type %q project %q status %v digest kept %t links %d (gate edge %d), want %s with its one %s edge",
					doc.Type, doc.Project, doc.Fields["status"], doc.Fields[edition2.V1WorkloadField] == rel.Digest, len(doc.Links), gates, shipped, edition2.V1ReviewRelation))
			}
		}
		// The final receipt: by the author under this key, its changeset
		// patching exactly the release with one bead.updated event
		// (pipeline audit.go ordinaryEvent; the v1ordinary O1 publish).
		receipt := vcReceipt(t, s, "deploy/receipt", author.Principal, service.NodeTransitionMethod, deployKey)
		switch {
		case receipt == nil || receipt.ResponsePending:
			p = append(p, "no final receipt for the deploy's key")
		case !vcRevisionIs(receipt.Commit.Revision, commit.Revision) || !vcRevisionIs(receipt.Changeset.Revision, commit.Revision) ||
			receipt.Changeset.Principal.Kind != author.Principal.Kind || receipt.Changeset.Principal.ID != author.Principal.ID ||
			receipt.Changeset.IdempotencyKey != deployKey:
			p = append(p, fmt.Sprintf("receipt at revision %s, changeset at %s by %s:%s", receipt.Commit.Revision, receipt.Changeset.Revision,
				receipt.Changeset.Principal.Kind, receipt.Changeset.Principal.ID))
		case len(receipt.Changeset.Changes) != 1 || receipt.Changeset.Changes[0].Ref.ID != rel.Subject || receipt.Changeset.Changes[0].Op != model.OpPatch:
			p = append(p, fmt.Sprintf("the changeset holds %d changes, want one patch of the release", len(receipt.Changeset.Changes)))
		case len(receipt.Changeset.Events) != 1 || receipt.Changeset.Events[0].Type != model.EventBeadUpdated ||
			receipt.Changeset.Events[0].Resource.Ref.ID != rel.Subject || receipt.Changeset.Events[0].Provenance.Method != service.NodeTransitionMethod ||
			receipt.Changeset.Events[0].Provenance.Cause.Root != deployKey:
			p = append(p, fmt.Sprintf("the changeset holds %d events, want one %s of the release by %s rooted at the key", len(receipt.Changeset.Events),
				model.EventBeadUpdated, service.NodeTransitionMethod))
		}
		c.Note("v-attest-deploy-commit", map[string]any{"step": "deploy", "revision": commit.Revision, "subject": rel.Subject, "from": staged, "to": shipped,
			"consumptionKey": consumptionKey, "requestSHA256": vcSHA256(x.Request), "responseSHA256": vcSHA256(x.Response)})
		if len(p) != 0 {
			t.Fatalf("deploy of release %s: %s", rel.Subject, strings.Join(p, "; "))
		}
	})

	c.Step("deploy-readback", func(t *testing.T) {
		author := fx.Host.Principal(vcRoleAuthor)
		records := vcGateRecords(t, s, "deploy-readback/records", sealed, vcSealedEpoch)
		var p []string
		switch consumed := records.Consumption; {
		case !consumed.Present() || consumed.Generation != 1:
			p = append(p, fmt.Sprintf("consumption at generation %d, want 1", consumed.Generation))
		default:
			// vcGateRecords already requires the consumption to name this
			// epoch's decision, the subject's deploy, the gate, the epoch and
			// the sealed workload commitment. The rest is the hook adapter's
			// DecisionUse (Method, Actor) and clock.
			v := consumed.Value
			if v.Method != service.NodeTransitionMethod {
				p = append(p, fmt.Sprintf("consumed by method %q, want %s", v.Method, service.NodeTransitionMethod))
			}
			if !samePrincipal(v.Actor, model.PrincipalRef{Kind: author.Kind, ID: author.ID}) {
				p = append(p, fmt.Sprintf("consumed by %s:%s (sponsor %t, caveats %d), want the author without caveats", v.Actor.Kind, v.Actor.ID,
					v.Actor.Sponsor != nil, len(v.Actor.Caveats)))
			}
			if v.ConsumedAt.Before(earliest) || v.ConsumedAt.After(latest) || v.ConsumedAt.Before(decided.Value.DecidedAt) {
				p = append(p, fmt.Sprintf("consumed at %s, outside the deploy call [%s, %s] or before the decision at %s", v.ConsumedAt, earliest, latest,
					decided.Value.DecidedAt))
			}
		}
		// The deploy consumed the decision without changing it or the tally.
		if records.Decision.Generation != 1 || !jsonEqual(t, records.Decision.Value, decided.Value) {
			p = append(p, fmt.Sprintf("decision at generation %d changed since the settlement", records.Decision.Generation))
		}
		if records.Tally.Generation != tally.Generation || !jsonEqual(t, records.Tally.Value, tally.Value) {
			p = append(p, fmt.Sprintf("tally at generation %d changed since the settlement (generation %d)", records.Tally.Generation, tally.Generation))
		}
		if len(p) != 0 {
			t.Fatalf("deploy readback of gate %s: %s", rel.Gate, strings.Join(p, "; "))
		}
		// The public images: the release shipped at the deploy's revision with
		// its artifact digest; the gate still accepted at its decision
		// revision.
		subject := vcDeployRead(t, s, fx, "deploy-readback/subject", rel.Subject)
		gate := vcDeployRead(t, s, fx, "deploy-readback/gate", rel.Gate)
		if subject.Type != edition2.V1ReleaseType || subject.Status != shipped || subject.Revision != deployed || subject.Fields[edition2.V1WorkloadField] != rel.Digest {
			t.Fatalf("deploy readback: public release type %q status %q at revision %d (digest kept %t), want %s at %d", subject.Type, subject.Status,
				subject.Revision, subject.Fields[edition2.V1WorkloadField] == rel.Digest, shipped, deployed)
		}
		if !vcRevisionIs(decided.Value.Revision, gate.Revision) || gate.Status != gateattest.StatusAccepted {
			t.Fatalf("deploy readback: public gate status %q at revision %d, want accepted at its decision revision %s", gate.Status, gate.Revision, decided.Value.Revision)
		}
		c.Note("v-attest-deploy-consumption", map[string]any{"step": "deploy-readback", "source": v1host.SourceReadback,
			"consumption": records.Consumption, "decisionKey": records.Decision.Key, "subjectStatus": subject.Status, "gateStatus": gate.Status})
	})

	c.Step("deploy-again", func(t *testing.T) {
		vcDeployRefused(t, s, fx, rec, "deploy-again", rel.Subject, vcDeployEqualTransition(t, fx, image.Fields))
		windows++
	})

	c.Step("deploy-replay", func(t *testing.T) {
		author := fx.Host.Credential(vcRoleAuthor)
		before := s.digest(t, "deploy-replay", "before")
		mark := fx.trace.Mark()
		x := vcSend(t, s, "deploy-replay", func(step string) v1host.Exchange { return s.resend(step, author, deployX) })
		v1host.RequireReplay(t, "deploy-replay", deployX, x, before, s.digest(t, "deploy-replay", "after"))
		requireReadOnly(t, "deploy-replay", fx.releasedExchange(t, rec, c, "deploy-replay", mark, x))
		windows++
		var again commitResult
		decodeResult(t, x, &again)
		if again.Revision != deployed || len(again.Results) != 1 || again.Results[0].Ref.ID != rel.Subject {
			t.Fatalf("deploy replay: commit at revision %d with %d results, want the original at %d", again.Revision, len(again.Results), deployed)
		}
	})

	c.Step("all-released", func(t *testing.T) {
		n := fx.allReleased(t, rec, c, "all-released", start, wireStart)
		c.Note("v-attest-deploy-fence", map[string]any{"dispatches": n, "stats": fx.App().Fence().Stats()})
	})

	c.Step("evidence", func(t *testing.T) {
		if got := checkReplayEvidence(t, rec, c.ID()); got != 1 {
			t.Fatalf("wire.jsonl holds %d replays for %s, want 1 (the deploy)", got, c.ID())
		}
		recorded := 0
		for _, l := range readJSONL[map[string]json.RawMessage](t, rec, vcTraceWindowsFile) {
			var cell string
			if json.Unmarshal(l["cell"], &cell) == nil && cell == c.ID() {
				recorded++
			}
		}
		if recorded != windows {
			t.Fatalf("%d trace windows recorded for %s, want the %d deploy windows", recorded, c.ID(), windows)
		}
	})
}

// vcDeployParams is the node.transition params of subject's deploy: the
// subject as the branch-zero ID ref {"id": subject} and the typed action. The
// closed params name no status and no principal (node_transition.go:25-30);
// the installed layer selects the target from the stored record.
func vcDeployParams(subject string) map[string]any {
	return map[string]any{"id": map[string]any{"id": subject}, "action": edition2.V1DeployAction}
}

// vcDeployRefusal is the exact typed refusal of one deploy: the wire code,
// details.reason, details.class ("" requires it absent), the hint (""
// requires it absent) and the complete details object.
type vcDeployRefusal struct {
	Code    string         `json:"code"`
	Reason  string         `json:"reason"`
	Class   string         `json:"class,omitempty"`
	Hint    string         `json:"hint,omitempty"`
	Details map[string]any `json:"details"`
}

// vcDeployObligation is the exact refusal the attest decision consumer gives
// a deploy whose sealed decision cannot be consumed for class
// (gateattest.RefuseObligation, errors.go:168-189, returned by
// DecisionConsumer.Plan): precondition_failed, details exactly {reason:
// obligation_unsatisfied, class}, the consumer's hint for the class. It is
// the ordinary track's obligation shape (gatestate.ObligationErrorCode and
// ObligationReason); the refusing default hook gatestate.RefuseObligations
// carries no class and another hint, which this helper checks, so a match
// proves the real hook is bound.
func vcDeployObligation(t *testing.T, class gateattest.ObligationClass) vcDeployRefusal {
	t.Helper()
	got, ok := gateattest.RefusalOf(gateattest.RefuseObligation(class))
	if !ok || got.Code != gatestate.ObligationErrorCode || string(got.Reason) != gatestate.ObligationReason || got.Class != string(class) || got.Hint == "" {
		t.Fatalf("the consumer's %s refusal is not the ordinary track's obligation shape: %+v", class, got)
	}
	_, fallbackErr := gatestate.RefuseObligations{}.PlanObligation(context.Background(), nil, gatestate.ObligationRequest{})
	fallback, ok := gateattest.RefusalOf(fallbackErr)
	if !ok || fallback.Code != got.Code || fallback.Reason != got.Reason || fallback.Class != "" || fallback.Hint == got.Hint {
		t.Fatalf("the %s refusal cannot be told from the refusing default hook's %+v", class, fallback)
	}
	return vcDeployRefusal{Code: string(got.Code), Reason: string(got.Reason), Class: got.Class, Hint: got.Hint,
		Details: map[string]any{"reason": string(got.Reason), "class": got.Class}}
}

// vcDeployEqualTransition is the exact refusal of a deploy of a release whose
// stored status (with the stored fields) is already the deploy's default
// target, derived from the installed layer's own dispatch
// (edition2.Catalog.Dispatch, dispatch.go:49-51) and the service's typed
// mapping (ontology dispatchViolations, edition2_runtime.go:157-158;
// service violationsError, ontology.go:159-171): precondition_failed, no
// hint, no class, details exactly {reason: equal_transition, violations:
// [{code: precondition_failed, field: status, message: the dispatch
// message, reason: equal_transition}]}.
func vcDeployEqualTransition(t *testing.T, fx *vcFullHost, stored map[string]any) vcDeployRefusal {
	t.Helper()
	status, _ := stored["status"].(string)
	_, _, err := fx.App().Layer().Layer.Dispatch(edition2.V1ReleaseType, edition2.V1DeployAction, edition2.Row{Status: status, Fields: stored})
	var dispatch *edition2.DispatchError
	if !errors.As(err, &dispatch) || dispatch.Code != edition2.DispatchEqualTransition {
		t.Fatalf("the layer's dispatch of %s from %q is %v, want %s", edition2.V1DeployAction, status, err, edition2.DispatchEqualTransition)
	}
	violation := ontology.Violation{Code: gateattest.CodePreconditionFailed, Field: "status", Message: dispatch.Message, Reason: ontology.ReasonEqualTransition}
	return vcDeployRefusal{Code: string(gateattest.CodePreconditionFailed), Reason: ontology.ReasonEqualTransition,
		Details: map[string]any{"reason": ontology.ReasonEqualTransition, "violations": []ontology.Violation{violation}}}
}

// vcDeployJSON is the comparison form of v: encoded, decoded generically
// (numbers as written) and encoded again, so maps and structs compare by
// member names and values, never by declaration order.
func vcDeployJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encode for comparison: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		t.Fatalf("decode for comparison: %v", err)
	}
	out, err := json.Marshal(generic)
	if err != nil {
		t.Fatalf("encode the comparison form: %v", err)
	}
	return string(out)
}

// vcDeployRefused sends the author's deploy of subject (node.transition under
// the key s.keyed(label); a transient unavailability is resent by the host client under the v1host rules
// under the same key) between two digests and requires:
//
//   - the typed refusal want (vcRefused: HTTP 200, the code, not retryable,
//     no result, no replay marker, details.reason and details.class or its
//     absence), exactly want's hint and exactly want's details object;
//   - a zero write (s.zeroAround);
//   - no receipt for the key in the author's receipt scope (vcReceipt): a
//     refused write saves none (apply.go: refusals return before transact),
//     so the key stays unused;
//   - the response released through the owner fence (releasedExchange) by a
//     request that made store reads only (requireReadOnly): the refusal is
//     decided before any write transaction opens.
//
// It records the expected refusal as a note and returns the exchange.
func vcDeployRefused(t *testing.T, s session, fx *vcFullHost, rec *v1host.Recorder, label, subject string, want vcDeployRefusal) v1host.Exchange {
	t.Helper()
	author := fx.Host.Credential(vcRoleAuthor)
	meta := s.keyed(label)
	var x v1host.Exchange
	s.zeroAround(t, label, func() {
		mark := fx.trace.Mark()
		x = vcSend(t, s, label, func(step string) v1host.Exchange {
			return s.call(step, author, service.NodeTransitionMethod, vcDeployParams(subject), meta)
		})
		vcRefused(t, s, label, x, http.StatusOK, want.Code, want.Reason, want.Class)
		if hint := x.Error.Data.Hint; hint != want.Hint {
			t.Fatalf("%s: hint %q, want %q", label, hint, want.Hint)
		}
		if got, wanted := vcDeployJSON(t, x.Error.Data.Details), vcDeployJSON(t, want.Details); got != wanted {
			t.Fatalf("%s: details %s, want exactly %s", label, got, wanted)
		}
		if receipt := vcReceipt(t, s, label+"/receipt", author.Principal, service.NodeTransitionMethod, meta.IdempotencyKey); receipt != nil {
			t.Fatalf("%s: the refused deploy left a receipt at revision %s", label, receipt.Commit.Revision)
		}
		requireReadOnly(t, label, fx.releasedExchange(t, rec, s.c, label, mark, x))
	})
	s.c.Note("v-attest-deploy-refusal", map[string]any{"step": label, "subject": subject, "want": want, "seq": x.Seq,
		"requestSHA256": vcSHA256(x.Request), "responseSHA256": vcSHA256(x.Response)})
	return x
}

// vcDeployRead is the reviewer's public bead.get of id in the host project
// between two digests (a zero write; a transient unavailability is
// retried): the bead's public image (id, type, project, status, revision and
// fields). CP7 lets a User read beads in the project.
func vcDeployRead(t *testing.T, s session, fx *vcFullHost, label, id string) beadRecord {
	t.Helper()
	reviewer := fx.Host.Credential(vcRoleReviewer)
	var x v1host.Exchange
	s.zeroAround(t, label, func() {
		x = vcSend(t, s, label, func(step string) v1host.Exchange {
			return s.call(step, reviewer, "bead.get", map[string]any{"id": map[string]any{"id": id}}, s.project())
		})
	})
	v1host.RequireOK(t, x)
	var got beadGetResult
	decodeResult(t, x, &got)
	if got.Bead.ID != id || got.Bead.Project != vcProject {
		t.Fatalf("%s: bead.get answered bead %q in project %q, want %s in %s", label, got.Bead.ID, got.Bead.Project, id, vcProject)
	}
	s.c.Note("v-attest-deploy-public-image", map[string]any{"step": label, "id": id, "type": got.Bead.Type, "status": got.Bead.Status,
		"revision": got.Bead.Revision})
	return got.Bead
}

// vcDeployGenerations is one labelled readback of the head and the complete
// checkpoint-plane inventory (each key's generation, no payload) of the
// harness's raw store handle, read in one statement snapshot
// (driver.CheckpointGenerationObserver; both drivers implement it through
// sourceindex CurrentCheckpointGenerations, edge_property_sql.go:97-139).
// An absent key is not listed.
func vcDeployGenerations(t *testing.T, s session, label string) (uint64, map[string]uint64) {
	t.Helper()
	observer, ok := s.h.Store().(driver.CheckpointGenerationObserver)
	if !ok {
		t.Fatalf("%s: the host's store %T cannot observe its checkpoint generations (or the host is closed)", label, s.h.Store())
	}
	meta, generations, err := observer.CurrentCheckpointGenerations(s.ctx)
	if err != nil {
		t.Fatalf("%s: checkpoint generation readback: %v", label, err)
	}
	head, err := meta.Head.Uint64()
	if err != nil {
		t.Fatalf("%s: readback head %s: %v", label, meta.Head, err)
	}
	s.c.Note("v-attest-deploy-checkpoints", map[string]any{"step": label, "source": v1host.SourceReadback, "head": head, "keys": len(generations)})
	return head, generations
}

// vcDeployDelta is every checkpoint key whose generation differs between
// before and after, as {before, after} (0: absent).
func vcDeployDelta(before, after map[string]uint64) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for key, generation := range before {
		if after[key] != generation {
			out[key] = [2]uint64{generation, after[key]}
		}
	}
	for key, generation := range after {
		if _, ok := before[key]; !ok {
			out[key] = [2]uint64{0, generation}
		}
	}
	return out
}

package v1adapt_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The obligation flow of the AD3 and AD4 cells (DESIGN 6.5, on the V1 full
// host of the owner update). Every gate.attest call, every step-up call and
// every node.transition is one JSON-RPC request over loopback HTTP to the
// owner's handler, with no retry. The second consumption is shown twice:
// the public deploy is refused earlier (equal_transition), and a labelled
// direct call of the obligation hook is refused as consumed.

// largeDeadlineMs is a _meta.deadlineMs that a double cannot hold exactly
// (2^53+1). The approval carries it: owner review A-1 requires one
// gate.attest call over the wire with a large deadline to succeed.
const largeDeadlineMs = "9007199254740993"

// chainMarker is the authorization chain the fixed host records on every
// authorized write, gate.attest decisions included.
var chainMarker = []string{"authz/fixed"}

// flowRun carries the values the flow's steps share.
type flowRun struct {
	prefix   string
	release  guarded
	instance gatestate.Instance
	gate     model.Ref
	subject  model.Ref
	// replies by step suffix.
	replies map[string]reply
	begun   beginResult
	// keys are the derived checkpoint keys of the flow.
	observationKey, ciObservationKey, tallyKey, groupKey, decisionKey, consumptionKey, challengeKey, authenticatorKey string
	// deployPrincipal and deployFrom are what the pipeline used for the
	// successful deploy: the authenticated principal and the release
	// revision it planned on.
	deployPrincipal model.PrincipalRef
	deployFrom      model.Revision
	ciPassRevision  model.Revision
	decidedAt       time.Time
}

// beginResult is the decoded auth.stepUp.begin result.
type beginResult struct {
	ChallengeID string                  `json:"challengeId"`
	PublicKey   presence.RequestOptions `json:"publicKey"`
	Binding     struct {
		Method         string `json:"method"`
		ParamsDigest   string `json:"paramsDigest"`
		ExpectDigest   string `json:"expectDigest"`
		IdempotencyKey string `json:"idempotencyKey"`
		Scope          string `json:"scope"`
		Gate           *struct {
			Ref            model.Ref `json:"ref"`
			Epoch          uint64    `json:"epoch"`
			Statement      string    `json:"statement"`
			PolicyDigest   string    `json:"policyDigest"`
			WorkloadDigest string    `json:"workloadDigest"`
		} `json:"gate"`
	} `json:"binding"`
	BindingDigest string `json:"bindingDigest"`
}

// actorKey is the counted identity spelling of a principal: "kind:id".
func actorKey(p model.PrincipalRef) string { return p.Kind + ":" + p.ID }

// attestCall is one gate.attest request: exactly ref, epoch and statement,
// the humanPresence carrier when challenge is set, and _meta with only the
// idempotency key (and deadlineMs when set).
func attestCall(step string, by model.PrincipalRef, gate, statement, k, challenge, deadline string) call {
	params := object{"ref": object{"id": gate}, "epoch": 1, "statement": statement}
	if challenge != "" {
		params["humanPresence"] = object{"mode": "verified_operation", "challengeId": challenge}
	}
	meta := object{"idempotencyKey": k}
	if deadline != "" {
		meta["deadlineMs"] = json.Number(deadline)
	}
	return call{step: step, by: by, method: gateattest.Method, params: params, key: k, meta: meta}
}

// deployCall is one node.transition deploy of subject by the author.
func deployCall(step, subject, k string) call {
	return call{step: step, by: author, method: "node.transition", params: object{"id": object{"id": subject}, "action": edition2.V1DeployAction}, key: k}
}

// decodeAttest strictly decodes a gate.attest result.
func (f *fixture) decodeAttest(step string, r reply) gateattest.AttestResult {
	f.t.Helper()
	var result gateattest.AttestResult
	if err := strictJSON(r.result(), &result); err != nil {
		f.t.Fatalf("%s: decode the gate.attest result: %v (%s)", step, err, r.result())
	}
	return result
}

// decodeBead decodes a bead.get result.
func (f *fixture) decodeBead(step string, r reply) map[string]any {
	f.t.Helper()
	var out struct {
		Bead map[string]any `json:"bead"`
	}
	decoder := json.NewDecoder(bytes.NewReader(r.result()))
	decoder.UseNumber()
	if err := decoder.Decode(&out); err != nil || out.Bead == nil {
		f.t.Fatalf("%s: decode bead.get result: %v", step, err)
	}
	return out.Bead
}

// requireChanges requires exactly the listed checkpoint generations to
// change (key -> new generation).
func (f *fixture) requireChanges(step string, before, after durableState, want map[string]string) {
	f.t.Helper()
	got := checkpointChanges(before, after)
	if !reflect.DeepEqual(got, want) {
		f.t.Fatalf("%s: checkpoint generations changed %v, want exactly %v", step, got, want)
	}
}

// requireReceipt requires the step's own gate.attest receipt: absent
// before, present after, holding exactly the public result bytes.
func (f *fixture) requireAttestReceipt(step string, by model.PrincipalRef, k string, r reply, before, after durableState) {
	f.t.Helper()
	scope := f.track(by, gateattest.Method, k)
	entry := after.Receipts[scope.String()]
	if before.Receipts[scope.String()] != nil || entry == nil || entry.ResponsePending || len(entry.Commit.Results) != 1 ||
		!bytes.Equal(entry.Commit.Results[0].Record, r.result()) {
		f.t.Fatalf("%s: the %s receipt of %s does not hold the public result", step, gateattest.Method, by.ID)
	}
}

// decodeCheckpoint decodes one attestation record through the raw store.
func decodeCheckpoint[T any](f *fixture, step, key string, decode func([]byte) (T, error)) (T, uint64) {
	f.t.Helper()
	cp := f.loadCheckpoint(key)
	var zero T
	if cp.Generation == 0 {
		f.t.Fatalf("%s: no checkpoint at %s", step, key)
		return zero, 0
	}
	value, err := decode(cp.Payload)
	if err != nil {
		f.t.Fatalf("%s: decode %s: %v", step, key, err)
	}
	return value, cp.Generation
}

// obligationFlow runs the AD3 step list. prefix names the steps ("ad3" or
// "ad4"); every expectation is the same for both cells.
func (f *fixture) obligationFlow(prefix string) *flowRun {
	f.t.Helper()
	run := &flowRun{prefix: prefix, replies: map[string]reply{}}
	s := func(name string) string { return prefix + "-" + name }
	k := func(name string) string { return key(f.cell + "/" + name) }
	h := f.full

	// 1. The author creates a release: one commit seals the generated gate.
	g := f.createRelease(s("create-release"), artifactDigest(f.cell+" release"), k("release"))
	f.requireNewGateKeys(s("create-release"), g, f.lastBefore, f.lastAfter)
	run.release, run.gate, run.subject = g, nodeRef(g.Gate), nodeRef(g.Subject)
	run.replies["create-release"] = g.Reply
	gate := g.Gate

	// 2. The sealed instance (labelled readback).
	f.local(s("sealed-instance"), routeReadback, func(c *check) {
		run.instance = f.sealedInstance(s("sealed-instance"), g)
		c.note("gate", gate)
		c.note("subject", g.Subject)
		c.note("policy_digest", run.instance.PolicyDigest)
		c.note("workload_commitment", run.instance.WorkloadCommitment)
	})
	instance := run.instance
	var err error
	approverKey, ciKey := actorKey(approver), actorKey(ciService)
	for name, value := range map[string]string{"approver": approverKey, "ci": ciKey} {
		if own, ok := gateattest.ActorKey(map[string]model.PrincipalRef{"approver": approver, "ci": ciService}[name]); !ok || own != value {
			f.t.Fatalf("actor key of %s: %q, want %q", name, own, value)
		}
	}
	if run.observationKey, err = gateattest.ObservationKey(run.gate, 1, approverKey, edition2.V1ApproveStatement); err != nil {
		f.t.Fatal(err)
	}
	if run.ciObservationKey, err = gateattest.ObservationKey(run.gate, 1, ciKey, edition2.V1PassStatement); err != nil {
		f.t.Fatal(err)
	}
	if run.tallyKey, err = gateattest.TallyKey(run.gate, 1); err != nil {
		f.t.Fatal(err)
	}
	if run.groupKey, err = gateattest.GroupKey(run.gate, 1, ciKey, "ci_result"); err != nil {
		f.t.Fatal(err)
	}
	if run.decisionKey, err = gateattest.DecisionKey(run.gate, 1); err != nil {
		f.t.Fatal(err)
	}
	if run.consumptionKey, err = gateattest.ConsumptionKey(run.subject, edition2.V1DeployAction, run.gate, 1); err != nil {
		f.t.Fatal(err)
	}
	missing := refusal("precondition_failed").with(object{"reason": "obligation_unsatisfied", "class": "decision_missing"})

	// 3. deploy before any decision.
	run.replies["deploy-before-decision"] = f.step(deployCall(s("deploy-before-decision"), g.Subject, k("deploy-before-decision")), missing)

	// 4-6. gate.attest refusals, each with zero writes.
	run.replies["approve-without-proof"] = f.step(attestCall(s("approve-without-proof"), approver, gate, edition2.V1ApproveStatement, k("approve-no-proof"), "", ""),
		refusal("human_presence_required").with(object{"class": "required", "reason": "presence_leaf"}))
	run.replies["approver-ci-pass"] = f.step(attestCall(s("approver-ci-pass"), approver, gate, edition2.V1PassStatement, k("approver-ci-pass"), "", ""),
		refusal("forbidden").with(object{"reason": "attest_permit"}))
	run.replies["ci-approve"] = f.step(attestCall(s("ci-approve"), ciService, gate, edition2.V1ApproveStatement, k("ci-approve"), "", ""),
		refusal("not_found").withoutHintOrDetails())

	// 7. auth.stepUp.begin binds the exact approval operation and the gate.
	approveKey := k("approve")
	operation := object{"ref": object{"id": gate}, "epoch": 1, "statement": edition2.V1ApproveStatement}
	gateBinding := object{"ref": object{"id": gate}, "epoch": 1, "statement": edition2.V1ApproveStatement,
		"policyDigest": instance.PolicyDigest, "workloadDigest": instance.WorkloadCommitment}
	// The digests begin must bind, computed here from the RFC 8785 text of
	// the operation params (members sorted, no humanPresence, no _meta).
	wantParamsDigest := sha256Hex([]byte(`{"epoch":1,"ref":{"id":"` + gate + `"},"statement":"approve"}`))
	wantExpectDigest := sha256Hex([]byte("null"))
	run.replies["begin"] = f.step(call{step: s("begin"), by: approver, method: "auth.stepUp.begin", noMeta: true,
		params: object{"operation": object{"method": gateattest.Method, "params": operation, "idempotencyKey": approveKey}, "gate": gateBinding}},
		want{outcome: verified, verify: func(r reply, before, after durableState) {
			step := s("begin")
			if err := json.Unmarshal(r.result(), &run.begun); err != nil || !presence.ValidChallengeID(run.begun.ChallengeID) || run.begun.BindingDigest == "" {
				f.t.Fatalf("%s: begin result %v", step, err)
			}
			b := run.begun.Binding
			if b.Method != gateattest.Method || b.ParamsDigest != wantParamsDigest || b.ExpectDigest != wantExpectDigest || b.IdempotencyKey != approveKey ||
				b.Scope != "" || b.Gate == nil || b.Gate.Ref.ID != gate || b.Gate.Epoch != 1 || b.Gate.Statement != edition2.V1ApproveStatement ||
				b.Gate.PolicyDigest != instance.PolicyDigest || b.Gate.WorkloadDigest != instance.WorkloadCommitment {
				f.t.Fatalf("%s: begin bound %+v, want the approval operation (params digest %s) and the sealed gate", step, b, wantParamsDigest)
			}
			run.challengeKey = presence.ChallengeKey(run.begun.ChallengeID)
			f.requireGraphUnchanged(step, before, after, false)
			f.requireChanges(step, before, after, map[string]string{run.challengeKey: "1"})
			challenge, generation := f.challengeReadback(run.begun.ChallengeID)
			if generation != 1 || challenge.State != presence.StatePending || challenge.BindingDigest != run.begun.BindingDigest ||
				!reflect.DeepEqual(challenge.Binding.Actor, approver) || challenge.Binding.Installation != fullInstallation {
				f.t.Fatalf("%s: challenge readback generation %d state %s", step, generation, challenge.State)
			}
			f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": step, "label": "readback: the begun challenge (raw store)",
				"challenge_key": run.challengeKey, "generation": generation, "state": challenge.State, "binding_digest": challenge.BindingDigest,
				"params_digest": b.ParamsDigest, "expect_digest": b.ExpectDigest})
		}})

	// 8. The approver's virtual authenticator answers the request options.
	var assertion presence.AssertionResponse
	f.local(s("assert"), routeLocal, func(c *check) {
		authenticator := h.ids[approver.ID].authenticator
		out, err := authenticator.Assert(run.begun.PublicKey)
		c.expect(err == nil, "virtual authenticator assertion: %v", err)
		assertion = out
		run.authenticatorKey = presence.AuthenticatorKey(fullInstallation, fullRPID, authenticator.CredentialID())
		c.note("authenticator_credential_id", authenticator.CredentialID())
		c.note("sign_counter", authenticator.Counter())
	})

	// 9. auth.stepUp.complete confirms the challenge.
	run.replies["complete"] = f.step(call{step: s("complete"), by: approver, method: "auth.stepUp.complete", noMeta: true,
		params: object{"challengeId": run.begun.ChallengeID, "credential": assertion}},
		want{outcome: verified, verify: func(r reply, before, after durableState) {
			step := s("complete")
			var done struct {
				ChallengeID string `json:"challengeId"`
				State       string `json:"state"`
			}
			if err := json.Unmarshal(r.result(), &done); err != nil || done.State != "confirmed" || done.ChallengeID != run.begun.ChallengeID {
				f.t.Fatalf("%s: complete result state %q (%v)", step, done.State, err)
			}
			f.requireGraphUnchanged(step, before, after, false)
			f.requireChanges(step, before, after, map[string]string{run.challengeKey: "2", run.authenticatorKey: "2"})
			challenge, generation := f.challengeReadback(run.begun.ChallengeID)
			if generation != 2 || challenge.State != presence.StateConfirmed || challenge.Assurance == nil ||
				challenge.Assurance.Verifier != "webauthn" || !challenge.Assurance.UserPresent || !challenge.Assurance.UserVerified {
				f.t.Fatalf("%s: challenge readback generation %d state %s", step, generation, challenge.State)
			}
		}})

	// 10. The approval with the proof (and a large _meta.deadlineMs) is a
	// pending observation: a no-op commit of the checkpoint plane.
	approve := attestCall(s("approve"), approver, gate, edition2.V1ApproveStatement, approveKey, run.begun.ChallengeID, largeDeadlineMs)
	run.replies["approve"] = f.step(approve, want{outcome: verified, verify: func(r reply, before, after durableState) {
		step := s("approve")
		result := f.decodeAttest(step, r)
		if len(r.envelope["_meta"]) != 0 {
			f.t.Fatalf("%s: a fresh attestation answered with a response _meta %s", step, r.envelope["_meta"])
		}
		if result.Gate.ID != gate || result.Epoch != 1 || result.Status != "pending" || result.Decision != nil ||
			result.Revision.String() != before.Meta.Head.String() || result.Observation.Statement != edition2.V1ApproveStatement ||
			result.Observation.Key != run.observationKey || !slices.Equal(result.Observation.Leaves, []string{"human_approval"}) ||
			!result.Observation.Presence || result.Observation.SubmittedAt.IsZero() {
			f.t.Fatalf("%s: pending result %s", step, r.result())
		}
		f.requireGraphUnchanged(step, before, after, true)
		f.requireChanges(step, before, after, map[string]string{run.observationKey: "1", run.tallyKey: "1", run.challengeKey: "3"})
		f.requireAttestReceipt(step, approver, approveKey, r, before, after)
		observation, _ := decodeCheckpoint(f, step, run.observationKey, gateattest.DecodeObservation)
		if p := observation.Presence; p == nil || p.BindingDigest != run.begun.BindingDigest || p.ChallengeKey != run.challengeKey ||
			p.Verifier != "webauthn" || !p.UserPresent || !p.UserVerified {
			f.t.Fatalf("%s: the observation's presence receipt %+v does not name the begun binding %s", step, observation.Presence, run.begun.BindingDigest)
		}
		if observation.Identity.Issuer != edition2.V1HumanIssuer || observation.Identity.Installation != fullInstallation ||
			observation.Identity.PrincipalType != "human" || observation.ActorKey != approverKey ||
			observation.Policy != instance.Policy || observation.PolicyDigest != instance.PolicyDigest || observation.WorkloadCommitment != instance.WorkloadCommitment ||
			!reflect.DeepEqual(observation.Leaves, []gateattest.Counted{{Leaf: "human_approval", CountKey: approverKey}}) {
			f.t.Fatalf("%s: observation readback %+v", step, observation)
		}
		challenge, generation := f.challengeReadback(run.begun.ChallengeID)
		if generation != 3 || challenge.State != presence.StateConsumed || challenge.Consumption == nil ||
			challenge.Consumption.BindingDigest != run.begun.BindingDigest || challenge.Consumption.Method != gateattest.Method {
			f.t.Fatalf("%s: challenge readback generation %d state %s", step, generation, challenge.State)
		}
		tally, _ := decodeCheckpoint(f, step, run.tallyKey, gateattest.DecodeTally)
		if len(tally.Entries) != 1 || tally.Entries[0].Key != run.observationKey || tally.Settled || tally.DecisionKey != "" {
			f.t.Fatalf("%s: tally readback %+v", step, tally)
		}
		f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": step, "label": "readback: observation, tally and consumed challenge (raw store)",
			"observation_key": run.observationKey, "presence_binding_digest": observation.Presence.BindingDigest, "begin_binding_digest": run.begun.BindingDigest,
			"deadline_ms": largeDeadlineMs, "tally_entries": len(tally.Entries), "challenge_generation": generation, "challenge_state": challenge.State})
	}})

	// 11. The same request replays the original result bytes.
	replay := approve
	replay.step = s("approve-replay")
	original := run.replies["approve"]
	run.replies["approve-replay"] = f.step(replay, want{outcome: replays, original: &original})

	// 12. deploy after the approval alone: still no decision.
	run.replies["deploy-after-approve"] = f.step(deployCall(s("deploy-after-approve"), g.Subject, k("deploy-after-approve")), missing)

	// 13. The CI service's ci_pass (its real build_issuer credential) settles
	// the epoch: one commit moves the gate to accepted.
	ciPassKey := k("ci-pass")
	run.replies["ci-pass"] = f.step(attestCall(s("ci-pass"), ciService, gate, edition2.V1PassStatement, ciPassKey, "", ""),
		want{outcome: verified, verify: func(r reply, before, after durableState) {
			step := s("ci-pass")
			result := f.decodeAttest(step, r)
			if len(r.envelope["_meta"]) != 0 {
				f.t.Fatalf("%s: a fresh attestation answered with a response _meta %s", step, r.envelope["_meta"])
			}
			head, err := before.Meta.Head.Uint64()
			if err != nil {
				f.t.Fatal(err)
			}
			next := model.Natural64(head + 1)
			if result.Gate.ID != gate || result.Epoch != 1 || result.Status != "accepted" || result.Revision.String() != next.String() ||
				result.Observation.Statement != edition2.V1PassStatement || result.Observation.Key != run.ciObservationKey ||
				!slices.Equal(result.Observation.Leaves, []string{"verification"}) || result.Observation.Presence ||
				result.Decision == nil || result.Decision.Outcome != gateattest.OutcomeSuccess || result.Decision.Action != edition2.V1AuthorizeAction ||
				result.Decision.Key != run.decisionKey || result.Decision.Revision.String() != next.String() ||
				!result.Decision.DecidedAt.Equal(result.Observation.SubmittedAt) {
				f.t.Fatalf("%s: decision result %s", step, r.result())
			}
			run.ciPassRevision, run.decidedAt = result.Revision, result.Decision.DecidedAt
			if after.Meta.Head.String() != next.String() {
				f.t.Fatalf("%s: head %s -> %s, want one commit", step, before.Meta.Head, after.Meta.Head)
			}
			sets := newChangesets(before, after)
			gateBefore, _ := before.record(gate)
			if len(sets) != 1 {
				f.t.Fatalf("%s: %d new changesets, want one", step, len(sets))
			}
			set := sets[0]
			if set.Revision.String() != next.String() || !reflect.DeepEqual(set.Principal, ciService) || set.Kind != model.ChangesetWrite ||
				set.IdempotencyKey != ciPassKey || !reflect.DeepEqual(set.Chain, chainMarker) || len(set.Changes) != 1 || len(set.Events) != 1 {
				f.t.Fatalf("%s: decision changeset principal %+v key %q chain %v changes %d events %d", step, set.Principal, set.IdempotencyKey, set.Chain, len(set.Changes), len(set.Events))
			}
			if c := set.Changes[0]; c.Ref.ID != gate || c.Op != model.OpPatch || c.FromRevision.String() != gateBefore.Revision.String() ||
				!slices.Equal(c.ChangedPaths, []string{"/status"}) {
				f.t.Fatalf("%s: decision change %+v, want the /status patch of the gate from revision %s", step, c, gateBefore.Revision)
			}
			if e := set.Events[0]; e.Type != model.EventBeadUpdated || e.Resource.Kind != "bead" || e.Resource.Ref.ID != gate ||
				e.Index.String() != "0" || e.ChangeIndex.String() != "0" || e.Provenance.Method != gateattest.Method ||
				!reflect.DeepEqual(e.Provenance.SetBy, map[string]string{"status": gateattest.Method}) || e.Provenance.Cause.Root != ciPassKey ||
				!reflect.DeepEqual(e.Provenance.Chain, chainMarker) {
				f.t.Fatalf("%s: decision event %+v", step, e)
			}
			for _, old := range before.Records {
				now, ok := after.record(old.Ref.ID)
				if old.Kind == "bead" && old.Ref.ID != gate && (!ok || !reflect.DeepEqual(old, now)) {
					f.t.Fatalf("%s: the decision changed record %s", step, old.Ref.ID)
				}
			}
			gateAfter, _ := after.record(gate)
			doc, err := pipeline.DecodeDocument(gateAfter.Body)
			if err != nil || doc.Fields["status"] != "accepted" {
				f.t.Fatalf("%s: stored gate status %v (%v)", step, doc.Fields["status"], err)
			}
			f.requireChanges(step, before, after, map[string]string{run.ciObservationKey: "1", run.groupKey: "1", run.decisionKey: "1", run.tallyKey: "2"})
			f.requireAttestReceipt(step, ciService, ciPassKey, r, before, after)
			tally, _ := decodeCheckpoint(f, step, run.tallyKey, gateattest.DecodeTally)
			tallied := []string{}
			for _, entry := range tally.Entries {
				tallied = append(tallied, entry.Key)
			}
			if !tally.Settled || tally.DecisionKey != run.decisionKey || !slices.Equal(tallied, []string{run.observationKey, run.ciObservationKey}) {
				f.t.Fatalf("%s: the tally is not settled on the decision: settled %t decision %q entries %v", step, tally.Settled, tally.DecisionKey, tallied)
			}
			group, _ := decodeCheckpoint(f, step, run.groupKey, gateattest.DecodeGroup)
			if group.ObservationKey != run.ciObservationKey {
				f.t.Fatalf("%s: the ci_result group names %q, want the ci_pass observation", step, group.ObservationKey)
			}
		}})

	// 14. The approver reads the gate: accepted.
	run.replies["read-gate"] = f.step(call{step: s("read-gate"), by: approver, method: "bead.get", params: object{"id": object{"id": gate}}},
		want{outcome: reads, verify: func(r reply, _, _ durableState) {
			if bead := f.decodeBead(s("read-gate"), r); bead["status"] != "accepted" || bead["type"] != typeReview {
				f.t.Fatalf("%s: gate status %v type %v, want accepted review", s("read-gate"), bead["status"], bead["type"])
			}
		}})

	// 15. deploy now consumes the decision once, in its own commit.
	deployKey := k("deploy")
	run.replies["deploy"] = f.step(deployCall(s("deploy"), g.Subject, deployKey), want{outcome: writes, events: []model.DurableEventType{model.EventBeadUpdated},
		verify: func(r reply, before, after durableState) {
			step := s("deploy")
			commit := f.commitOf(r, 1)
			doc, err := pipeline.DecodeDocument(commit.Results[0].Record)
			if err != nil || commit.Results[0].Ref.ID != g.Subject || doc.Fields["status"] != "shipped" {
				f.t.Fatalf("%s: deploy result %s status %v (%v)", step, commit.Results[0].Ref.ID, doc.Fields["status"], err)
			}
			f.requireChanges(step, before, after, map[string]string{run.consumptionKey: "1"})
			sets := newChangesets(before, after)
			release, _ := before.record(g.Subject)
			run.deployPrincipal, run.deployFrom = sets[0].Principal, release.Revision
		}})

	// 16. The approver reads the release: shipped.
	run.replies["read-release"] = f.step(call{step: s("read-release"), by: approver, method: "bead.get", params: object{"id": object{"id": g.Subject}}},
		want{outcome: reads, verify: func(r reply, _, _ durableState) {
			if bead := f.decodeBead(s("read-release"), r); bead["status"] != "shipped" || bead["type"] != typeRelease {
				f.t.Fatalf("%s: release status %v type %v, want shipped release", s("read-release"), bead["status"], bead["type"])
			}
		}})

	// 17. A second deploy is refused on the wire before any consumption
	// check: the release is already shipped.
	run.replies["deploy-again"] = f.step(deployCall(s("deploy-again"), g.Subject, k("deploy-again")),
		refusal("precondition_failed").with(object{"reason": "equal_transition"}))

	// 18. The deploy's own key replays its receipt.
	deployed := run.replies["deploy"]
	run.replies["deploy-replay"] = f.step(deployCall(s("deploy-replay"), g.Subject, deployKey), want{outcome: replays, original: &deployed})

	// 19. A labelled direct call of the obligation hook, with the request
	// the pipeline built for the deploy, is refused as consumed.
	f.local(s("consume-again-direct"), routeDirectHook, func(c *check) {
		before := f.state()
		parts := v1compose.AttestParts{StepUp: h.app.StepUp(), Registry: h.app.Registry(), Store: h.store, Lease: f.lease,
			Installation: fullInstallation, Namespace: f.facts.Namespace}
		_, hook, err := h.attestation.Attest(f.ctx, parts)
		if err != nil || hook == nil {
			c.expect(false, "build the hook the constructor returns for this host's parts: %v", err)
			return
		}
		request := gatestate.ObligationRequest{
			Subject: run.subject, SubjectType: typeRelease, Action: edition2.V1DeployAction, Policy: edition2.V1DeployPolicy,
			PolicyDigest: instance.PolicyDigest, Relation: edition2.V1ReviewRelation, FromStatus: "staged", ToStatus: "shipped",
			Actor: run.deployPrincipal, SubjectRevision: run.deployFrom,
		}
		c.note("request", request)
		c.note("hook", "the gatestate.ObligationHook v1attestcompose.Attestation.Attest returns for the host's own AttestParts (StepUp, Registry, Store, Lease); the host's hook is internal to v1compose.New")
		reader := f.reader()
		locks, planErr := hook.PlanObligation(f.ctx, reader, request)
		_ = reader.Close()
		refused, typed := gateattest.RefusalOf(planErr)
		c.note("error", errorText(planErr))
		c.note("refusal", refused)
		c.expect(typed && refused.Code == "precondition_failed" && refused.Reason == "obligation_unsatisfied" && refused.Class == "consumed",
			"PlanObligation = %v (typed %t, %+v), want precondition_failed obligation_unsatisfied/consumed", planErr, typed, refused)
		c.expect(len(locks) == 0, "a refused plan returned %d locks", len(locks))
		after := f.state()
		f.recordDigests(s("consume-again-direct"), "direct-hook", before, after)
		c.expect(len(stateDiffs(before, after)) == 0, "the direct hook call changed %v", stateDiffs(before, after))
	})

	// 20. The stored decision and consumption (labelled readback).
	f.local(s("records"), routeReadback, func(c *check) {
		decision, generation := decodeCheckpoint(f, s("records"), run.decisionKey, gateattest.DecodeDecision)
		consumption, consumed := decodeCheckpoint(f, s("records"), run.consumptionKey, gateattest.DecodeConsumption)
		c.note("decision", decision)
		c.note("decision_generation", generation)
		c.note("consumption", consumption)
		c.note("consumption_generation", consumed)
		c.expect(generation == 1, "decision generation %d, want 1", generation)
		c.expect(decision.Gate.ID == gate && decision.Subject.ID == g.Subject && decision.Action == edition2.V1DeployAction &&
			decision.GateAction == edition2.V1AuthorizeAction && decision.FromStatus == "pending" && decision.ToStatus == "accepted" &&
			decision.Outcome == gateattest.OutcomeSuccess && decision.Policy == edition2.V1DeployPolicy &&
			decision.PolicyDigest == v1DeployReviewPolicyDigest && decision.WorkloadCommitment == instance.WorkloadCommitment && decision.Epoch == 1,
			"decision binding %+v", decision)
		c.expect(decision.Revision.String() == run.ciPassRevision.String() && decision.DecidedAt.Equal(run.decidedAt),
			"decision revision %s at %v, want the ci_pass commit %s at %v", decision.Revision, decision.DecidedAt, run.ciPassRevision, run.decidedAt)
		entries := []object{}
		for _, o := range decision.Observations {
			entries = append(entries, object{"key": o.Key, "actor": o.ActorKey, "statement": o.Statement, "live": o.Live})
		}
		c.expect(reflect.DeepEqual(entries, []object{
			{"key": run.observationKey, "actor": approverKey, "statement": edition2.V1ApproveStatement, "live": true},
			{"key": run.ciObservationKey, "actor": ciKey, "statement": edition2.V1PassStatement, "live": true},
		}), "decision observations %v", entries)
		c.expect(reflect.DeepEqual(decision.Leaves, []gateattest.LeafResult{
			{ID: "human_approval", Min: 1, Count: 1, Satisfied: true, Keys: []string{approverKey}},
			{ID: "verification", Min: 1, Count: 1, Satisfied: true, Keys: []string{ciKey}},
			{ID: "veto", Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
		}), "decision leaves %+v", decision.Leaves)
		// The author exclusion compares the author agent and its issuing user
		// sponsor (person_or_issuing_user_sponsor).
		c.expect(reflect.DeepEqual(decision.Exclusions, []gateattest.DecisionExclusion{{Duty: edition2.V1AuthorDuty,
			Key: "person_or_issuing_user_sponsor", Keys: []string{actorKey(model.PrincipalRef{Kind: author.Kind, ID: author.ID}), actorKey(owner)}}}),
			"decision exclusions %+v", decision.Exclusions)
		ciPrincipal, err := driver.PrincipalKey(ciService)
		c.expect(err == nil && decision.Receipt == (gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: ciPrincipal, IdempotencyKey: ciPassKey}),
			"decision receipt %+v", decision.Receipt)
		c.expect(consumed == 1, "consumption generation %d, want 1", consumed)
		bareAuthor := model.PrincipalRef{Kind: author.Kind, ID: author.ID, Sponsor: &model.PrincipalRef{Kind: owner.Kind, ID: owner.ID}}
		c.expect(consumption.Subject.ID == g.Subject && consumption.Action == edition2.V1DeployAction && consumption.Gate.ID == gate &&
			consumption.Epoch == 1 && consumption.DecisionKey == run.decisionKey && consumption.WorkloadCommitment == instance.WorkloadCommitment &&
			consumption.Method == "node.transition" && reflect.DeepEqual(consumption.Actor, bareAuthor) && !consumption.ConsumedAt.IsZero(),
			"consumption record %+v", consumption)
		f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": s("records"), "label": "readback: the stored decision and consumption (raw store)",
			"decision_key": run.decisionKey, "decision": decision, "consumption_key": run.consumptionKey, "consumption": consumption})
	})

	// 21. The owner's fence decisions per request (labelled diagnostic
	// readback of the host's trace).
	f.local(s("fence-trace"), routeReadback, func(c *check) {
		lines := []object{}
		for _, name := range []string{"approve-without-proof", "approver-ci-pass", "ci-approve", "begin", "complete", "approve", "approve-replay", "ci-pass", "deploy", "deploy-again", "deploy-replay"} {
			r := run.replies[name]
			events := h.fenceEvents(r.nonce)
			kinds := eventKinds(events)
			var begin *publication.Event
			for i := range events {
				if events[i].Kind == publication.EventCommitBegin {
					begin = &events[i]
				}
			}
			line := object{"step": s(name), "owner_request": r.nonce, "fence_events": kinds}
			if begin != nil {
				line["commit_intent"] = object{"method": begin.Method, "keys": begin.Keys}
			}
			lines = append(lines, line)
			c.expect(r.nonce != "", "%s: no owner request identity", name)
			switch name {
			case "approve", "ci-pass":
				by := map[string]model.PrincipalRef{"approve": approver, "ci-pass": ciService}[name]
				c.expect(subsequence(kinds, publication.EventCommitChecked, publication.EventCommitBegin, publication.EventCommitted),
					"%s: fence events %v, want commit_checked, commit_begin, committed in order", name, kinds)
				c.expect(begin != nil && begin.Method == gateattest.Method && reflect.DeepEqual(begin.Keys, []publication.Key{publication.CredentialKey(h.ids[by.ID].token)}),
					"%s: commit intent %+v, want method %s with the caller's credential key", name, begin, gateattest.Method)
			case "approve-without-proof", "approver-ci-pass", "ci-approve", "approve-replay":
				c.expect(begin == nil, "%s: a refused or replayed gate.attest began a commit: %v", name, kinds)
			}
		}
		status := h.app.Fence().Status()
		c.note("requests", lines)
		c.note("fence_status", status)
		c.expect(!status.Latched && h.app.Fence().Serving(), "fence latched %t serving %t", status.Latched, h.app.Fence().Serving())
		f.record("fence.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": s("fence-trace"), "requests": lines, "status": status})
	})
	return run
}

// subsequence reports whether want appears in got in order.
func subsequence(got []string, want ...string) bool {
	i := 0
	for _, kind := range got {
		if i < len(want) && kind == want[i] {
			i++
		}
	}
	return i == len(want)
}

// errorText is the error's message, or "".
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return strings.TrimSpace(err.Error())
}

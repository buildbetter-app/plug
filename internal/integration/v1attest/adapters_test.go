package v1attest_test

import (
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// attestFixture is the per-cell attestation fixture of one engine. It owns
// the state that is fixture authority rather than store state (the explicit
// permit tuples, the admission fence with its stop set and trace, and the
// controllable clock), so that state survives a cold reopen, and it composes
// a fresh gate.attest extension for every bind of the host.
type attestFixture struct {
	clock   *fixtureClock
	permits *permitTuples
	fence   *admissionFence
	// races is the AT4-replay-race window hook; nil (no hook, no wrapper)
	// on every other cell.
	races *raceHooks

	mu         sync.Mutex
	ext        *authzrpc.AttestExtension
	binds      int
	principals map[string]principalRecord
	instances  map[string]gatestate.Instance
}

func newAttestFixture() *attestFixture {
	return &attestFixture{
		clock: &fixtureClock{}, permits: newPermitTuples(), fence: newAdmissionFence(),
		principals: map[string]principalRecord{}, instances: map[string]gatestate.Instance{},
	}
}

// extension returns a new unbound gate.attest extension whose ports factory
// composes the labelled test adapters over the live host binding.
func (fx *attestFixture) extension() (authzrpc.HostExtension, error) {
	ext, err := authzrpc.NewAttestExtension(fx.ports)
	if err != nil {
		return nil, err
	}
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.ext = ext
	return ext, nil
}

// writer is the writer bound by the current extension, for diagnostics.
func (fx *attestFixture) writer() *gateattest.Writer {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.ext.Writer()
}

// ports is the AttestPortsFactory: test adapters for principals, presence,
// the attest permit, the fence, sealed instances and the clock; the real
// fixed chain for visibility; and the production policy registry, gate node
// and checkpoint storage over the host's own store and ontology. On the
// AT4-replay-race cell only, the checkpoint storage sits behind a labelled
// pass-through (raceStorage) that forwards every call unchanged and can
// hold one armed Peek in its race window.
func (fx *attestFixture) ports(b *authzrpc.HostBinding) (gateattest.Ports, error) {
	if b == nil || b.Checker == nil || b.Ontology == nil {
		return gateattest.Ports{}, errors.New("attest fixture: the host binding lacks its checker or ontology")
	}
	checkpoints, ok := b.Store.(driver.CheckpointStore)
	if !ok {
		return gateattest.Ports{}, driver.ErrUnsupported
	}
	production, err := gateattest.NewCheckpointStorage(b.Store)
	if err != nil {
		return gateattest.Ports{}, err
	}
	var storage gateattest.Storage = production
	if fx.races != nil {
		storage = &raceStorage{Storage: production, races: fx.races}
	}
	acl, err := aclFence(b.Namespace)
	if err != nil {
		return gateattest.Ports{}, err
	}
	fx.mu.Lock()
	fx.binds++
	fx.mu.Unlock()
	return gateattest.Ports{
		Principals: &fixturePrincipals{store: checkpoints, races: fx.races},
		Presence:   &fixturePresence{store: checkpoints},
		Authority:  &fixtureAuthority{checker: b.Checker, acl: acl, permits: fx.permits},
		Fence:      fx.fence,
		Instances:  &fixtureInstances{store: checkpoints},
		Policies:   gateattest.DeployReviewPolicies(),
		GateNode:   gateattest.RecordGateNode{SortKey: b.Ontology.ReadySortKey},
		Storage:    storage,
		Clock:      fx.clock.Now,
	}, nil
}

// principalSpec is one fixture principal of PLAN.md section 5.
type principalSpec struct {
	actor         model.PrincipalRef
	issuer        string
	principalType string
	employment    string // empty: no employment field
	member        bool
	inactive      string // non-empty: registered inactive with this reason
	statements    []string
}

// fixturePrincipalSpecs lists every registered fixture principal. The
// attest permit tuples are explicit per (actor, statement); user:outsider
// and agent:hidden hold none.
func fixturePrincipalSpecs() []principalSpec {
	approve := []string{gateattest.StatementApprove}
	ci := []string{gateattest.StatementCIPass, gateattest.StatementCIFail}
	human := func(actor model.PrincipalRef, employment string, statements []string) principalSpec {
		return principalSpec{actor: actor, issuer: gateattest.IssuerPeople, principalType: gateattest.PrincipalTypeHuman, employment: employment, statements: statements}
	}
	service := func(actor model.PrincipalRef, principalType string, member bool, statements []string) principalSpec {
		return principalSpec{actor: actor, issuer: gateattest.IssuerBuild, principalType: principalType, member: member, statements: statements}
	}
	retiredSpec := human(retired(), gateattest.EmploymentCurrent, approve)
	retiredSpec.inactive = "retired"
	return []principalSpec{
		human(author(), gateattest.EmploymentCurrent, approve),
		human(reviewer(), gateattest.EmploymentCurrent, approve),
		human(reviewer2(), gateattest.EmploymentCurrent, approve),
		human(outsider(), gateattest.EmploymentCurrent, nil),
		retiredSpec,
		human(former(), "former", approve),
		service(ciService(), gateattest.PrincipalTypeCIVerifier, true, ci),
		service(ciService2(), gateattest.PrincipalTypeCIVerifier, true, ci),
		service(ciOutside(), gateattest.PrincipalTypeCIVerifier, false, []string{gateattest.StatementCIPass}),
		service(builder(), "builder", true, []string{gateattest.StatementCIPass}),
		{actor: hiddenAgent(), issuer: gateattest.IssuerPeople, principalType: "agent"},
	}
}

// record builds the registry record of one spec. Every fact is fixture
// data: node, subject and credential names are derived from the actor, and
// every generation starts at 1.
func (s principalSpec) record(expires time.Time) principalRecord {
	segment := frame(s.actor.Kind, s.actor.ID)[:24]
	r := principalRecord{
		Actor: bareRef(s.actor), Installation: installation, Issuer: s.issuer, Subject: "subject-" + segment,
		Principal: nodeRef("principal-" + segment), PrincipalType: s.principalType, CredentialID: "credential-" + segment,
		CredentialGeneration: 1, BindingGeneration: 1, IssuerGeneration: 1, NodeGeneration: 1, SessionGeneration: 1,
		ExpiresAt: expires.UTC(), Fields: map[string]string{}, MemberOf: []model.Ref{}, Active: s.inactive == "", Reason: s.inactive,
	}
	if s.actor.Sponsor != nil {
		sponsor := bareRef(*s.actor.Sponsor)
		r.Sponsor, r.SponsorGeneration = &sponsor, 1
	}
	if s.employment != "" {
		r.Fields[gateattest.FieldEmployment] = s.employment
	}
	if s.member {
		r.MemberOf = []model.Ref{nodeRef(gateattest.ReleaseTeamID)}
	}
	return r
}

// registerPrincipals writes every fixture principal's registry record in
// one labelled checkpoint fixture write and grants its explicit permit
// tuples on review gates of the fixture project.
func (h *host) registerPrincipals(t testing.TB, step string, fx *attestFixture) {
	t.Helper()
	expires := fx.clock.Now().Add(12 * time.Hour)
	payloads := map[string][]byte{}
	var keys []string
	var summary []object
	for _, spec := range fixturePrincipalSpecs() {
		r := spec.record(expires)
		payload, err := encodePrincipal(r)
		check(t, err)
		key := principalKeyOf(spec.actor)
		payloads[key] = payload
		keys = append(keys, key)
		fx.mu.Lock()
		fx.principals[actorKeyOf(spec.actor)] = r
		fx.mu.Unlock()
		entry := object{"actor": actorKeyOf(spec.actor), "key": key, "issuer": r.Issuer, "principal_type": r.PrincipalType,
			"fields": r.Fields, "member_of": r.MemberOf, "active": r.Active, "reason": r.Reason, "sponsor": nil}
		if r.Sponsor != nil {
			entry["sponsor"] = actorKeyOf(*r.Sponsor)
		}
		summary = append(summary, entry)
	}
	h.writeCheckpoints(t, step, checkpointFixture{
		Label: "principal registry (test adapter facts)", Update: keys,
		Stage: func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
			for key, cp := range current {
				if cp.Generation != 0 {
					return nil, errors.New("principal registry key " + key + " already exists")
				}
			}
			return payloads, nil
		},
	})
	var tuples []object
	for _, spec := range fixturePrincipalSpecs() {
		for _, statement := range spec.statements {
			tuple := permitTuple{Actor: actorKeyOf(spec.actor), GateType: gateattest.ReviewGateType, Project: project, Statement: statement, Issuer: spec.issuer}
			fx.permits.grant(tuple)
			tuples = append(tuples, object{"actor": tuple.Actor, "gate_type": tuple.GateType, "project": tuple.Project, "statement": tuple.Statement, "issuer": tuple.Issuer})
		}
	}
	h.rec.fixture(t, h.cell, step, "test adapter principal registry and explicit attest permit tuples (no permit-all; unlisted tuples deny)", object{
		"principals": summary, "permit_tuples": tuples, "expires_at": expires.UTC(),
	})
}

// workloadCommitment is the sealed workload digest of a release gate: the
// SHA-256 of the RFC 8785 form of {action, artifact_digest, gate, subject}
// (members in code-point order; every value is plain ASCII, so the compact
// encoding below is that form).
func workloadCommitment(subject, gate string, artifact string) string {
	data, err := json.Marshal(struct {
		Action         string `json:"action"`
		ArtifactDigest string `json:"artifact_digest"`
		Gate           string `json:"gate"`
		Subject        string `json:"subject"`
	}{"deploy", artifact, gate, subject})
	if err != nil {
		panic(err)
	}
	return sha256Hex(data)
}

// sealGate seals one deploy_review instance (epoch 1) for gate on subject,
// authored by author, with its subject index, as one labelled checkpoint
// fixture write in the ordinary track's layout. A nil sponsor is an explicit
// sponsor absence.
func (h *host) sealGate(t testing.TB, step string, fx *attestFixture, gateID, subjectID string, author model.PrincipalRef, sponsor *model.PrincipalRef) gatestate.Instance {
	t.Helper()
	duty := gatestate.Duty{Name: gateattest.DutySubjectAuthor, Actor: bareRef(author), SponsorPresent: sponsor != nil}
	if sponsor != nil {
		s := bareRef(*sponsor)
		duty.Sponsor = &s
	}
	return h.sealInstance(t, step, fx, gateID, subjectID, []gatestate.Duty{duty},
		"sealed instance written as the ordinary track would at subject creation",
		object{"author": actorKeyOf(author), "sponsor_present": sponsor != nil})
}

// sealInstance seals one deploy_review instance (epoch 1) for gate on
// subject with exactly duties, and its subject index, as one labelled
// checkpoint fixture write in the ordinary track's layout. label and
// describe name the fixture's shape in the evidence.
func (h *host) sealInstance(t testing.TB, step string, fx *attestFixture, gateID, subjectID string, duties []gatestate.Duty, label string, describe object) gatestate.Instance {
	t.Helper()
	subject, ok := h.beads[subjectID]
	if !ok {
		t.Fatalf("%s: subject %s was not seeded", step, subjectID)
	}
	if _, ok := h.beads[gateID]; !ok {
		t.Fatalf("%s: gate %s was not seeded", step, gateID)
	}
	digest, ok := gateattest.DeployReviewPolicies().Digest(gateattest.DeployReviewPolicy)
	if !ok {
		t.Fatalf("%s: deploy_review is not registered", step)
	}
	artifact, _ := subject.Fields["artifact_digest"].(string)
	instance := gatestate.Instance{
		Gate: nodeRef(gateID), Subject: nodeRef(subjectID), Action: "deploy", Policy: gateattest.DeployReviewPolicy,
		PolicyDigest: digest, Epoch: 1, WorkloadCommitment: workloadCommitment(subjectID, gateID, artifact),
		Duties: duties, CreationRevision: model.Natural64(subject.Revision),
	}
	instanceBytes, err := instancePayload(instance)
	check(t, err)
	indexBytes, err := subjectIndexPayload(subjectIndex{Subject: nodeRef(subjectID), Bindings: []subjectBinding{{Action: "deploy", Gate: nodeRef(gateID), Epoch: 1}}})
	check(t, err)
	instanceKey, subjectKey := instanceKeyOf(instance.Gate), subjectKeyOf(instance.Subject)
	h.writeCheckpoints(t, step, checkpointFixture{
		Label:  "sealed deploy_review instance and subject index of " + gateID + " (ordinary-track layout, frozen gatestate codec)",
		Update: []string{instanceKey, subjectKey},
		Stage: func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
			if current[instanceKey].Generation != 0 || current[subjectKey].Generation != 0 {
				return nil, errors.New("gate " + gateID + " is already sealed")
			}
			return map[string][]byte{instanceKey: instanceBytes, subjectKey: indexBytes}, nil
		},
	})
	fx.mu.Lock()
	fx.instances[gateID] = instance
	fx.mu.Unlock()
	data := object{
		"gate": gateID, "subject": subjectID, "action": instance.Action, "policy": instance.Policy, "policy_digest": digest,
		"epoch": instance.Epoch, "workload_commitment": instance.WorkloadCommitment,
		"creation_revision": subject.Revision, "instance_key": instanceKey, "subject_key": subjectKey,
	}
	for name, value := range describe {
		data[name] = value
	}
	h.rec.fixture(t, h.cell, step, label, data)
	return instance
}

// attestParams builds gate.attest params with an optional fixture challenge.
func attestParams(gate string, statement, key, challenge string) object {
	params := object{"ref": object{"id": gate}, "epoch": 1, "statement": statement, "_meta": object{"idempotencyKey": key}}
	if challenge != "" {
		params["humanPresence"] = object{"mode": gateattest.PresenceModeVerifiedOperation, "challengeId": challenge}
	}
	return params
}

// confirmChallenge seeds one fixture-confirmed challenge bound to exactly
// the request p will send: the method, params (without humanPresence and
// _meta), idempotency key, gate statement with its sealed digests, actor and
// credential. It is labelled fixture seeding: the production WebAuthn
// verifier is the presence leaf's cell.
func (h *host) confirmChallenge(t testing.TB, step string, fx *attestFixture, id string, p model.PrincipalRef, params object, lifetime time.Duration) string {
	t.Helper()
	if lifetime > maxChallengeLifetime {
		t.Fatalf("%s: a challenge lives at most %s", step, maxChallengeLifetime)
	}
	ref, _ := params["ref"].(object)
	gateID, _ := ref["id"].(string)
	statement, _ := params["statement"].(string)
	meta, _ := params["_meta"].(object)
	key, _ := meta["idempotencyKey"].(string)
	fx.mu.Lock()
	instance, sealed := fx.instances[gateID]
	record, registered := fx.principals[actorKeyOf(p)]
	fx.mu.Unlock()
	if !sealed || !registered {
		t.Fatalf("%s: challenge %s needs a sealed gate and a registered principal", step, id)
	}
	raw, err := json.Marshal(params)
	check(t, err)
	binding, err := presenceBinding(gateattest.PresenceRequest{
		Method: gateattest.Method, Params: raw, IdempotencyKey: key,
		Gate: gateattest.PresenceGate{Ref: nodeRef(gateID), Epoch: 1, Statement: statement,
			PolicyDigest: instance.PolicyDigest, WorkloadDigest: instance.WorkloadCommitment},
		Caller: gateattest.Caller{Actor: p, CredentialID: record.CredentialID},
	})
	check(t, err)
	now := fx.clock.Now()
	payload, err := encodeChallenge(challengeRecord{Actor: actorKeyOf(p), BindingDigest: binding, State: challengeConfirmed,
		IssuedAt: now, ConfirmedAt: now, ExpiresAt: now.Add(lifetime)})
	check(t, err)
	challengeKey := challengeKeyOf(id)
	h.writeCheckpoints(t, step, checkpointFixture{
		Label: "fixture-confirmed presence challenge", Update: []string{challengeKey},
		Stage: func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
			if current[challengeKey].Generation != 0 {
				return nil, errors.New("challenge already exists")
			}
			return map[string][]byte{challengeKey: payload}, nil
		},
	})
	h.rec.fixture(t, h.cell, step, "fixture-confirmed presence challenge bound to one exact request (no WebAuthn assertion; single use and binding are enforced in the writer's transaction)", object{
		"challenge_key": challengeKey, "actor": actorKeyOf(p), "gate": gateID, "statement": statement,
		"idempotency_key": key, "binding_digest": binding, "expires_at": now.Add(lifetime).UTC(),
	})
	return challengeKey
}

// newAttestHost is a fixed host with the gate.attest extension composed from
// the test adapters, the principal registry, the explicit permit tuples and
// the sealed gates review-1 (release-1, authored by user:author with
// explicit sponsor absence) and review-s (release-s, authored by
// agent:author-bot sponsored by user:reviewer).
func newAttestHost(t *testing.T, e engine, rec *recorder, cell string) (*host, *attestFixture) {
	t.Helper()
	return newAttestHostWith(t, e, rec, cell, newAttestFixture())
}

// newAttestHostWith is newAttestHost over a prepared fixture.
func newAttestHostWith(t *testing.T, e engine, rec *recorder, cell string, fx *attestFixture) (*host, *attestFixture) {
	t.Helper()
	h := newHost(t, e, rec, cell, hostConfig{Attest: fx})
	h.registerPrincipals(t, "seed-principals", fx)
	h.sealGate(t, "seal-review-1", fx, "review-1", "release-1", author(), nil)
	bot := authorBot()
	h.sealGate(t, "seal-review-s", fx, "review-s", "release-s", bot, bot.Sponsor)
	return h, fx
}

// attestResult decodes a gate.attest result strictly.
func attestResult(t testing.TB, step string, r rpcResult) gateattest.AttestResult {
	t.Helper()
	requireResult(t, step, r)
	result, err := gateattest.DecodeResult(r.Result)
	if err != nil {
		t.Fatalf("%s: the result is not a gate.attest result: %v (%s)", step, err, r.Result)
	}
	return result
}

// requireRefusal requires an error with code and every listed detail.
func requireRefusal(t testing.TB, step string, r rpcResult, code string, details object) {
	t.Helper()
	if r.Error == nil || r.Code != code || len(r.Result) != 0 {
		t.Fatalf("%s: want %s %v, got HTTP %d %s", step, code, details, r.Status, redactText(string(r.Response)))
	}
	for name, want := range details {
		if r.Details[name] != want {
			t.Fatalf("%s: want details.%s=%v, got %s", step, name, want, string(r.Error.Data.Details))
		}
	}
}

// checkpointReadback loads one gate checkpoint as labelled readback and
// strictly decodes it with decode.
func checkpointReadback[T any](t testing.TB, h *host, step, key string, decode func([]byte) (T, error)) (T, uint64) {
	t.Helper()
	cp := h.loadCheckpoint(t, step, key)
	var zero T
	if cp.Generation == 0 {
		return zero, 0
	}
	value, err := decode(cp.Payload)
	if err != nil {
		t.Fatalf("%s: checkpoint %s does not decode: %v", step, key, err)
	}
	return value, cp.Generation
}

func decodeChallenge(payload []byte) (challengeRecord, error) {
	var r challengeRecord
	err := decodeFixture(payload, challengeRecordKind, &r)
	return r, err
}

// TestAT0Adapters is the adapter smoke cell. On each engine it composes the
// gate.attest extension from the labelled test adapters on the stock fixed
// host and proves, through the public loopback route and labelled readback:
//   - service:ci's ci_pass on review-1 is a pending observation: head
//     unchanged, only checkpoints and the receipt changed, the observation,
//     tally and exclusive-group claim are readable, and the commit ran
//     behind exactly one fence admission (begin, acquire, committed);
//   - user:reviewer2's present approval on review-s consumes its
//     fixture-confirmed challenge exactly once inside the writer's commit;
//   - the same ci_pass request replays its original bytes and writes
//     nothing;
//   - the real fixed chain decides visibility: user:outsider (visible, no
//     permit) is forbidden and agent:hidden (invisible, no permit) is not
//     found, each with nothing written;
//   - the engine events reader still reads the whole log.
func TestAT0Adapters(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		rec.cell(t, "AT0-adapters", "gate.attest over loopback HTTP JSON-RPC through the gate.attest host extension and labelled test adapters", func(t *testing.T) {
			h, fx := newAttestHost(t, e, rec, "AT0-adapters")
			seeded := h.digest(t, "seeded")
			if seeded.Head != 5 {
				t.Fatalf("seeded fixture: want head 5, got %d", seeded.Head)
			}
			before, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: %s", redactText(err.Error()))
			}

			// 1. A pending ci_pass by a CP7-invisible but permitted service.
			ciKey := idempotencyKey("AT0-adapters/" + e.name + "/ci_pass")
			ciParams := attestParams("review-1", gateattest.StatementCIPass, ciKey, "")
			first := h.call(t, "ci-pass", ciService(), gateattest.Method, ciParams)
			pending := attestResult(t, "ci-pass", first)
			observationKey, err := gateattest.ObservationKey(nodeRef("review-1"), 1, actorKeyOf(ciService()), gateattest.StatementCIPass)
			check(t, err)
			if pending.Status != gateattest.StatusPending || pending.Decision != nil || pending.Revision.String() != "5" ||
				pending.Observation.Key != observationKey || pending.Observation.Presence ||
				len(pending.Observation.Leaves) != 1 || pending.Observation.Leaves[0] != gateattest.LeafVerification || first.Replayed {
				t.Fatalf("ci-pass: unexpected result %s", first.Result)
			}
			afterCI := h.digest(t, "after-ci-pass")
			h.assertCheckpointOnly(t, "ci-pass", "a graph publication by the pending observation's CommitNoop", seeded, afterCI, true)
			observation, generation := checkpointReadback(t, h, "ci-pass-observation", observationKey, gateattest.DecodeObservation)
			if generation != 1 || observation.ActorKey != actorKeyOf(ciService()) || observation.Identity.Issuer != gateattest.IssuerBuild ||
				observation.Receipt.IdempotencyKey != ciKey || observation.Presence != nil {
				t.Fatalf("ci-pass: observation readback generation %d %+v", generation, observation)
			}
			tallyKey, err := gateattest.TallyKey(nodeRef("review-1"), 1)
			check(t, err)
			tally, generation := checkpointReadback(t, h, "ci-pass-tally", tallyKey, gateattest.DecodeTally)
			if generation != 1 || len(tally.Entries) != 1 || tally.Settled || tally.Entries[0].Key != observationKey {
				t.Fatalf("ci-pass: tally readback generation %d %+v", generation, tally)
			}
			groupKey, err := gateattest.GroupKey(nodeRef("review-1"), 1, actorKeyOf(ciService()), gateattest.GroupCIResult)
			check(t, err)
			if group, generation := checkpointReadback(t, h, "ci-pass-group", groupKey, gateattest.DecodeGroup); generation != 1 || group.ObservationKey != observationKey {
				t.Fatalf("ci-pass: exclusive group readback generation %d %+v", generation, group)
			}
			if trace := fx.fence.events(1); !slices.Equal(trace, []string{"begin", "acquire", "committed"}) || fx.fence.count() != 1 {
				t.Fatalf("ci-pass: fence trace %v (tickets %d)", trace, fx.fence.count())
			}
			h.rec.readback(t, h.cell, "ci-pass-fence", "admission fence trace of the pending commit", object{
				"ticket": 1, "events": fx.fence.events(1), "intent_terminal": fx.fence.intent(1).Terminal,
			})

			// 2. A present approval consumes its fixture-confirmed challenge.
			approveKey := idempotencyKey("AT0-adapters/" + e.name + "/approve-s")
			approveParams := attestParams("review-s", gateattest.StatementApprove, approveKey, "at0-adapters-review-s")
			challengeKey := h.confirmChallenge(t, "confirm-challenge", fx, "at0-adapters-review-s", reviewer2(), approveParams, 5*time.Minute)
			beforeApprove := h.digest(t, "before-approve")
			approved := attestResult(t, "approve", h.call(t, "approve", reviewer2(), gateattest.Method, approveParams))
			if approved.Status != gateattest.StatusPending || approved.Decision != nil || !approved.Observation.Presence ||
				len(approved.Observation.Leaves) != 1 || approved.Observation.Leaves[0] != gateattest.LeafHumanApproval {
				t.Fatalf("approve: unexpected result %+v", approved)
			}
			afterApprove := h.digest(t, "after-approve")
			h.assertCheckpointOnly(t, "approve", "a graph publication by the pending observation's CommitNoop", beforeApprove, afterApprove, true)
			challenge, generation := checkpointReadback(t, h, "approve-challenge", challengeKey, decodeChallenge)
			if generation != 2 || challenge.State != challengeConsumed || challenge.ConsumedAt == nil {
				t.Fatalf("approve: challenge readback generation %d %+v", generation, challenge)
			}
			approveObservationKey, err := gateattest.ObservationKey(nodeRef("review-s"), 1, actorKeyOf(reviewer2()), gateattest.StatementApprove)
			check(t, err)
			approveObservation, _ := checkpointReadback(t, h, "approve-observation", approveObservationKey, gateattest.DecodeObservation)
			if p := approveObservation.Presence; p == nil || p.ChallengeKey != challengeKey || p.BindingDigest != challenge.BindingDigest || p.Verifier != challengeVerifier {
				t.Fatalf("approve: observation presence receipt %+v", approveObservation.Presence)
			}

			// 3. The same ci_pass request replays its original bytes.
			replay := h.call(t, "ci-pass-replay", ciService(), gateattest.Method, ciParams)
			h.assertReplayBytes(t, "ci-pass-replay", first, replay)
			afterReplay := h.digest(t, "after-ci-pass-replay")
			h.assertZeroWrite(t, "ci-pass-replay", "a write on the replay path", afterApprove, afterReplay)

			// 4. Visibility comes from the real fixed chain.
			forbidden := h.call(t, "outsider", outsider(), gateattest.Method, attestParams("review-1", gateattest.StatementApprove, idempotencyKey("AT0-adapters/"+e.name+"/outsider"), ""))
			requireRefusal(t, "outsider", forbidden, string(gateattest.CodeForbidden), object{"reason": string(gateattest.ReasonAttestPermit)})
			hidden := h.call(t, "hidden", hiddenAgent(), gateattest.Method, attestParams("review-1", gateattest.StatementApprove, idempotencyKey("AT0-adapters/"+e.name+"/hidden"), ""))
			requireRefusal(t, "hidden", hidden, string(gateattest.CodeNotFound), nil)
			unknown := h.call(t, "unknown", reviewer(), gateattest.Method, attestParams("v1attest-missing", gateattest.StatementApprove, idempotencyKey("AT0-adapters/"+e.name+"/unknown"), ""))
			requireRefusal(t, "unknown", unknown, string(gateattest.CodeNotFound), nil)
			if hidden.Error.Message != unknown.Error.Message || hidden.Error.Data.Hint != unknown.Error.Data.Hint || string(hidden.Error.Data.Details) != string(unknown.Error.Data.Details) {
				t.Fatalf("hidden: a hidden gate is distinguishable from an unknown one: %s vs %s", redactText(string(hidden.Response)), redactText(string(unknown.Response)))
			}
			afterRefusals := h.digest(t, "after-refusals")
			h.assertZeroWrite(t, "refusals", "a write on a refused attestation", afterReplay, afterRefusals)
			if fx.fence.count() != 2 {
				t.Fatalf("refusals: %d fence admissions began, want 2 (one per accepted observation)", fx.fence.count())
			}

			// 5. The engine events reader still reads the whole log.
			after, err := h.eventsDiagnostic(t, "events-after")
			if err != nil {
				t.Fatalf("events-after: the engine events reader failed after the attestations: %s", redactText(err.Error()))
			}
			if len(after) != len(before) {
				t.Fatalf("events-after: pending observations must publish no event: %d -> %d events", len(before), len(after))
			}
			h.rec.readback(t, h.cell, "summary", "AT0 adapters outcome", object{
				"engine": e.name, "head": afterRefusals.Head, "receipts": afterRefusals.Receipts, "checkpoints": afterRefusals.Checkpoints,
				"fence_tickets": fx.fence.count(), "binds": fx.binds, "events": len(after), "permit_tuples": len(fx.permits.list()),
			})
		})
	})
}

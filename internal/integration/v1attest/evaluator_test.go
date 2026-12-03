package v1attest_test

import (
	"bytes"
	"net/http"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The AT1-evaluator cell has two halves. The pure vectors run in
// internal/core/gateattest (TestAT1, evidence v1-attest/pure): literal
// inputs and outputs of the strict policy decoder, Admit and Evaluate. This
// file is their engine projection: on each engine, every group the V1
// deploy_review policy can express goes through the public gate.attest
// route, and the pure Admit and Evaluate are recomputed over labelled
// readback of what the writer stored (registry facts, sealed duties, tally
// entries, sealed decisions). A sub-cell passes only when the public
// outcome, the stored records, the literal expectation written here and the
// pure recomputation all agree.

// at1Subcells lists the sub-cells of the AT1-evaluator engine projection in
// execution and report order, each with the pure vectors it projects. The
// sub-cells that deactivate a principal run last, ordered so that no later
// sub-cell needs a principal an earlier one deactivated.
func at1Subcells() []string {
	return []string{
		"success",               // 01.1, 01.2
		"insufficient-count",    // 02.1, 02.2, 02.3
		"veto-precedence",       // 03.2
		"veto-alone",            // 04.1
		"exclusion-by-actor",    // 05.1
		"exclusion-by-sponsor",  // 06.1, 06.2
		"non-sponsor-admitted",  // 07.1, 07.2
		"distinct-keys",         // group 8 under the sealed V1 policy (min 1)
		"presence-required",     // 09.1, 09.2, 09.3, 09.4
		"ineligibility-classes", // 12.1-12.6 and the writer's inactive class
		"lapsed-positive",       // 10.1, 10.2
		"lapsed-veto-sticky",    // 11.1
	}
}

// at1Projection maps each sub-cell to the pure vector IDs it projects.
func at1Projection() map[string][]string {
	return map[string][]string{
		"success":               {"01.1", "01.2"},
		"insufficient-count":    {"02.1", "02.2", "02.3"},
		"veto-precedence":       {"03.2"},
		"veto-alone":            {"04.1"},
		"exclusion-by-actor":    {"05.1"},
		"exclusion-by-sponsor":  {"06.1", "06.2"},
		"non-sponsor-admitted":  {"07.1", "07.2"},
		"distinct-keys":         {"08.1", "08.2", "08.3"},
		"presence-required":     {"09.1", "09.2", "09.3", "09.4"},
		"ineligibility-classes": {"12.1", "12.2", "12.3", "12.4", "12.5", "12.6"},
		"lapsed-positive":       {"10.1", "10.2"},
		"lapsed-veto-sticky":    {"11.1"},
	}
}

// at1PureOnly names the pure AT1 vectors this projection cannot express
// through the public route under V1, and why. The cell records the list so
// its coverage claim is literal: these vectors pass in the pure half only.
func at1PureOnly() []object {
	return []object{
		{"vectors": []string{"03.1", "11.2"}, "why": "a veto evaluated together with a held success tree: through the public route the first satisfying submission settles the epoch, so the success tree never holds before a later veto is evaluated"},
		{"vectors": []string{"05.2", "07.3", "12.7", "12.8"}, "why": "policy variants (exclusion key actor, relation collapse, a declared statement no leaf counts): the sealed V1 registry holds deploy_review only"},
		{"vectors": []string{"05.3"}, "why": "caveats on the author's principal: the fixture API keys authenticate bare principals"},
		{"vectors": []string{"08.1", "08.2", "08.3"}, "why": "the min-2 design policy itself: the V1 registry seals human_approval.min 1, so distinct-keys projects the group as two distinct counted keys and the duplicate refusal that keeps one key from counting twice"},
		{"vectors": []string{"13.*"}, "why": "decoder refusals: no public route accepts policy text; the registry decodes deploy_review once at construction"},
	}
}

// offsite is a fixture human registered at another installation (the 12.5
// projection); it is registered only by the AT1-evaluator cell.
func offsite() model.PrincipalRef { return userRef("offsite") }

// stagingInstallation is the other installation offsite is registered at.
const stagingInstallation = "staging"

// deployReviewPolicy is the policy the writer evaluates: the production
// registry's deploy_review at its sealed digest.
func deployReviewPolicy(t testing.TB) gateattest.Policy {
	t.Helper()
	registry := gateattest.DeployReviewPolicies()
	digest, ok := registry.Digest(gateattest.DeployReviewPolicy)
	if !ok {
		t.Fatal("deploy_review is not registered")
	}
	policy, ok := registry.Policy(gateattest.DeployReviewPolicy, digest)
	if !ok {
		t.Fatal("deploy_review does not resolve at its sealed digest")
	}
	return policy
}

// at1Leaf is the expected result of one deploy_review leaf (each has min 1)
// counted by exactly the given principals' actor keys.
func at1Leaf(id string, counted ...model.PrincipalRef) gateattest.LeafResult {
	keys := make([]string, 0, len(counted))
	for _, p := range counted {
		keys = append(keys, actorKeyOf(p))
	}
	sort.Strings(keys)
	return gateattest.LeafResult{ID: id, Min: 1, Count: len(keys), Satisfied: len(keys) >= 1, Keys: keys}
}

// talliedView is the evidence form of evaluator inputs.
func talliedView(in []gateattest.Tallied) []object {
	out := make([]object, len(in))
	for i, o := range in {
		out[i] = object{"key": o.Key, "statement": o.Statement, "leaves": o.Leaves, "live": o.Live}
	}
	return out
}

// admissionView is the evidence form of an admission.
func admissionView(a gateattest.Admission) object {
	view := object{"statement": a.Statement, "leaves": a.Leaves, "adverse": a.Adverse,
		"requires_presence": a.RequiresPresence, "needs_presence": a.NeedsPresence, "admitted": a.Admitted()}
	if a.Refusal != nil {
		view["refusal"] = object{"class": a.Refusal.Class, "leaf": a.Refusal.Leaf}
	}
	return view
}

func (h *host) checkpoints(t testing.TB) driver.CheckpointStore {
	t.Helper()
	store, ok := h.store.(driver.CheckpointStore)
	if !ok {
		t.Fatal("the store lacks checkpoints")
	}
	return store
}

// entryLiveness re-resolves the liveness of each recorded entry now, through
// the principals test adapter's planning read (Contributor: active,
// unexpired, same identity binding), the read the writer makes for an
// earlier contributor. It is labelled readback of the registry.
func (h *host) entryLiveness(t testing.TB, fx *attestFixture, entries []gateattest.TallyEntry) ([]bool, []object) {
	t.Helper()
	principals := &fixturePrincipals{store: h.checkpoints(t)}
	now := fx.clock.Now()
	live := make([]bool, len(entries))
	views := make([]object, len(entries))
	for i, e := range entries {
		c, err := principals.Contributor(h.ctx, e.Identity, now)
		check(t, err)
		live[i] = c.Active && now.Before(c.ExpiresAt)
		views[i] = object{"key": e.Key, "actor": e.ActorKey, "statement": e.Statement, "adverse": e.Adverse, "active": c.Active, "reason": c.Reason, "live": live[i]}
	}
	return live, views
}

// requirePureDecision recomputes a sealed decision with the pure evaluator:
// gateattest.Evaluate over the decision's own recorded observations, each
// with the liveness the writer recorded at settlement, must give exactly the
// stored outcome and per-leaf results.
func (h *host) requirePureDecision(t testing.TB, step string, policy gateattest.Policy, decision gateattest.Decision) {
	t.Helper()
	tallied := make([]gateattest.Tallied, len(decision.Observations))
	for i, o := range decision.Observations {
		tallied[i] = o.TallyEntry.Tallied(o.Live)
	}
	got, err := gateattest.Evaluate(policy, tallied)
	equal := err == nil && got.Outcome == decision.Outcome && reflect.DeepEqual(got.Leaves, decision.Leaves)
	data := object{"inputs": talliedView(tallied), "pure_outcome": got.Outcome, "pure_leaves": got.Leaves,
		"stored_outcome": decision.Outcome, "stored_leaves": decision.Leaves, "equal": equal}
	if err != nil {
		data["error"] = err.Error()
	}
	h.rec.readback(t, h.cell, step, "pure gateattest.Evaluate over the sealed decision's recorded observations (decision read back from the engine's checkpoint plane)", data)
	if !equal {
		t.Fatalf("%s: the pure evaluator gives %s %+v (err %v) over the sealed observations; the engine stored %s %+v",
			step, got.Outcome, got.Leaves, err, decision.Outcome, decision.Leaves)
	}
}

// requirePureRelive re-evaluates a sealed decision's observations with every
// entry's liveness re-resolved now from the registry (not the liveness the
// writer recorded), and requires the outcome and per-leaf results want.
func (h *host) requirePureRelive(t testing.TB, step string, fx *attestFixture, policy gateattest.Policy, decision gateattest.Decision, outcome gateattest.Outcome, want []gateattest.LeafResult) {
	t.Helper()
	entries := make([]gateattest.TallyEntry, len(decision.Observations))
	for i, o := range decision.Observations {
		entries[i] = o.TallyEntry
	}
	live, views := h.entryLiveness(t, fx, entries)
	tallied := make([]gateattest.Tallied, len(entries))
	for i, e := range entries {
		tallied[i] = e.Tallied(live[i])
	}
	got, err := gateattest.Evaluate(policy, tallied)
	data := object{"liveness_now": views, "inputs": talliedView(tallied), "pure_outcome": got.Outcome, "pure_leaves": got.Leaves,
		"want_outcome": outcome, "want_leaves": want}
	if err != nil {
		data["error"] = err.Error()
	}
	h.rec.readback(t, h.cell, step, "pure gateattest.Evaluate over the sealed decision's observations with each liveness re-resolved now through the principals test adapter (registry readback)", data)
	if err != nil || got.Outcome != outcome || !reflect.DeepEqual(got.Leaves, want) {
		t.Fatalf("%s: re-evaluated now the epoch gives %s %+v (err %v), want %s %+v", step, got.Outcome, got.Leaves, err, outcome, want)
	}
}

// requirePureTally reads an open epoch's tally back and recomputes it with
// the pure evaluator, each entry live as re-resolved now through the
// principals test adapter (the writer's own rule: positives count only
// while live, vetoes always). The tally must hold exactly entries entries
// (zero: no tally record at all), no decision may exist, and the result must
// be pending with exactly the per-leaf results want.
func (h *host) requirePureTally(t testing.TB, step string, fx *attestFixture, policy gateattest.Policy, gateID string, entries int, want []gateattest.LeafResult) {
	t.Helper()
	gate := nodeRef(gateID)
	tallyKey, err := gateattest.TallyKey(gate, 1)
	check(t, err)
	tally, generation := checkpointReadback(t, h, step+"/tally", tallyKey, gateattest.DecodeTally)
	decisionKey, err := gateattest.DecisionKey(gate, 1)
	check(t, err)
	decision := h.loadCheckpoint(t, step+"/decision", decisionKey)
	live, views := h.entryLiveness(t, fx, tally.Entries)
	tallied := make([]gateattest.Tallied, len(tally.Entries))
	for i, e := range tally.Entries {
		tallied[i] = e.Tallied(live[i])
	}
	got, evalErr := gateattest.Evaluate(policy, tallied)
	data := object{"gate": gateID, "tally_generation": generation, "entries": len(tally.Entries), "settled": tally.Settled,
		"decision_generation": decision.Generation, "liveness_now": views, "inputs": talliedView(tallied),
		"pure_outcome": got.Outcome, "pure_leaves": got.Leaves, "want_leaves": want}
	if evalErr != nil {
		data["error"] = evalErr.Error()
	}
	h.rec.readback(t, h.cell, step, "pure gateattest.Evaluate over the open epoch's tally (read back from the engine's checkpoint plane)", data)
	if len(tally.Entries) != entries || (entries == 0) != (generation == 0) || tally.Settled || decision.Generation != 0 {
		t.Fatalf("%s: want an open epoch with %d tally entries and no decision, got tally generation %d with %d entries (settled %t), decision generation %d",
			step, entries, generation, len(tally.Entries), tally.Settled, decision.Generation)
	}
	if evalErr != nil || got.Outcome != gateattest.OutcomePending || !reflect.DeepEqual(got.Leaves, want) {
		t.Fatalf("%s: the pure evaluator gives %s %+v (err %v) over the stored tally, want pending %+v", step, got.Outcome, got.Leaves, evalErr, want)
	}
}

// requirePureAdmission recomputes one submission's eligibility with the pure
// gateattest.Admit over the facts the principals test adapter resolves for p
// (the writer's own Resolve call) and the duties of the gate's sealed
// instance, both read back from the engine's checkpoint plane.
func (h *host) requirePureAdmission(t testing.TB, step string, fx *attestFixture, policy gateattest.Policy, p model.PrincipalRef, gateID, statement string, presence bool) gateattest.Admission {
	t.Helper()
	store := h.checkpoints(t)
	caller, err := (&fixturePrincipals{store: store}).Resolve(h.ctx, p, fx.clock.Now())
	check(t, err)
	instance, generation, found, err := (&fixtureInstances{store: store}).Instance(h.ctx, nodeRef(gateID))
	check(t, err)
	data := object{"actor": actorKeyOf(p), "gate": gateID, "statement": statement, "presence_supplied": presence,
		"instance_generation": generation, "duties": len(instance.Duties), "caller_active": caller.Active, "caller_reason": caller.Reason}
	if !found || !caller.Active {
		h.rec.readback(t, h.cell, step, "pure gateattest.Admit inputs (unavailable)", data)
		t.Fatalf("%s: pure Admit needs a sealed gate and an active caller: sealed %t, %s active %t (%s)", step, found, actorKeyOf(p), caller.Active, caller.Reason)
	}
	facts := caller.Facts()
	fields := object{}
	for name, value := range facts.Fields {
		fields[name] = string(value.Kind) + ":" + value.Value
	}
	admission, err := gateattest.Admit(policy, statement, facts, instance.Duties, presence)
	data["facts"] = object{"installation": facts.Installation, "issuer": facts.Issuer, "principal_type": facts.PrincipalType, "fields": fields, "member_of": facts.MemberOf}
	data["admission"] = admissionView(admission)
	if err != nil {
		data["error"] = err.Error()
	}
	h.rec.readback(t, h.cell, step, "pure gateattest.Admit over the facts the principals test adapter resolves and the sealed instance's duties (both read back from the engine's checkpoint plane)", data)
	check(t, err)
	return admission
}

// requireAdmitted requires a pure admission counting exactly leaves.
func requireAdmitted(t testing.TB, step string, a gateattest.Admission, requiresPresence bool, leaves ...gateattest.Counted) {
	t.Helper()
	if a.Refusal != nil || !a.Admitted() || a.RequiresPresence != requiresPresence || a.Adverse || !reflect.DeepEqual(a.Leaves, leaves) {
		t.Fatalf("%s: want an admission counting %+v (requires presence %t), got %+v", step, leaves, requiresPresence, admissionView(a))
	}
}

// requireRefused requires a pure admission refused with class at leaf (empty
// for a statement-level class).
func requireRefused(t testing.TB, step string, a gateattest.Admission, class gateattest.Class, leaf string) {
	t.Helper()
	if a.Refusal == nil || a.Refusal.Class != class || a.Refusal.Leaf != leaf || len(a.Leaves) != 0 || a.Admitted() {
		t.Fatalf("%s: want a refusal of class %s at leaf %q, got %+v", step, class, leaf, admissionView(a))
	}
}

// grantPermit is a labelled fixture authority change: it grants one more
// explicit attest permit tuple (no permit-all) and records it.
func (h *host) grantPermit(t testing.TB, step string, fx *attestFixture, tuple permitTuple) {
	t.Helper()
	if fx.permits.has(tuple) {
		t.Fatalf("%s: the attest permit tuple %+v is already held", step, tuple)
	}
	fx.permits.grant(tuple)
	h.rec.fixture(t, h.cell, step, "test adapter attest permit tuple granted (fixture authority state, not store state)", object{
		"actor": tuple.Actor, "gate_type": tuple.GateType, "project": tuple.Project, "statement": tuple.Statement, "issuer": tuple.Issuer,
		"held": false, "tuples": len(fx.permits.list()),
	})
}

// registerPrincipalAt is a labelled fixture write of one more principal
// registry record, registered at installation at, by compare-and-set from
// absence, with its explicit permit tuples. Its credential ends in 12 hours.
func (h *host) registerPrincipalAt(t testing.TB, step string, fx *attestFixture, spec principalSpec, at string) {
	t.Helper()
	h.registerPrincipalUntil(t, step, fx, spec, at, fx.clock.Now().Add(12*time.Hour))
}

// registerPrincipalUntil is registerPrincipalAt with an explicit credential
// expiry.
func (h *host) registerPrincipalUntil(t testing.TB, step string, fx *attestFixture, spec principalSpec, at string, expires time.Time) {
	t.Helper()
	r := spec.record(expires)
	r.Installation = at
	payload, err := encodePrincipal(r)
	check(t, err)
	key := principalKeyOf(spec.actor)
	published := h.writeCheckpoints(t, step, checkpointFixture{
		Label: "principal registry record of " + actorKeyOf(spec.actor) + " at installation " + at + " (test adapter facts)", Update: []string{key},
		Stage: func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
			if current[key].Generation != 0 {
				return nil, errAlreadyRegistered
			}
			return map[string][]byte{key: payload}, nil
		},
	})
	fx.mu.Lock()
	fx.principals[actorKeyOf(spec.actor)] = r
	fx.mu.Unlock()
	for _, statement := range spec.statements {
		fx.permits.grant(permitTuple{Actor: actorKeyOf(spec.actor), GateType: gateattest.ReviewGateType, Project: project, Statement: statement, Issuer: spec.issuer})
	}
	h.rec.fixture(t, h.cell, step, "test adapter principal registry: one principal registered by compare-and-set, with its explicit permit tuples", object{
		"actor": actorKeyOf(spec.actor), "key": key, "generation": published[key].Generation, "installation": at,
		"issuer": r.Issuer, "principal_type": r.PrincipalType, "fields": r.Fields, "statements": spec.statements,
		"expires_at": r.ExpiresAt,
	})
}

type fixtureError string

func (e fixtureError) Error() string { return string(e) }

const errAlreadyRegistered = fixtureError("the principal is already registered")

// TestAT1Evaluator is the engine projection of the AT1-evaluator cell. On
// each engine, through the public loopback route of the stock fixed host
// with the gate.attest extension, it runs every group of the pure AT1
// vectors that deploy_review can express (see at1Subcells and
// at1PureOnly) and requires, for every settled epoch, the pure Evaluate
// over the sealed decision's observations to equal the stored outcome and
// per-leaf results; for every open epoch, the pure Evaluate over the stored
// tally to be pending with the literal counts; and for every admitted or
// refused submission, the pure Admit over the resolved facts and sealed
// duties to agree with the public outcome. Refusals are zero-write by
// complete store digest; settling commits publish one bead.updated event
// the engine events reader reads.
func TestAT1Evaluator(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		const cell = "AT1-evaluator"
		rec.cell(t, cell, "gate.attest and bead.get over loopback HTTP JSON-RPC through the gate.attest host extension and labelled test adapters; pure gateattest.Admit and Evaluate recomputed over labelled readback of the engine's checkpoint plane", func(t *testing.T) {
			h, fx := newAttestHost(t, e, rec, cell)
			policy := deployReviewPolicy(t)
			bot := authorBot()
			pairs := []struct {
				suffix  string
				author  model.PrincipalRef
				sponsor *model.PrincipalRef
			}{
				{"a1", author(), nil}, {"a1r", author(), nil}, {"a2", author(), nil}, {"a2c", author(), nil}, {"a2n", author(), nil},
				{"a3", author(), nil}, {"a4", author(), nil}, {"a7", bot, bot.Sponsor}, {"a8", author(), nil}, {"a9", author(), nil},
				{"a10", author(), nil}, {"a10c", author(), nil}, {"a11", author(), nil},
			}
			for _, p := range pairs {
				h.seedPair(t, "seed-pair-"+p.suffix, p.suffix)
				h.sealGate(t, "seal-review-"+p.suffix, fx, "review-"+p.suffix, "release-"+p.suffix, p.author, p.sponsor)
			}
			// review-a12 is sealed without the guarded_subject_author duty (12.6).
			h.seedPair(t, "seed-pair-a12", "a12")
			h.sealInstance(t, "seal-review-a12", fx, "review-a12", "release-a12", []gatestate.Duty{},
				"labelled fixture variant: a sealed instance without the guarded_subject_author duty (projection of AT1 vector 12.6)",
				object{"author": nil, "duties": "none"})
			// user:offsite is registered at another installation (12.5).
			h.registerPrincipalAt(t, "register-offsite", fx, principalSpec{actor: offsite(), issuer: gateattest.IssuerPeople,
				principalType: gateattest.PrincipalTypeHuman, employment: gateattest.EmploymentCurrent, statements: []string{gateattest.StatementApprove}}, stagingInstallation)
			events, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}
			requireSeedEvents(t, "events-before", events, 4+2*(len(pairs)+1))
			h.rec.readback(t, h.cell, "projection", "AT1 engine projection plan: sub-cell to pure vector IDs, and the pure vectors with no public-route projection under V1", object{
				"projected": at1Projection(), "pure_only": at1PureOnly(), "policy": gateattest.DeployReviewPolicy,
			})

			const (
				approve      = gateattest.StatementApprove
				ciPass       = gateattest.StatementCIPass
				ciFail       = gateattest.StatementCIFail
				human        = gateattest.LeafHumanApproval
				verification = gateattest.LeafVerification
				veto         = gateattest.LeafVeto
			)
			key := func(label string) string { return idempotencyKey(cell + "/" + e.name + "/" + label) }
			gate := func(suffix string) string { return "review-" + suffix }
			counted := func(leaf string, p model.PrincipalRef) gateattest.Counted {
				return gateattest.Counted{Leaf: leaf, CountKey: actorKeyOf(p)}
			}
			// present seeds a fixture-confirmed challenge bound to exactly p's
			// approval of gateID under key(label) and returns its params.
			present := func(t testing.TB, step, label string, p model.PrincipalRef, gateID string) (object, string) {
				handle := "at1-" + label
				params := attestParams(gateID, approve, key(label), handle)
				return params, h.confirmChallenge(t, step+"/confirm-challenge", fx, handle, p, params, 5*time.Minute)
			}
			// settle runs one terminal attestation (requireTerminal), then
			// requires its bead.updated event and the pure recomputation.
			settle := func(t testing.TB, step string, want terminalWant, params object) gateattest.Decision {
				before, err := h.eventsDiagnostic(t, step+"/events-before")
				if err != nil {
					t.Fatalf("%s: the engine events reader failed before the decision: %s", step, redactText(err.Error()))
				}
				want.fromRevision = h.beads[want.gate].Revision
				result, decision := h.requireTerminal(t, step, fx, want, params)
				revision, err := result.Revision.Uint64()
				check(t, err)
				h.requireDecisionEvent(t, step+"/events", before, revision, want.gate, want.to, want.by)
				h.requirePureDecision(t, step+"/pure", policy, decision)
				return decision
			}
			success := func(gateID, statement string, by model.PrincipalRef, label string, entries []decisionEntry, leaves []gateattest.LeafResult, contributors ...model.PrincipalRef) terminalWant {
				return terminalWant{gate: gateID, subject: "release-" + gateID[len("review-"):], statement: statement, by: by, key: key(label),
					outcome: gateattest.OutcomeSuccess, action: gateattest.ActionAuthorizeRelease, to: gateattest.StatusAccepted,
					entries: entries, leaves: leaves, contributors: append([]model.PrincipalRef{}, contributors...)}
			}
			failure := func(gateID string, by model.PrincipalRef, label string, entries []decisionEntry, leaves []gateattest.LeafResult) terminalWant {
				return terminalWant{gate: gateID, subject: "release-" + gateID[len("review-"):], statement: ciFail, by: by, key: key(label),
					outcome: gateattest.OutcomeFailure, action: gateattest.ActionRejectRelease, to: gateattest.StatusDeclined,
					entries: entries, leaves: leaves, contributors: []model.PrincipalRef{}}
			}
			planning := func(code string, details object, suspect string) refusalCase {
				return refusalCase{refusalWant: refusalWant{status: http.StatusOK, code: code, details: details}, phase: "planning", suspect: suspect}
			}
			ineligible := func(class gateattest.Class) object {
				return object{"reason": string(gateattest.ReasonIneligible), "class": string(class)}
			}
			forbidden := string(gateattest.CodeForbidden)
			precondition := string(gateattest.CodePreconditionFailed)

			rec.subcell(t, cell, "success", func(t *testing.T) {
				// 01.1: a present, current, non-author human approves and a
				// release-team ci_verifier passes: success.
				params, challenge := present(t, "success/a1-approve", "success-a1", reviewer(), gate("a1"))
				h.requirePending(t, "success/a1-approve", fx, reviewer(), approve, params, []string{human}, true)
				requireChallengeState(t, h, "success/a1-approve/challenge", challenge, 2, challengeConsumed)
				leaves := []gateattest.LeafResult{at1Leaf(human, reviewer()), at1Leaf(verification, ciService()), at1Leaf(veto)}
				first := settle(t, "success/a1-ci-pass", success(gate("a1"), ciPass, ciService(), "success-a1-ci",
					[]decisionEntry{{reviewer(), approve, true}, {ciService(), ciPass, true}}, leaves, reviewer()),
					attestParams(gate("a1"), ciPass, key("success-a1-ci"), ""))
				// 01.2: the same two observations in the other order settle
				// identically; here the present approval is the settling call.
				h.requirePending(t, "success/a1r-ci-pass", fx, ciService(), ciPass, attestParams(gate("a1r"), ciPass, key("success-a1r-ci"), ""), []string{verification}, false)
				params, challenge = present(t, "success/a1r-approve", "success-a1r", reviewer(), gate("a1r"))
				want := success(gate("a1r"), approve, reviewer(), "success-a1r",
					[]decisionEntry{{ciService(), ciPass, true}, {reviewer(), approve, true}}, leaves, ciService())
				want.presence, want.challenge = true, challenge
				second := settle(t, "success/a1r-approve", want, params)
				requireChallengeState(t, h, "success/a1r-approve/challenge", challenge, 2, challengeConsumed)
				h.rec.readback(t, h.cell, "success/order", "both submission orders settle the same outcome and per-leaf results", object{
					"a1": object{"outcome": first.Outcome, "leaves": first.Leaves}, "a1r": object{"outcome": second.Outcome, "leaves": second.Leaves},
				})
				if first.Outcome != second.Outcome || !reflect.DeepEqual(first.Leaves, second.Leaves) {
					t.Fatalf("success/order: the submission order changed the settlement: %+v vs %+v", first.Leaves, second.Leaves)
				}
			})

			rec.subcell(t, cell, "insufficient-count", func(t *testing.T) {
				zero := []gateattest.LeafResult{at1Leaf(human), at1Leaf(verification), at1Leaf(veto)}
				// 02.1: an approval without a ci_pass leaves verification
				// unsatisfied: pending.
				params, challenge := present(t, "insufficient-count/a2-approve", "count-a2", reviewer(), gate("a2"))
				h.requirePending(t, "insufficient-count/a2-approve", fx, reviewer(), approve, params, []string{human}, true)
				requireChallengeState(t, h, "insufficient-count/a2-approve/challenge", challenge, 2, challengeConsumed)
				h.requirePureTally(t, "insufficient-count/a2-pure", fx, policy, gate("a2"), 1,
					[]gateattest.LeafResult{at1Leaf(human, reviewer()), at1Leaf(verification), at1Leaf(veto)})
				// 02.2: a ci_pass without an approval leaves human_approval
				// unsatisfied: pending.
				h.requirePending(t, "insufficient-count/a2c-ci-pass", fx, ciService(), ciPass, attestParams(gate("a2c"), ciPass, key("count-a2c"), ""), []string{verification}, false)
				h.requirePureTally(t, "insufficient-count/a2c-pure", fx, policy, gate("a2c"), 1,
					[]gateattest.LeafResult{at1Leaf(human), at1Leaf(verification, ciService()), at1Leaf(veto)})
				// 02.3: an epoch without observations has no tally and is
				// pending with zero counts.
				h.requirePureTally(t, "insufficient-count/a2n-pure", fx, policy, gate("a2n"), 0, zero)
				for _, suffix := range []string{"a2", "a2c", "a2n"} {
					view, _ := h.beadGet(t, "insufficient-count/get-"+suffix, reviewer(), gate(suffix))
					if view.Status != gateattest.StatusPending || view.Revision != h.beads[gate(suffix)].Revision {
						t.Fatalf("insufficient-count/get-%s: want %s pending at its seeded revision, got %+v", suffix, gate(suffix), view)
					}
				}
			})

			rec.subcell(t, cell, "veto-precedence", func(t *testing.T) {
				// 03.2: the present approval satisfies human_approval while the
				// epoch is pending; an eligible ci_fail then settles failure
				// although that success leaf holds.
				params, challenge := present(t, "veto-precedence/a3-approve", "precedence-a3", reviewer(), gate("a3"))
				h.requirePending(t, "veto-precedence/a3-approve", fx, reviewer(), approve, params, []string{human}, true)
				requireChallengeState(t, h, "veto-precedence/a3-approve/challenge", challenge, 2, challengeConsumed)
				h.requirePureTally(t, "veto-precedence/a3-pure-pending", fx, policy, gate("a3"), 1,
					[]gateattest.LeafResult{at1Leaf(human, reviewer()), at1Leaf(verification), at1Leaf(veto)})
				decision := settle(t, "veto-precedence/a3-ci-fail", failure(gate("a3"), ciService2(), "precedence-a3-ci-fail",
					[]decisionEntry{{reviewer(), approve, true}, {ciService2(), ciFail, false}},
					[]gateattest.LeafResult{at1Leaf(human, reviewer()), at1Leaf(verification), at1Leaf(veto, ciService2())}),
					attestParams(gate("a3"), ciFail, key("precedence-a3-ci-fail"), ""))
				if decision.Outcome != gateattest.OutcomeFailure || !decision.Leaves[0].Satisfied {
					t.Fatalf("veto-precedence: the veto must settle failure while human_approval holds, got %s %+v", decision.Outcome, decision.Leaves)
				}
			})

			rec.subcell(t, cell, "veto-alone", func(t *testing.T) {
				// 04.1: one eligible ci_fail and nothing else settles failure.
				settle(t, "veto-alone/a4-ci-fail", failure(gate("a4"), ciService2(), "alone-a4-ci-fail",
					[]decisionEntry{{ciService2(), ciFail, false}},
					[]gateattest.LeafResult{at1Leaf(human), at1Leaf(verification), at1Leaf(veto, ciService2())}),
					attestParams(gate("a4"), ciFail, key("alone-a4-ci-fail"), ""))
			})

			rec.subcell(t, cell, "exclusion-by-actor", func(t *testing.T) {
				// 05.1: the guarded subject's author (review-1: user:author,
				// sponsor absent) approves with a valid proof: excluded by the
				// raw duty actor; the proof is not consumed.
				step := "exclusion-by-actor"
				params, challenge := present(t, step, "exclusion-actor", author(), "review-1")
				admission := h.requirePureAdmission(t, step+"/pure", fx, policy, author(), "review-1", approve, true)
				requireRefused(t, step+"/pure", admission, gateattest.ClassExcluded, human)
				h.refuse(t, fx, step+"/approve", planning(forbidden, ineligible(gateattest.ClassExcluded), "a write by the excluded author"),
					func() rpcResult { return h.call(t, step+"/approve", author(), gateattest.Method, params) })
				requireChallengeState(t, h, step+"/challenge", challenge, 1, challengeConfirmed)
			})

			rec.subcell(t, cell, "exclusion-by-sponsor", func(t *testing.T) {
				// 06.1: review-s was authored by agent:author-bot sponsored by
				// user:reviewer; user:reviewer approves with a valid proof:
				// excluded by the person key.
				step := "exclusion-by-sponsor"
				params, challenge := present(t, step, "exclusion-sponsor", reviewer(), "review-s")
				admission := h.requirePureAdmission(t, step+"/pure", fx, policy, reviewer(), "review-s", approve, true)
				requireRefused(t, step+"/pure", admission, gateattest.ClassExcluded, human)
				h.refuse(t, fx, step+"/approve", planning(forbidden, ineligible(gateattest.ClassExcluded), "a write by the author's issuing sponsor"),
					func() rpcResult { return h.call(t, step+"/approve", reviewer(), gateattest.Method, params) })
				requireChallengeState(t, h, step+"/challenge", challenge, 1, challengeConfirmed)
				// 06.2: the excluded approval was never tallied, so a ci_pass
				// alone stays pending.
				h.requirePending(t, step+"/ci-pass", fx, ciService(), ciPass, attestParams("review-s", ciPass, key("exclusion-sponsor-ci"), ""), []string{verification}, false)
				h.requirePureTally(t, step+"/pure-pending", fx, policy, "review-s", 1,
					[]gateattest.LeafResult{at1Leaf(human), at1Leaf(verification, ciService()), at1Leaf(veto)})
			})

			rec.subcell(t, cell, "non-sponsor-admitted", func(t *testing.T) {
				// 07.1: review-a7 was authored by agent:author-bot sponsored by
				// user:reviewer; user:reviewer2 is not that sponsor and is
				// admitted. The eligibility the writer recorded at submission
				// equals the pure admission.
				step := "non-sponsor-admitted"
				params, challenge := present(t, step+"/a7-approve", "non-sponsor-a7", reviewer2(), gate("a7"))
				admission := h.requirePureAdmission(t, step+"/pure", fx, policy, reviewer2(), gate("a7"), approve, true)
				requireAdmitted(t, step+"/pure", admission, true, counted(human, reviewer2()))
				h.requirePending(t, step+"/a7-approve", fx, reviewer2(), approve, params, []string{human}, true)
				requireChallengeState(t, h, step+"/a7-approve/challenge", challenge, 2, challengeConsumed)
				observationKey, err := gateattest.ObservationKey(nodeRef(gate("a7")), 1, actorKeyOf(reviewer2()), approve)
				check(t, err)
				observation, _ := checkpointReadback(t, h, step+"/a7-observation", observationKey, gateattest.DecodeObservation)
				if !reflect.DeepEqual(observation.Leaves, admission.Leaves) || observation.Adverse != admission.Adverse {
					t.Fatalf("%s: the stored eligibility %+v differs from the pure admission %+v", step, observation.Leaves, admission.Leaves)
				}
				// 07.2: the non-sponsor's approval and a ci_pass settle success.
				want := success(gate("a7"), ciPass, ciService(), "non-sponsor-a7-ci",
					[]decisionEntry{{reviewer2(), approve, true}, {ciService(), ciPass, true}},
					[]gateattest.LeafResult{at1Leaf(human, reviewer2()), at1Leaf(verification, ciService()), at1Leaf(veto)}, reviewer2())
				exclusion := []string{actorKeyOf(bot), actorKeyOf(reviewer())}
				sort.Strings(exclusion)
				want.exclusionKeys = exclusion
				settle(t, step+"/a7-ci-pass", want, attestParams(gate("a7"), ciPass, key("non-sponsor-a7-ci"), ""))
			})

			rec.subcell(t, cell, "distinct-keys", func(t *testing.T) {
				// Group 8 under the sealed V1 policy (human_approval.min 1): two
				// distinct present humans count two keys; one counted key cannot
				// be tallied twice (user:reviewer's second approval, with a
				// valid fresh proof, is duplicate_observation and writes
				// nothing); the ci_pass settles with both keys counted.
				step := "distinct-keys"
				first, firstChallenge := present(t, step+"/a8-reviewer", "distinct-a8-reviewer", reviewer(), gate("a8"))
				h.requirePending(t, step+"/a8-reviewer", fx, reviewer(), approve, first, []string{human}, true)
				requireChallengeState(t, h, step+"/a8-reviewer/challenge", firstChallenge, 2, challengeConsumed)
				second, secondChallenge := present(t, step+"/a8-reviewer2", "distinct-a8-reviewer2", reviewer2(), gate("a8"))
				h.requirePending(t, step+"/a8-reviewer2", fx, reviewer2(), approve, second, []string{human}, true)
				requireChallengeState(t, h, step+"/a8-reviewer2/challenge", secondChallenge, 2, challengeConsumed)
				both := []gateattest.LeafResult{at1Leaf(human, reviewer(), reviewer2()), at1Leaf(verification), at1Leaf(veto)}
				h.requirePureTally(t, step+"/pure-two-keys", fx, policy, gate("a8"), 2, both)
				again, againChallenge := present(t, step+"/a8-again", "distinct-a8-again", reviewer(), gate("a8"))
				h.refuse(t, fx, step+"/a8-again", planning(precondition, object{"reason": string(gateattest.ReasonDuplicateObservation)}, "a second observation of one counted key"),
					func() rpcResult { return h.call(t, step+"/a8-again", reviewer(), gateattest.Method, again) })
				requireChallengeState(t, h, step+"/a8-again/challenge", againChallenge, 1, challengeConfirmed)
				h.requirePureTally(t, step+"/pure-after-duplicate", fx, policy, gate("a8"), 2, both)
				settle(t, step+"/a8-ci-pass", success(gate("a8"), ciPass, ciService(), "distinct-a8-ci",
					[]decisionEntry{{reviewer(), approve, true}, {reviewer2(), approve, true}, {ciService(), ciPass, true}},
					[]gateattest.LeafResult{at1Leaf(human, reviewer(), reviewer2()), at1Leaf(verification, ciService()), at1Leaf(veto)},
					reviewer(), reviewer2()),
					attestParams(gate("a8"), ciPass, key("distinct-a8-ci"), ""))
			})

			rec.subcell(t, cell, "presence-required", func(t *testing.T) {
				step := "presence-required"
				// 09.1: without a proof the approval needs presence and is not
				// admitted; the writer refuses it before any write.
				needs := h.requirePureAdmission(t, step+"/pure-no-proof", fx, policy, reviewer(), gate("a9"), approve, false)
				if needs.Refusal != nil || needs.Admitted() || !needs.RequiresPresence || !needs.NeedsPresence ||
					!reflect.DeepEqual(needs.Leaves, []gateattest.Counted{counted(human, reviewer())}) {
					t.Fatalf("%s/pure-no-proof: want an admission that needs presence, got %+v", step, admissionView(needs))
				}
				h.refuse(t, fx, step+"/no-proof", planning(string(gateattest.CodeHumanPresenceRequired),
					object{"class": gateattest.PresenceClassRequired, "reason": string(gateattest.ReasonPresenceLeaf)}, "a write by an approval without a proof"),
					func() rpcResult {
						return h.call(t, step+"/no-proof", reviewer(), gateattest.Method, attestParams(gate("a9"), approve, key("presence-a9-no-proof"), ""))
					})
				// 09.4: the unproven approval is not tallied: no tally, pending.
				h.requirePureTally(t, step+"/pure-untallied", fx, policy, gate("a9"), 0,
					[]gateattest.LeafResult{at1Leaf(human), at1Leaf(verification), at1Leaf(veto)})
				// 09.3: a proof on a statement no presence leaf counts is
				// superfluous: the pure admission does not require presence and
				// the writer refuses the carrier.
				superfluous := h.requirePureAdmission(t, step+"/pure-carrier", fx, policy, ciService(), gate("a9"), ciPass, true)
				requireAdmitted(t, step+"/pure-carrier", superfluous, false, counted(verification, ciService()))
				carrier := planning(string(gateattest.CodeInvalidParams), nil, "a write by a ci_pass carrying a presence proof")
				carrier.hint, carrier.hinted = "this statement takes no humanPresence proof", true
				h.refuse(t, fx, step+"/carrier", carrier, func() rpcResult {
					return h.call(t, step+"/carrier", ciService(), gateattest.Method, attestParams(gate("a9"), ciPass, key("presence-a9-carrier"), "at1-presence-carrier"))
				})
				// 09.2: with a proof the same approval is admitted and tallied.
				params, challenge := present(t, step+"/with-proof", "presence-a9", reviewer(), gate("a9"))
				admitted := h.requirePureAdmission(t, step+"/pure-with-proof", fx, policy, reviewer(), gate("a9"), approve, true)
				requireAdmitted(t, step+"/pure-with-proof", admitted, true, counted(human, reviewer()))
				h.requirePending(t, step+"/with-proof", fx, reviewer(), approve, params, []string{human}, true)
				requireChallengeState(t, h, step+"/with-proof/challenge", challenge, 2, challengeConsumed)
				h.requirePureTally(t, step+"/pure-tallied", fx, policy, gate("a9"), 1,
					[]gateattest.LeafResult{at1Leaf(human, reviewer()), at1Leaf(verification), at1Leaf(veto)})
			})

			rec.subcell(t, cell, "ineligibility-classes", func(t *testing.T) {
				// Each class refused through the public route between two
				// complete digests; the pure Admit over the same resolved facts
				// and sealed duties names the same class.
				step := "ineligibility-classes"
				cases := []struct {
					name      string
					vector    string
					by        model.PrincipalRef
					gateID    string
					statement string
					class     gateattest.Class
					leaf      string
				}{
					{"principal-type", "12.1", builder(), "review-1", ciPass, gateattest.ClassPrincipalType, verification},
					{"field", "12.2", former(), "review-1", approve, gateattest.ClassField, human},
					{"membership", "12.3", ciOutside(), "review-1", ciPass, gateattest.ClassMembership, verification},
					{"issuer", "12.4", ciService(), "review-1", approve, gateattest.ClassIssuer, ""},
					{"installation", "12.5", offsite(), "review-1", approve, gateattest.ClassInstallation, ""},
					{"duty-unknown", "12.6", reviewer(), gate("a12"), approve, gateattest.ClassDutyUnknown, human},
				}
				issuerTuple := permitTuple{Actor: actorKeyOf(ciService()), GateType: gateattest.ReviewGateType, Project: project, Statement: approve, Issuer: gateattest.IssuerBuild}
				for _, c := range cases {
					name := step + "/" + c.name
					if c.name == "issuer" {
						// The attest permit alone does not make an issuer
						// eligible: grant service:ci an approve tuple first.
						h.grantPermit(t, name+"/grant", fx, issuerTuple)
					}
					admission := h.requirePureAdmission(t, name+"/pure", fx, policy, c.by, c.gateID, c.statement, false)
					requireRefused(t, name+"/pure", admission, c.class, c.leaf)
					h.refuse(t, fx, name, planning(forbidden, ineligible(c.class), "a write by an ineligible submission ("+c.vector+")"),
						func() rpcResult {
							return h.call(t, name, c.by, gateattest.Method, attestParams(c.gateID, c.statement, key("ineligible-"+c.name), ""))
						})
					if c.name == "issuer" {
						h.revokePermit(t, name+"/revoke", fx, issuerTuple)
					}
				}
				// The writer's own class: a caller whose binding is inactive is
				// refused before admission (Admit never returns inactive).
				caller, err := (&fixturePrincipals{store: h.checkpoints(t)}).Resolve(h.ctx, retired(), fx.clock.Now())
				check(t, err)
				h.rec.readback(t, h.cell, step+"/inactive/resolve", "the principals test adapter resolves user:retired (registry readback)", object{
					"active": caller.Active, "reason": caller.Reason,
				})
				if caller.Active || caller.Reason != "retired" {
					t.Fatalf("%s/inactive: user:retired resolves active %t reason %q", step, caller.Active, caller.Reason)
				}
				h.refuse(t, fx, step+"/inactive", planning(forbidden, ineligible(gateattest.ClassInactive), "a write by an inactive principal"),
					func() rpcResult {
						return h.call(t, step+"/inactive", retired(), gateattest.Method, attestParams("review-1", approve, key("ineligible-inactive"), ""))
					})
			})

			rec.subcell(t, cell, "lapsed-positive", func(t *testing.T) {
				step := "lapsed-positive"
				// 10.1: user:reviewer2's present approval of review-a10 is
				// pending; reviewer2 lapses (labelled registry deactivation);
				// service:ci's ci_pass stays pending because the lapsed approval
				// no longer counts; user:reviewer's present approval settles
				// success with reviewer2's observation recorded not live.
				params, challenge := present(t, step+"/a10-reviewer2", "lapsed-a10-reviewer2", reviewer2(), gate("a10"))
				h.requirePending(t, step+"/a10-reviewer2", fx, reviewer2(), approve, params, []string{human}, true)
				requireChallengeState(t, h, step+"/a10-reviewer2/challenge", challenge, 2, challengeConsumed)
				h.deactivatePrincipal(t, step+"/deactivate-reviewer2", fx, reviewer2(), "retired")
				h.requirePending(t, step+"/a10-ci-pass", fx, ciService(), ciPass, attestParams(gate("a10"), ciPass, key("lapsed-a10-ci"), ""), []string{verification}, false)
				h.requirePureTally(t, step+"/a10-pure-pending", fx, policy, gate("a10"), 2,
					[]gateattest.LeafResult{at1Leaf(human), at1Leaf(verification, ciService()), at1Leaf(veto)})
				params, challenge = present(t, step+"/a10-reviewer", "lapsed-a10-reviewer", reviewer(), gate("a10"))
				want := success(gate("a10"), approve, reviewer(), "lapsed-a10-reviewer",
					[]decisionEntry{{reviewer2(), approve, false}, {ciService(), ciPass, true}, {reviewer(), approve, true}},
					[]gateattest.LeafResult{at1Leaf(human, reviewer()), at1Leaf(verification, ciService()), at1Leaf(veto)}, ciService())
				want.presence, want.challenge = true, challenge
				settle(t, step+"/a10-reviewer", want, params)
				requireChallengeState(t, h, step+"/a10-reviewer/challenge", challenge, 2, challengeConsumed)
				// 10.2: service:ci2's ci_pass of review-a10c is pending; ci2
				// lapses; user:reviewer's present approval stays pending because
				// the lapsed pass no longer counts; service:ci's ci_pass settles
				// success with ci2's observation recorded not live.
				h.requirePending(t, step+"/a10c-ci2-pass", fx, ciService2(), ciPass, attestParams(gate("a10c"), ciPass, key("lapsed-a10c-ci2"), ""), []string{verification}, false)
				h.deactivatePrincipal(t, step+"/deactivate-ci2", fx, ciService2(), "rotated")
				params, challenge = present(t, step+"/a10c-reviewer", "lapsed-a10c-reviewer", reviewer(), gate("a10c"))
				h.requirePending(t, step+"/a10c-reviewer", fx, reviewer(), approve, params, []string{human}, true)
				requireChallengeState(t, h, step+"/a10c-reviewer/challenge", challenge, 2, challengeConsumed)
				h.requirePureTally(t, step+"/a10c-pure-pending", fx, policy, gate("a10c"), 2,
					[]gateattest.LeafResult{at1Leaf(human, reviewer()), at1Leaf(verification), at1Leaf(veto)})
				settle(t, step+"/a10c-ci-pass", success(gate("a10c"), ciPass, ciService(), "lapsed-a10c-ci",
					[]decisionEntry{{ciService2(), ciPass, false}, {reviewer(), approve, true}, {ciService(), ciPass, true}},
					[]gateattest.LeafResult{at1Leaf(human, reviewer()), at1Leaf(verification, ciService()), at1Leaf(veto)}, reviewer()),
					attestParams(gate("a10c"), ciPass, key("lapsed-a10c-ci"), ""))
			})

			rec.subcell(t, cell, "lapsed-veto-sticky", func(t *testing.T) {
				// 11.1: service:ci's ci_fail settles review-a11 to failure; ci
				// then lapses. Re-evaluated now, with every liveness re-resolved
				// from the registry (the veto's contributor lapsed), the sealed
				// observations still settle failure: a recorded eligible veto
				// counts regardless of liveness. The epoch stays settled: a
				// valid approval is refused epoch_settled, the decision record
				// is byte-identical and the gate still reads declined.
				step := "lapsed-veto-sticky"
				vetoLeaves := []gateattest.LeafResult{at1Leaf(human), at1Leaf(verification), at1Leaf(veto, ciService())}
				decision := settle(t, step+"/a11-ci-fail", failure(gate("a11"), ciService(), "sticky-a11-ci-fail",
					[]decisionEntry{{ciService(), ciFail, false}}, vetoLeaves),
					attestParams(gate("a11"), ciFail, key("sticky-a11-ci-fail"), ""))
				decisionKey, err := gateattest.DecisionKey(nodeRef(gate("a11")), 1)
				check(t, err)
				before := h.loadCheckpoint(t, step+"/decision-before", decisionKey)
				h.deactivatePrincipal(t, step+"/deactivate-ci", fx, ciService(), "rotated")
				h.requirePureRelive(t, step+"/pure-relive", fx, policy, decision, gateattest.OutcomeFailure, vetoLeaves)
				params, challenge := present(t, step+"/approve", "sticky-a11", reviewer(), gate("a11"))
				h.refuse(t, fx, step+"/approve", planning(precondition, object{"reason": string(gateattest.ReasonEpochSettled)}, "a write on a settled epoch"),
					func() rpcResult { return h.call(t, step+"/approve", reviewer(), gateattest.Method, params) })
				requireChallengeState(t, h, step+"/approve/challenge", challenge, 1, challengeConfirmed)
				after := h.loadCheckpoint(t, step+"/decision-after", decisionKey)
				if after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
					t.Fatalf("%s: the sealed decision changed: generation %d -> %d", step, before.Generation, after.Generation)
				}
				decisionRevision, err := decision.Revision.Uint64()
				check(t, err)
				view, _ := h.beadGet(t, step+"/get-declined", reviewer(), gate("a11"))
				if view.Status != gateattest.StatusDeclined || view.Revision != decisionRevision {
					t.Fatalf("%s: want %s declined at %d, got %+v", step, gate("a11"), decisionRevision, view)
				}
			})

			after, err := h.eventsDiagnostic(t, "events-after")
			if err != nil {
				t.Fatalf("events-after: the engine events reader failed: %s", redactText(err.Error()))
			}
			final := h.digest(t, "final")
			h.rec.readback(t, h.cell, "summary", "AT1 engine projection outcome", object{
				"engine": e.name, "head": final.Head, "receipts": final.Receipts, "checkpoints": final.Checkpoints,
				"events": len(after), "fence_tickets": fx.fence.count(), "subcells": len(at1Subcells()),
			})
		})
	})
}

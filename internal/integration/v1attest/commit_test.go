package v1attest_test

import (
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// sealed returns the instance the fixture sealed for gateID.
func (fx *attestFixture) sealed(t testing.TB, gateID string) gatestate.Instance {
	t.Helper()
	fx.mu.Lock()
	defer fx.mu.Unlock()
	instance, ok := fx.instances[gateID]
	if !ok {
		t.Fatalf("gate %s was not sealed by the fixture", gateID)
	}
	return instance
}

// revisionText is the decimal revision spelling of the wire and the store.
func revisionText(n uint64) string { return strconv.FormatUint(n, 10) }

// changesetReadback is labelled readback of the one changeset committed at
// revision, through a fresh driver reader of the store's incarnation, and of
// the same changeset found again through the caller's gate.attest receipt
// scope (principal, method, idempotency key), which names the method the
// changeset was published under.
func (h *host) changesetReadback(t testing.TB, step string, revision uint64, by model.PrincipalRef, key string) model.Changeset {
	t.Helper()
	m := h.meta(t)
	reader, err := h.store.Read(h.ctx, driver.View{Incarnation: m.Incarnation})
	check(t, err)
	defer reader.Close()
	cursor := driver.Cursor{Incarnation: m.Incarnation, Revision: model.Natural64(revision - 1)}
	sets, err := reader.Changesets(h.ctx, &cursor, 1)
	check(t, err)
	byKey, err := reader.ChangesetByKey(h.ctx, principalKey(by), "", gateattest.Method, key)
	check(t, err)
	summary := object{"revision": revision, "changesets": len(sets), "receipt_scope": object{
		"principal": principalKey(by), "method": gateattest.Method, "idempotency_key": key, "found": byKey != nil,
	}}
	if len(sets) == 1 {
		set := sets[0]
		changes := make([]object, 0, len(set.Changes))
		for _, c := range set.Changes {
			changes = append(changes, object{"ref": c.Ref.ID, "op": c.Op, "from_revision": c.FromRevision, "changed_paths": c.ChangedPaths})
		}
		events := make([]object, 0, len(set.Events))
		for _, e := range set.Events {
			events = append(events, object{
				"index": e.Index, "change_index": e.ChangeIndex, "type": e.Type, "resource": e.Resource.Kind + "/" + e.Resource.Ref.ID,
				"method": e.Provenance.Method, "slot": e.Provenance.Slot, "set_by": e.Provenance.SetBy,
				"cause_root": e.Provenance.Cause.Root, "chain": e.Provenance.Chain,
			})
		}
		summary["changeset"] = object{
			"revision": set.Revision, "kind": set.Kind, "principal": principalKey(set.Principal), "idempotency_key": set.IdempotencyKey,
			"chain": set.Chain, "changes": changes, "events": events,
		}
	}
	if byKey != nil {
		summary["receipt_scope"].(object)["revision"] = byKey.Revision
	}
	h.rec.readback(t, h.cell, step, "committed changeset through a driver reader (Changesets and ChangesetByKey)", summary)
	if len(sets) != 1 || sets[0].Revision.String() != revisionText(revision) {
		t.Fatalf("%s: want exactly the changeset at revision %d, got %d changesets", step, revision, len(sets))
	}
	if byKey == nil || byKey.Revision.String() != revisionText(revision) {
		t.Fatalf("%s: the %s receipt scope of %s does not hold the changeset at revision %d", step, gateattest.Method, principalKey(by), revision)
	}
	return sets[0]
}

// terminalWant is the expected terminal attestation of one gate epoch.
type terminalWant struct {
	gate, subject string
	statement     string
	by            model.PrincipalRef
	key           string
	outcome       gateattest.Outcome
	action, to    string
	// fromRevision is the gate record's revision before the decision.
	fromRevision uint64
	// entries are the epoch's observations in submission order, with whether
	// the decision counted each positive contribution live.
	entries []decisionEntry
	leaves  []gateattest.LeafResult
	// contributors are the earlier contributors the commit's fence intent
	// must name (live positives for a success, vetoes for a failure).
	contributors []model.PrincipalRef
	// presence is set when the terminal submission itself carries the
	// presence proof it consumes (a settling approval); challenge is then
	// the key of the fixture challenge it must have consumed.
	presence  bool
	challenge string
	// exclusionKeys are the sorted duty keys the decision's author exclusion
	// compared; nil means the default gate author user:author alone.
	exclusionKeys []string
}

type decisionEntry struct {
	actor     model.PrincipalRef
	statement string
	live      bool
}

// requireTerminal runs one terminal gate.attest call between two complete
// store digests and proves, through the public result and labelled
// readback, that it settled the epoch in exactly one commit at head+1: the
// result names the decision and the new gate status; the changeset is the
// caller's, one /status patch of the gate from its previous revision with
// one bead.updated event published under gate.attest; the sealed decision
// record holds every observation, the per-leaf counts, the author
// exclusion and the receipt; the tally is settled; the stored settling
// observation holds exactly this submission (requireSettlingObservation)
// and every observation the decision counted is a copy of its stored
// immutable record; and the commit ran behind exactly one fence admission
// (begin, acquire, committed) whose intent names the earlier contributors
// it depends on.
func (h *host) requireTerminal(t testing.TB, step string, fx *attestFixture, want terminalWant, params object) (gateattest.AttestResult, gateattest.Decision) {
	t.Helper()
	result, decision, _ := h.requireTerminalCall(t, step, fx, want, params)
	return result, decision
}

// requireTerminalCall is requireTerminal that also returns the exact public
// exchange, for cells that later compare replayed bytes with it.
func (h *host) requireTerminalCall(t testing.TB, step string, fx *attestFixture, want terminalWant, params object) (gateattest.AttestResult, gateattest.Decision, rpcResult) {
	t.Helper()
	gate := nodeRef(want.gate)
	instance := fx.sealed(t, want.gate)
	before := h.digest(t, step+"/before")
	tickets := fx.fence.count()
	call := h.call(t, step, want.by, gateattest.Method, params)
	result := attestResult(t, step, call)
	after := h.digest(t, step+"/after")
	revision := before.Head + 1
	observationKey, err := gateattest.ObservationKey(gate, 1, actorKeyOf(want.by), want.statement)
	check(t, err)
	decisionKey, err := gateattest.DecisionKey(gate, 1)
	check(t, err)
	if call.Replayed || result.Gate.ID != want.gate || result.Epoch != 1 || result.Status != want.to || result.Revision.String() != revisionText(revision) ||
		result.Observation.Statement != want.statement || result.Observation.Key != observationKey || result.Observation.Presence != want.presence ||
		result.Decision == nil || result.Decision.Outcome != want.outcome || result.Decision.Action != want.action ||
		result.Decision.Key != decisionKey || result.Decision.Revision.String() != revisionText(revision) ||
		!result.Decision.DecidedAt.Equal(result.Observation.SubmittedAt) {
		t.Fatalf("%s: unexpected terminal result %s", step, call.Result)
	}
	h.assertOneCommit(t, step, "a publication beyond the decision commit", before, after, true)

	// The committed changeset: the caller's patch of the gate's status and
	// its one bead.updated event, published under gate.attest.
	set := h.changesetReadback(t, step+"/changeset", revision, want.by, want.key)
	if principalKey(set.Principal) != principalKey(want.by) || set.Kind != model.ChangesetWrite || set.IdempotencyKey != want.key ||
		len(set.Chain) != 0 || len(set.Changes) != 1 || len(set.Events) != 1 {
		t.Fatalf("%s: unexpected decision changeset %+v", step, set)
	}
	if c := set.Changes[0]; c.Ref.ID != want.gate || c.Op != model.OpPatch || c.FromRevision.String() != revisionText(want.fromRevision) ||
		!slices.Equal(c.ChangedPaths, []string{"/status"}) {
		t.Fatalf("%s: unexpected decision change %+v", step, c)
	}
	if ev := set.Events[0]; ev.Type != model.EventBeadUpdated || ev.Resource.Kind != "bead" || ev.Resource.Ref.ID != want.gate ||
		ev.Index.String() != "0" || ev.ChangeIndex.String() != "0" || ev.Provenance.Method != gateattest.Method || ev.Provenance.Slot != "" ||
		!reflect.DeepEqual(ev.Provenance.SetBy, map[string]string{"status": gateattest.Method}) || ev.Provenance.Cause.Root != want.key ||
		len(ev.Provenance.Chain) != 0 {
		t.Fatalf("%s: unexpected decision event plan %+v", step, ev)
	}

	// The sealed decision record.
	decision, generation := checkpointReadback(t, h, step+"/decision", decisionKey, gateattest.DecodeDecision)
	wantEntries := make([]object, len(want.entries))
	gotEntries := make([]object, len(decision.Observations))
	for i, e := range want.entries {
		key, err := gateattest.ObservationKey(gate, 1, actorKeyOf(e.actor), e.statement)
		check(t, err)
		wantEntries[i] = object{"key": key, "actor": actorKeyOf(e.actor), "statement": e.statement, "live": e.live}
	}
	for i, o := range decision.Observations {
		gotEntries[i] = object{"key": o.Key, "actor": o.ActorKey, "statement": o.Statement, "live": o.Live}
	}
	exclusionKeys := want.exclusionKeys
	if exclusionKeys == nil {
		exclusionKeys = []string{actorKeyOf(author())}
	}
	wantExclusions := []gateattest.DecisionExclusion{{Duty: gateattest.DutySubjectAuthor, Key: gateattest.ExcludePerson, Keys: exclusionKeys}}
	if generation != 1 || decision.Gate.ID != want.gate || decision.Subject.ID != want.subject || decision.Action != instance.Action ||
		decision.Policy != instance.Policy || decision.PolicyDigest != instance.PolicyDigest || decision.WorkloadCommitment != instance.WorkloadCommitment ||
		decision.Epoch != 1 || decision.Outcome != want.outcome || decision.GateAction != want.action ||
		decision.FromStatus != gateattest.StatusPending || decision.ToStatus != want.to || decision.Revision.String() != revisionText(revision) ||
		!decision.DecidedAt.Equal(result.Decision.DecidedAt) || !reflect.DeepEqual(gotEntries, wantEntries) ||
		!reflect.DeepEqual(decision.Leaves, want.leaves) || !reflect.DeepEqual(decision.Exclusions, wantExclusions) ||
		decision.Receipt != (gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: principalKey(want.by), IdempotencyKey: want.key}) {
		t.Fatalf("%s: decision readback generation %d %+v; want entries %v leaves %+v", step, generation, decision, wantEntries, want.leaves)
	}

	// The settled tally indexes every observation and names the decision.
	tallyKey, err := gateattest.TallyKey(gate, 1)
	check(t, err)
	tally, _ := checkpointReadback(t, h, step+"/tally", tallyKey, gateattest.DecodeTally)
	tallied := make([]string, len(tally.Entries))
	for i, e := range tally.Entries {
		tallied[i] = e.Key
	}
	wantTallied := make([]string, len(wantEntries))
	for i, e := range wantEntries {
		wantTallied[i] = e["key"].(string)
	}
	if !tally.Settled || tally.DecisionKey != decisionKey || !slices.Equal(tallied, wantTallied) {
		t.Fatalf("%s: the tally is not settled on the decision: %+v", step, tally)
	}

	// The stored settling observation, and every counted observation.
	h.requireSettlingObservation(t, step, fx, want, params, result, decision, observationKey)
	h.requireCountedObservations(t, step, decision, tally)

	// One fence admission, naming the contributors the decision relies on.
	ticket := tickets + 1
	intent := fx.fence.intent(ticket)
	contributors := make([]string, 0, len(intent.Contributors))
	for _, id := range intent.Contributors {
		contributors = append(contributors, actorKeyOf(id.Actor))
	}
	wantContributors := make([]string, 0, len(want.contributors))
	for _, p := range want.contributors {
		wantContributors = append(wantContributors, actorKeyOf(p))
	}
	trace := fx.fence.events(ticket)
	h.rec.readback(t, h.cell, step+"/fence", "admission fence trace of the decision commit", object{
		"ticket": ticket, "events": trace, "intent_terminal": intent.Terminal, "intent_contributors": contributors,
	})
	if fx.fence.count() != ticket || !slices.Equal(trace, []string{"begin", "acquire", "committed"}) || !intent.Terminal ||
		!slices.Equal(contributors, wantContributors) || actorKeyOf(intent.Actor) != actorKeyOf(want.by) {
		t.Fatalf("%s: fence admissions %d, ticket %d trace %v terminal %t contributors %v (want %v)",
			step, fx.fence.count()-tickets, ticket, trace, intent.Terminal, contributors, wantContributors)
	}
	return result, decision, call
}

// registeredIdentity is the persisted identity the principals test adapter
// resolves for by from its current registry record: the Caller its Resolve
// builds from that record, through Caller.Identity.
func registeredIdentity(t testing.TB, fx *attestFixture, by model.PrincipalRef) gateattest.Identity {
	t.Helper()
	fx.mu.Lock()
	r, ok := fx.principals[actorKeyOf(by)]
	fx.mu.Unlock()
	if !ok {
		t.Fatalf("%s is not registered in the fixture", actorKeyOf(by))
	}
	c := gateattest.Caller{
		Installation: r.Installation, Issuer: r.Issuer, Subject: r.Subject, Kind: by.Kind, Principal: r.Principal,
		PrincipalType: r.PrincipalType, Actor: by, SponsorPresent: r.Sponsor != nil, CredentialID: r.CredentialID,
		CredentialGeneration: r.CredentialGeneration, BindingGeneration: r.BindingGeneration, IssuerGeneration: r.IssuerGeneration,
		NodeGeneration: r.NodeGeneration, SponsorGeneration: r.SponsorGeneration, SessionGeneration: r.SessionGeneration,
		ExpiresAt: r.ExpiresAt.UTC(), Active: true,
	}
	if r.Sponsor != nil {
		sponsor := bareRef(*r.Sponsor)
		c.Sponsor = &sponsor
	}
	return c.Identity()
}

// requireSettlingObservation reads back, as labelled readback, the stored
// immutable observation of the submission that settled the epoch and
// requires every member: generation 1; the gate, epoch, statement, arm and
// actor key; the caller's identity as its registry record resolves; the
// leaves the public result reported, each counted under the caller's key
// (V1 collapses to self); adversity exactly for a ci_fail veto; the sealed
// policy, digest and workload; the hash of exactly the request params; the
// request's evidence; the submission instant, equal to the result's and to
// the sealed decision's; the caller's receipt scope; and, for a settling
// approval, the receipt of exactly the fixture challenge it consumed (its
// key, binding digest, verifier and confirmation, consumed at the
// submission instant), or no presence receipt otherwise.
func (h *host) requireSettlingObservation(t testing.TB, step string, fx *attestFixture, want terminalWant, params object, result gateattest.AttestResult, decision gateattest.Decision, key string) gateattest.Observation {
	t.Helper()
	instance := fx.sealed(t, want.gate)
	o, generation := checkpointReadback(t, h, step+"/observation", key, gateattest.DecodeObservation)
	raw := marshal(t, params)
	hash, err := gateattest.RequestHash(raw)
	check(t, err)
	meta, _ := params["_meta"].(object)
	idempotencyKey, _ := meta["idempotencyKey"].(string)
	parsed, err := gateattest.ParseRequest(raw, idempotencyKey)
	check(t, err)
	evidence := append([]gateattest.Evidence{}, parsed.Evidence...)
	slices.SortFunc(evidence, func(a, b gateattest.Evidence) int { return strings.Compare(a.Kind, b.Kind) })
	leaves := make([]gateattest.Counted, len(result.Observation.Leaves))
	for i, leaf := range result.Observation.Leaves {
		leaves[i] = gateattest.Counted{Leaf: leaf, CountKey: actorKeyOf(want.by)}
	}
	identity := registeredIdentity(t, fx, want.by)
	var problems []string
	if generation != 1 || o.Gate.ID != want.gate || o.Epoch != 1 || o.Statement != want.statement || o.Arm != gateattest.ArmSelf ||
		o.ActorKey != actorKeyOf(want.by) {
		problems = append(problems, "generation, gate, epoch, statement, arm or actor key")
	}
	if string(marshal(t, o.Identity)) != string(marshal(t, identity)) {
		problems = append(problems, "identity")
	}
	if len(leaves) == 0 || !reflect.DeepEqual(o.Leaves, leaves) {
		problems = append(problems, "leaves")
	}
	if o.Adverse != (want.statement == gateattest.StatementCIFail) {
		problems = append(problems, "adverse")
	}
	if o.Policy != instance.Policy || o.PolicyDigest != instance.PolicyDigest || o.WorkloadCommitment != instance.WorkloadCommitment {
		problems = append(problems, "sealed binding")
	}
	if o.RequestHash != hash {
		problems = append(problems, "request hash")
	}
	if !slices.Equal(o.Evidence, evidence) {
		problems = append(problems, "evidence")
	}
	if !o.SubmittedAt.Equal(result.Observation.SubmittedAt) || !o.SubmittedAt.Equal(decision.DecidedAt) || result.Decision == nil ||
		!o.SubmittedAt.Equal(result.Decision.DecidedAt) {
		problems = append(problems, "submittedAt")
	}
	if idempotencyKey != want.key || o.Receipt != (gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: principalKey(want.by), IdempotencyKey: want.key}) {
		problems = append(problems, "receipt ref")
	}
	presence := object{"want": want.presence}
	switch p := o.Presence; {
	case !want.presence:
		if p != nil {
			problems = append(problems, "an unexpected presence receipt")
		}
	case want.challenge == "":
		t.Fatalf("%s: a settling approval names no challenge to read back", step)
	default:
		challenge := requireChallengeState(t, h, step+"/challenge", want.challenge, 2, challengeConsumed)
		presence["challenge"], presence["binding_digest"] = want.challenge, challenge.BindingDigest
		if p == nil || p.ChallengeKey != want.challenge || p.BindingDigest != challenge.BindingDigest || p.Verifier != challengeVerifier ||
			!p.ConfirmedAt.Equal(challenge.ConfirmedAt) || challenge.ConsumedAt == nil || !p.ConsumedAt.Equal(*challenge.ConsumedAt) ||
			!p.ConsumedAt.Equal(o.SubmittedAt) || !p.UserPresent || !p.UserVerified || challenge.Actor != actorKeyOf(want.by) {
			problems = append(problems, "presence receipt")
		}
	}
	h.rec.readback(t, h.cell, step+"/observation-check", "stored settling observation compared with the request, the registry record, the sealed instance, the result and the decision", object{
		"key": key, "generation": generation, "actor": o.ActorKey, "statement": o.Statement, "leaves": o.Leaves, "adverse": o.Adverse,
		"request_hash_matches": o.RequestHash == hash, "evidence": len(o.Evidence), "submitted_at": o.SubmittedAt,
		"decided_at": decision.DecidedAt, "receipt": o.Receipt, "presence": presence, "problems": problems,
	})
	if len(problems) != 0 {
		t.Fatalf("%s: the stored settling observation differs in %v: %+v", step, problems, o)
	}
	return o
}

// requireCountedObservations requires every observation the sealed
// decision counted to be, entry for entry, a copy of its stored immutable
// observation record (identity, leaves and adversity as recorded at
// submission), and the settled tally to index exactly those entries.
func (h *host) requireCountedObservations(t testing.TB, step string, decision gateattest.Decision, tally gateattest.Tally) {
	t.Helper()
	if len(tally.Entries) != len(decision.Observations) {
		t.Fatalf("%s: the tally indexes %d observations, the decision counted %d", step, len(tally.Entries), len(decision.Observations))
	}
	for i, counted := range decision.Observations {
		stored, generation := checkpointReadback(t, h, step+"/counted-observation", counted.Key, gateattest.DecodeObservation)
		if generation != 1 {
			t.Fatalf("%s: counted observation %d (%s) is at generation %d", step, i, counted.Key, generation)
		}
		entry, err := gateattest.EntryOf(stored)
		check(t, err)
		if string(marshal(t, entry)) != string(marshal(t, counted.TallyEntry)) || string(marshal(t, entry)) != string(marshal(t, tally.Entries[i])) {
			t.Fatalf("%s: decision entry %d is not a copy of its stored observation: decision %+v, stored %+v, tally %+v", step, i, counted.TallyEntry, entry, tally.Entries[i])
		}
	}
}

// requirePending runs one gate.attest call that must record a pending
// observation: the result names the caller's observation and no decision,
// at the unchanged head; only checkpoints and the receipt change; and the
// commit ran behind one fence admission (begin, acquire, committed).
func (h *host) requirePending(t testing.TB, step string, fx *attestFixture, by model.PrincipalRef, statement string, params object, leaves []string, presence bool) (gateattest.AttestResult, rpcResult) {
	t.Helper()
	gate, _ := params["ref"].(object)
	gateID, _ := gate["id"].(string)
	before := h.digest(t, step+"/before")
	tickets := fx.fence.count()
	call := h.call(t, step, by, gateattest.Method, params)
	result := attestResult(t, step, call)
	after := h.digest(t, step+"/after")
	observationKey, err := gateattest.ObservationKey(nodeRef(gateID), 1, actorKeyOf(by), statement)
	check(t, err)
	if call.Replayed || result.Gate.ID != gateID || result.Epoch != 1 || result.Status != gateattest.StatusPending || result.Decision != nil ||
		result.Revision.String() != revisionText(before.Head) || result.Observation.Statement != statement ||
		result.Observation.Key != observationKey || result.Observation.Presence != presence || !slices.Equal(result.Observation.Leaves, leaves) {
		t.Fatalf("%s: unexpected pending result %s", step, call.Result)
	}
	h.assertCheckpointOnly(t, step, "a graph publication by the pending observation's CommitNoop", before, after, true)
	ticket := tickets + 1
	trace := fx.fence.events(ticket)
	h.rec.readback(t, h.cell, step+"/fence", "admission fence trace of the pending commit", object{
		"ticket": ticket, "events": trace, "intent_terminal": fx.fence.intent(ticket).Terminal,
	})
	if fx.fence.count() != ticket || !slices.Equal(trace, []string{"begin", "acquire", "committed"}) || fx.fence.intent(ticket).Terminal {
		t.Fatalf("%s: fence admissions %d, ticket %d trace %v", step, fx.fence.count()-tickets, ticket, trace)
	}
	return result, call
}

// requireDecisionEvent reads the whole log through the engine events
// reader (labelled diagnostic) and requires it to read without error, to
// keep every earlier event, and to add exactly the decision's bead.updated
// event for the gate at revision: the /status change from pending to the
// decided status, set by gate.attest, by the deciding principal.
func (h *host) requireDecisionEvent(t testing.TB, step string, earlier []model.DurableEvent, revision uint64, gateID, to string, by model.PrincipalRef) []model.DurableEvent {
	t.Helper()
	events, err := h.eventsDiagnostic(t, step)
	if err != nil {
		t.Fatalf("%s: the engine events reader failed after the decision: %s", step, redactText(err.Error()))
	}
	if len(events) != len(earlier)+1 {
		t.Fatalf("%s: want %d events (one new bead.updated), got %d", step, len(earlier)+1, len(events))
	}
	for i, e := range earlier {
		if events[i].Type != e.Type || events[i].Resource != e.Resource || events[i].Revision.String() != e.Revision.String() || events[i].Index.String() != e.Index.String() {
			t.Fatalf("%s: earlier event %d changed: %+v -> %+v", step, i, e, events[i])
		}
	}
	last := events[len(events)-1]
	beforeFields, _ := last.Before["fields"].(map[string]any)
	afterFields, _ := last.After["fields"].(map[string]any)
	if last.Type != model.EventBeadUpdated || last.Resource != "bead/"+gateID || last.Revision.String() != revisionText(revision) ||
		!slices.Equal(last.Changed, []string{"/status"}) || beforeFields["status"] != gateattest.StatusPending || afterFields["status"] != to ||
		last.SetBy["status"] != gateattest.Method || principalKey(last.Principal) != principalKey(by) {
		t.Fatalf("%s: unexpected decision event %+v", step, last)
	}
	return events
}

// requireSeedEvents requires the seeded log to be readable: the ontology
// source and every seeded bead.
func requireSeedEvents(t testing.TB, step string, events []model.DurableEvent, beads int) {
	t.Helper()
	created := 0
	applied := 0
	for _, e := range events {
		switch e.Type {
		case model.EventBeadCreated:
			created++
		case model.EventOntologyApplied:
			applied++
		}
	}
	if applied != 1 || created != beads {
		t.Fatalf("%s: the seeded log reads %d ontology.applied and %d bead.created events, want 1 and %d", step, applied, created, beads)
	}
}

// requireChallengeState requires a fixture challenge at generation with
// state, as labelled readback.
func requireChallengeState(t testing.TB, h *host, step, key string, generation uint64, state string) challengeRecord {
	t.Helper()
	challenge, got := checkpointReadback(t, h, step, key, decodeChallenge)
	if got != generation || challenge.State != state || (state == challengeConfirmed) != (challenge.ConsumedAt == nil) {
		t.Fatalf("%s: challenge %s at generation %d state %q consumedAt %v, want generation %d state %q", step, key, got, challenge.State, challenge.ConsumedAt, generation, state)
	}
	return challenge
}

// TestAT2Commit is the AT2-commit cell. On each engine, through the public
// loopback route of the stock fixed host with the gate.attest extension:
//  1. bead.get of review-1 is pending;
//  2. user:reviewer's approve with the fixture-confirmed challenge C1 bound
//     to that exact request (key K1) is pending with leaves
//     [human_approval] and presence: the head is unchanged, only
//     checkpoints and the receipt changed; readback shows the observation
//     O1 with its presence receipt, the one-entry tally and C1 consumed
//     with the same binding digest; the events reader shows no new event;
//  3. service:ci's ci_pass (key K2) settles the epoch: accepted with a
//     success decision dispatching authorize_release at H0+1, one commit
//     whose changeset is service:ci's /status patch of review-1 with one
//     bead.updated event published under gate.attest; the decision record
//     and the settled tally read back;
//  4. bead.get of review-1 is accepted at H0+1;
//  5. the engine events reader (labelled diagnostic) reads the whole log
//     without error, including the bead.updated event.
func TestAT2Commit(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		rec.cell(t, "AT2-commit", "gate.attest and bead.get over loopback HTTP JSON-RPC through the gate.attest host extension and labelled test adapters", func(t *testing.T) {
			h, fx := newAttestHost(t, e, rec, "AT2-commit")
			gate := nodeRef("review-1")
			instance := fx.sealed(t, "review-1")
			seeded := h.digest(t, "seeded")
			h0 := seeded.Head
			eventsBefore, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}
			requireSeedEvents(t, "events-before", eventsBefore, 4)

			// 1. The review gate is pending.
			view, _ := h.beadGet(t, "get-pending", reviewer(), "review-1")
			if view.ID != "review-1" || view.Type != gateattest.ReviewGateType || view.Project != project || view.Status != gateattest.StatusPending {
				t.Fatalf("get-pending: want review-1 review/%s pending, got %+v", project, view)
			}
			r0 := view.Revision
			afterRead := h.digest(t, "after-get-pending")
			h.assertZeroWrite(t, "get-pending", "a durable write on the guarded read path", seeded, afterRead)

			// 2. The reviewer's present approval is a pending observation.
			k1 := idempotencyKey("AT2-commit/" + e.name + "/approve")
			p1 := attestParams("review-1", gateattest.StatementApprove, k1, "at2-c1")
			c1 := h.confirmChallenge(t, "confirm-c1", fx, "at2-c1", reviewer(), p1, 5*time.Minute)
			approved, _ := h.requirePending(t, "approve", fx, reviewer(), gateattest.StatementApprove, p1, []string{gateattest.LeafHumanApproval}, true)
			if approved.Revision.String() != revisionText(h0) {
				t.Fatalf("approve: want revision H0=%d, got %s", h0, approved.Revision)
			}
			o1Key := approved.Observation.Key
			o1, generation := checkpointReadback(t, h, "approve/observation", o1Key, gateattest.DecodeObservation)
			requestHash, err := gateattest.RequestHash(marshal(t, p1))
			check(t, err)
			fx.mu.Lock()
			reviewerRecord := fx.principals[actorKeyOf(reviewer())]
			fx.mu.Unlock()
			if generation != 1 || o1.Gate.ID != "review-1" || o1.Epoch != 1 || o1.Statement != gateattest.StatementApprove || o1.Arm != gateattest.ArmSelf ||
				o1.ActorKey != actorKeyOf(reviewer()) || actorKeyOf(o1.Identity.Actor) != actorKeyOf(reviewer()) ||
				o1.Identity.Issuer != gateattest.IssuerPeople || o1.Identity.Installation != installation ||
				o1.Identity.PrincipalType != gateattest.PrincipalTypeHuman || o1.Identity.CredentialID != reviewerRecord.CredentialID ||
				!reflect.DeepEqual(o1.Leaves, []gateattest.Counted{{Leaf: gateattest.LeafHumanApproval, CountKey: actorKeyOf(reviewer())}}) || o1.Adverse ||
				o1.Policy != instance.Policy || o1.PolicyDigest != instance.PolicyDigest || o1.WorkloadCommitment != instance.WorkloadCommitment ||
				o1.RequestHash != requestHash || len(o1.Evidence) != 0 || !o1.SubmittedAt.Equal(approved.Observation.SubmittedAt) ||
				o1.Receipt != (gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: principalKey(reviewer()), IdempotencyKey: k1}) {
				t.Fatalf("approve: observation readback generation %d %+v", generation, o1)
			}
			if p := o1.Presence; p == nil || p.ChallengeKey != c1 || p.Verifier != challengeVerifier || !p.UserPresent || !p.UserVerified ||
				!p.ConsumedAt.Equal(o1.SubmittedAt) {
				t.Fatalf("approve: observation presence receipt %+v", o1.Presence)
			}
			challenge := requireChallengeState(t, h, "approve/challenge", c1, 2, challengeConsumed)
			if challenge.BindingDigest != o1.Presence.BindingDigest || !challenge.ConsumedAt.Equal(o1.Presence.ConsumedAt) || challenge.Actor != actorKeyOf(reviewer()) {
				t.Fatalf("approve: challenge C1 %+v does not match the observation's presence receipt %+v", challenge, o1.Presence)
			}
			tallyKey, err := gateattest.TallyKey(gate, 1)
			check(t, err)
			tally, generation := checkpointReadback(t, h, "approve/tally", tallyKey, gateattest.DecodeTally)
			if generation != 1 || len(tally.Entries) != 1 || tally.Entries[0].Key != o1Key || tally.Settled || tally.DecisionKey != "" ||
				tally.Policy != instance.Policy || tally.PolicyDigest != instance.PolicyDigest || tally.WorkloadCommitment != instance.WorkloadCommitment {
				t.Fatalf("approve: tally readback generation %d %+v", generation, tally)
			}
			decisionKey, err := gateattest.DecisionKey(gate, 1)
			check(t, err)
			if cp := h.loadCheckpoint(t, "approve/decision-absent", decisionKey); cp.Generation != 0 {
				t.Fatalf("approve: a decision exists after a pending observation (generation %d)", cp.Generation)
			}
			eventsAfterApprove, err := h.eventsDiagnostic(t, "events-after-approve")
			if err != nil {
				t.Fatalf("events-after-approve: the engine events reader failed: %s", redactText(err.Error()))
			}
			if len(eventsAfterApprove) != len(eventsBefore) {
				t.Fatalf("events-after-approve: a pending observation must publish no event: %d -> %d events", len(eventsBefore), len(eventsAfterApprove))
			}

			// 3. service:ci's ci_pass settles the epoch at H0+1.
			k2 := idempotencyKey("AT2-commit/" + e.name + "/ci_pass")
			accepted, _ := h.requireTerminal(t, "ci-pass", fx, terminalWant{
				gate: "review-1", subject: "release-1", statement: gateattest.StatementCIPass, by: ciService(), key: k2,
				outcome: gateattest.OutcomeSuccess, action: gateattest.ActionAuthorizeRelease, to: gateattest.StatusAccepted, fromRevision: r0,
				entries: []decisionEntry{{reviewer(), gateattest.StatementApprove, true}, {ciService(), gateattest.StatementCIPass, true}},
				leaves: []gateattest.LeafResult{
					{ID: gateattest.LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(reviewer())}},
					{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService())}},
					{ID: gateattest.LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
				},
				contributors: []model.PrincipalRef{reviewer()},
			}, attestParams("review-1", gateattest.StatementCIPass, k2, ""))
			h1 := h0 + 1
			if accepted.Revision.String() != revisionText(h1) || !slices.Equal(accepted.Observation.Leaves, []string{gateattest.LeafVerification}) {
				t.Fatalf("ci-pass: want the decision at H0+1=%d with leaves [verification], got %+v", h1, accepted)
			}
			groupKey, err := gateattest.GroupKey(gate, 1, actorKeyOf(ciService()), gateattest.GroupCIResult)
			check(t, err)
			if group, generation := checkpointReadback(t, h, "ci-pass/group", groupKey, gateattest.DecodeGroup); generation != 1 || group.ObservationKey != accepted.Observation.Key {
				t.Fatalf("ci-pass: exclusive group readback generation %d %+v", generation, group)
			}
			afterDecision := h.digest(t, "after-ci-pass")

			// 4. The review gate is accepted at H0+1.
			settled, _ := h.beadGet(t, "get-accepted", reviewer(), "review-1")
			if settled.ID != "review-1" || settled.Status != gateattest.StatusAccepted || settled.Revision != h1 {
				t.Fatalf("get-accepted: want review-1 accepted at revision %d, got %+v", h1, settled)
			}
			afterGet := h.digest(t, "after-get-accepted")
			h.assertZeroWrite(t, "get-accepted", "a durable write on the guarded read path", afterDecision, afterGet)

			// 5. The engine events reader reads the whole log.
			events := h.requireDecisionEvent(t, "events-after-decision", eventsBefore, h1, "review-1", gateattest.StatusAccepted, ciService())
			h.rec.readback(t, h.cell, "summary", "AT2 commit outcome", object{
				"engine": e.name, "h0": h0, "r0": r0, "decision_revision": h1, "head": afterGet.Head, "receipts": afterGet.Receipts,
				"checkpoints": afterGet.Checkpoints, "events": len(events), "fence_tickets": fx.fence.count(),
				"observation_o1": o1Key, "challenge_c1": c1, "decision": decisionKey,
			})
		})
	})
}

// TestAT5Veto is the AT5-veto cell. On each engine, through the public
// loopback route:
//   - pass-then-veto (review-5): service:ci's ci_pass is pending;
//     service:ci2's eligible ci_fail declines the gate with a failure
//     decision dispatching reject_release in one commit at head+1 with one
//     bead.updated event; a later approve with a valid fixture-confirmed
//     challenge is refused epoch_settled with nothing written and the
//     challenge left unconsumed; bead.get reads declined; the events reader
//     still reads the whole log;
//   - approve-then-veto (review-6): user:reviewer's present approve is
//     pending; service:ci2's ci_fail declines the gate the same way.
func TestAT5Veto(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		rec.cell(t, "AT5-veto", "gate.attest and bead.get over loopback HTTP JSON-RPC through the gate.attest host extension and labelled test adapters", func(t *testing.T) {
			h, fx := newAttestHost(t, e, rec, "AT5-veto")
			for _, suffix := range []string{"5", "6"} {
				h.seedPair(t, "seed-pair-"+suffix, suffix)
				h.sealGate(t, "seal-review-"+suffix, fx, "review-"+suffix, "release-"+suffix, author(), nil)
			}
			key := func(label string) string { return idempotencyKey("AT5-veto/" + e.name + "/" + label) }
			veto := func(gateID string, entries []decisionEntry, leaves []gateattest.LeafResult) terminalWant {
				return terminalWant{
					gate: gateID, subject: "release-" + gateID[len("review-"):], statement: gateattest.StatementCIFail, by: ciService2(),
					key: key(gateID + "/ci_fail"), outcome: gateattest.OutcomeFailure, action: gateattest.ActionRejectRelease,
					to: gateattest.StatusDeclined, entries: entries, leaves: leaves, contributors: []model.PrincipalRef{},
				}
			}
			events, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}
			requireSeedEvents(t, "events-before", events, 8)

			rec.subcell(t, "AT5-veto", "pass-then-veto", func(t *testing.T) {
				view, _ := h.beadGet(t, "pass-then-veto/get-pending", reviewer(), "review-5")
				if view.Status != gateattest.StatusPending {
					t.Fatalf("pass-then-veto/get-pending: review-5 is %q", view.Status)
				}
				// 1. ci_pass is pending.
				h.requirePending(t, "pass-then-veto/ci-pass", fx, ciService(), gateattest.StatementCIPass,
					attestParams("review-5", gateattest.StatementCIPass, key("review-5/ci_pass"), ""), []string{gateattest.LeafVerification}, false)
				// 2. An eligible ci_fail declines the gate.
				want := veto("review-5",
					[]decisionEntry{{ciService(), gateattest.StatementCIPass, true}, {ciService2(), gateattest.StatementCIFail, false}},
					[]gateattest.LeafResult{
						{ID: gateattest.LeafHumanApproval, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
						{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService())}},
						{ID: gateattest.LeafVeto, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService2())}},
					})
				want.fromRevision = view.Revision
				declined, _ := h.requireTerminal(t, "pass-then-veto/ci-fail", fx, want, attestParams("review-5", gateattest.StatementCIFail, want.key, ""))
				if !slices.Equal(declined.Observation.Leaves, []string{gateattest.LeafVeto}) {
					t.Fatalf("pass-then-veto/ci-fail: want leaves [veto], got %v", declined.Observation.Leaves)
				}
				decisionRevision, err := declined.Revision.Uint64()
				check(t, err)
				// 3. A valid approval after the veto is refused: the veto is sticky.
				approveKey := key("review-5/approve")
				approve := attestParams("review-5", gateattest.StatementApprove, approveKey, "at5-review-5")
				challenge := h.confirmChallenge(t, "pass-then-veto/confirm-challenge", fx, "at5-review-5", reviewer(), approve, 5*time.Minute)
				before := h.digest(t, "pass-then-veto/approve-after-veto/before")
				tickets := fx.fence.count()
				refused := h.call(t, "pass-then-veto/approve-after-veto", reviewer(), gateattest.Method, approve)
				after := h.digest(t, "pass-then-veto/approve-after-veto/after")
				requireExactRefusal(t, "pass-then-veto/approve-after-veto", refused, refusalWant{status: http.StatusOK, code: string(gateattest.CodePreconditionFailed),
					details: object{"reason": string(gateattest.ReasonEpochSettled)}})
				h.assertZeroWrite(t, "pass-then-veto/approve-after-veto", "a write by a refused attestation on a settled epoch", before, after)
				if fx.fence.count() != tickets {
					t.Fatalf("pass-then-veto/approve-after-veto: a refused attestation began a fence admission")
				}
				requireChallengeState(t, h, "pass-then-veto/approve-after-veto/challenge", challenge, 1, challengeConfirmed)
				// 4. The gate reads declined.
				final, _ := h.beadGet(t, "pass-then-veto/get-declined", reviewer(), "review-5")
				if final.Status != gateattest.StatusDeclined || final.Revision != decisionRevision {
					t.Fatalf("pass-then-veto/get-declined: want review-5 declined at %d, got %+v", decisionRevision, final)
				}
				// 5. The events reader still reads the whole log.
				events = h.requireDecisionEvent(t, "pass-then-veto/events", events, decisionRevision, "review-5", gateattest.StatusDeclined, ciService2())
			})

			rec.subcell(t, "AT5-veto", "approve-then-veto", func(t *testing.T) {
				view, _ := h.beadGet(t, "approve-then-veto/get-pending", reviewer(), "review-6")
				if view.Status != gateattest.StatusPending {
					t.Fatalf("approve-then-veto/get-pending: review-6 is %q", view.Status)
				}
				// 1. A present approval is pending.
				approveKey := key("review-6/approve")
				approve := attestParams("review-6", gateattest.StatementApprove, approveKey, "at5-review-6")
				challenge := h.confirmChallenge(t, "approve-then-veto/confirm-challenge", fx, "at5-review-6", reviewer(), approve, 5*time.Minute)
				h.requirePending(t, "approve-then-veto/approve", fx, reviewer(), gateattest.StatementApprove, approve, []string{gateattest.LeafHumanApproval}, true)
				requireChallengeState(t, h, "approve-then-veto/approve/challenge", challenge, 2, challengeConsumed)
				// 2. An eligible ci_fail declines the gate.
				want := veto("review-6",
					[]decisionEntry{{reviewer(), gateattest.StatementApprove, true}, {ciService2(), gateattest.StatementCIFail, false}},
					[]gateattest.LeafResult{
						{ID: gateattest.LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(reviewer())}},
						{ID: gateattest.LeafVerification, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
						{ID: gateattest.LeafVeto, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService2())}},
					})
				want.fromRevision = view.Revision
				declined, _ := h.requireTerminal(t, "approve-then-veto/ci-fail", fx, want, attestParams("review-6", gateattest.StatementCIFail, want.key, ""))
				decisionRevision, err := declined.Revision.Uint64()
				check(t, err)
				// 3. The gate reads declined.
				final, _ := h.beadGet(t, "approve-then-veto/get-declined", reviewer(), "review-6")
				if final.Status != gateattest.StatusDeclined || final.Revision != decisionRevision {
					t.Fatalf("approve-then-veto/get-declined: want review-6 declined at %d, got %+v", decisionRevision, final)
				}
				// 4. The events reader still reads the whole log.
				events = h.requireDecisionEvent(t, "approve-then-veto/events", events, decisionRevision, "review-6", gateattest.StatusDeclined, ciService2())
			})

			final := h.digest(t, "final")
			h.rec.readback(t, h.cell, "summary", "AT5 veto outcome", object{
				"engine": e.name, "head": final.Head, "receipts": final.Receipts, "checkpoints": final.Checkpoints,
				"events": len(events), "fence_tickets": fx.fence.count(),
			})
		})
	})
}

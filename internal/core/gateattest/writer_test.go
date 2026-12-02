package gateattest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

// Unit-test port doubles. Each double answers only from the explicit facts
// a case registers: an unregistered caller resolves inactive, an unlisted
// permit tuple is denied, an unknown challenge is missing. Principal facts,
// sealed instances and challenge consumption live in the store so the
// writer's guards and compare-and-set stages run against real drivers.

// testPrincipals resolves registered callers. Recheck and Live guard the
// caller's fact key at commit; a lapsed caller rechecks inactive and is not
// live.
type testPrincipals struct {
	mu      sync.Mutex
	callers map[string]Caller
	lapsed  map[string]bool
}

func principalFact(actorKey string) string { return "test/principal/" + actorKey }

func (p *testPrincipals) lookup(actor model.PrincipalRef) Caller {
	p.mu.Lock()
	defer p.mu.Unlock()
	key, _ := ActorKey(actor)
	c, ok := p.callers[key]
	if !ok {
		return Caller{Actor: actor, Reason: "unregistered"}
	}
	if p.lapsed[key] {
		return Caller{Actor: c.Actor, Reason: "lapsed"}
	}
	return c
}

func (p *testPrincipals) Resolve(_ context.Context, by model.PrincipalRef, _ time.Time) (Caller, error) {
	return p.lookup(by), nil
}

func (p *testPrincipals) LockRequests(c Caller) ([]driver.LockRequest, error) {
	key, _ := ActorKey(c.Actor)
	return []driver.LockRequest{factLockOf(principalFact(key), driver.LockShare)}, nil
}

func (p *testPrincipals) Recheck(ctx context.Context, tx driver.WriteTx, c Caller, _ time.Time) (Caller, error) {
	key, _ := ActorKey(c.Actor)
	if err := tx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, principalFact(key), 0); err != nil {
		return Caller{}, err
	}
	return p.lookup(c.Actor), nil
}

func (p *testPrincipals) IdentityLockRequests(id Identity) ([]driver.LockRequest, error) {
	key, _ := id.ActorKey()
	return []driver.LockRequest{factLockOf(principalFact(key), driver.LockShare)}, nil
}

func (p *testPrincipals) Live(ctx context.Context, tx driver.WriteTx, id Identity, now time.Time) (bool, error) {
	key, _ := id.ActorKey()
	if err := tx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, principalFact(key), 0); err != nil {
		return false, err
	}
	c := p.lookup(id.Actor)
	return c.Active && c.ExpiresAt.After(now), nil
}

func factLockOf(key string, mode driver.LockMode) driver.LockRequest {
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: driver.ReadFact(key)}, Mode: mode}
}

// testChallenge is one fixture-confirmed presence challenge bound to an
// actor, a statement and an idempotency key.
type testChallenge struct {
	actor, statement, key string
	confirmed, expires    time.Time
}

// testPresence consumes registered challenges once: the consumed mark is a
// checkpoint staged in the writer's transaction.
type testPresence struct {
	store      driver.CheckpointStore
	challenges map[string]testChallenge
}

func challengeKey(id string) string { return "test/presence/" + Frame(id) }

func presenceRefusal(class string) error {
	return &model.Error{Message: "human presence check required",
		Data: model.ErrorData{Code: CodeHumanPresenceRequired, Details: map[string]any{"class": class, "reason": "unit_test"}}, NotRetryable: true}
}

func (p *testPresence) LockRequests(id string, _ PresenceRequest) ([]driver.LockRequest, error) {
	return []driver.LockRequest{factLockOf(challengeKey(id), driver.LockUpdate)}, nil
}

func (p *testPresence) Consume(ctx context.Context, tx driver.WriteTx, id string, want PresenceRequest, now time.Time) (PresenceReceipt, error) {
	c, ok := p.challenges[id]
	if !ok {
		return PresenceReceipt{}, presenceRefusal("missing")
	}
	cp, err := p.store.LoadCheckpoint(ctx, challengeKey(id))
	if err != nil {
		return PresenceReceipt{}, err
	}
	if cp.Generation != 0 {
		return PresenceReceipt{}, presenceRefusal("replayed")
	}
	actor, _ := ActorKey(want.Caller.Actor)
	if actor != c.actor || want.Gate.Statement != c.statement || want.IdempotencyKey != c.key || !now.Before(c.expires) {
		return PresenceReceipt{}, presenceRefusal("stale")
	}
	if err := tx.(driver.CheckpointWriteTx).StageCheckpoint(ctx, challengeKey(id), 0, []byte(`{"consumed":true}`)); err != nil {
		return PresenceReceipt{}, err
	}
	return PresenceReceipt{ChallengeKey: challengeKey(id), BindingDigest: Frame(c.actor, c.statement, c.key), Verifier: "gateattest-unit-test",
		ConfirmedAt: c.confirmed, ConsumedAt: now, UserPresent: true, UserVerified: true}, nil
}

// testPermit is one explicit attest permit tuple.
type testPermit struct{ actor, gateType, project, statement, issuer string }

// testAuthority permits exactly the listed tuples and shows the gate to the
// listed actors.
type testAuthority struct {
	visible map[string]bool
	permits map[testPermit]bool
}

func (a *testAuthority) Decide(_ context.Context, _ driver.Reader, by model.PrincipalRef, target AttestTarget) (AuthorityDecision, error) {
	key, _ := ActorKey(by)
	permit := a.permits[testPermit{key, target.GateType, target.Project, target.Statement, target.Issuer}]
	return AuthorityDecision{Permit: permit, Visible: a.visible[key], Chain: []string{}}, nil
}

// testFence records the admission lifecycle and refuses stopped actors.
type testFence struct {
	mu      sync.Mutex
	stopped map[string]bool
	trace   []string
}

type testTicket struct {
	fence *testFence
	actor string
}

func (f *testFence) record(event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, event)
}

func (f *testFence) events() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.trace)
}

func (f *testFence) Begin(_ context.Context, intent FenceIntent) (FenceTicket, error) {
	f.record("begin")
	key, _ := ActorKey(intent.Actor)
	return &testTicket{fence: f, actor: key}, nil
}

func (t *testTicket) Acquire(context.Context) error {
	t.fence.record("acquire")
	t.fence.mu.Lock()
	stopped := t.fence.stopped[t.actor]
	t.fence.mu.Unlock()
	if stopped {
		return &model.Error{Message: "actor is stopped", Data: model.ErrorData{Code: CodeForbidden, Details: map[string]any{"reason": "stopped"}}, NotRetryable: true}
	}
	return nil
}
func (t *testTicket) Committed()                  { t.fence.record("committed") }
func (t *testTicket) Aborted()                    { t.fence.record("aborted") }
func (t *testTicket) Indeterminate(reason string) { t.fence.record("indeterminate") }

// testInstances reads sealed instances from the checkpoint plane under the
// ordinary track's key layout, gate/instance/<Frame(id, branch)>, with the
// payload {"kind":"gate.instance","instance":...}.
type testInstances struct{ store driver.CheckpointStore }

func instanceKey(gate model.Ref) string {
	gate = normalizeRef(gate)
	return "gate/instance/" + Frame(gate.ID, gate.Branch.String())
}

func instancePayload(t *testing.T, instance gatestate.Instance) []byte {
	t.Helper()
	body, err := gatestate.CanonicalBytes(instance)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]json.RawMessage{"kind": json.RawMessage(`"gate.instance"`), "instance": body})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func (s *testInstances) decode(cp driver.Checkpoint) (gatestate.Instance, error) {
	var envelope struct {
		Kind     string          `json:"kind"`
		Instance json.RawMessage `json:"instance"`
	}
	if err := json.Unmarshal(cp.Payload, &envelope); err != nil || envelope.Kind != "gate.instance" {
		return gatestate.Instance{}, fmt.Errorf("invalid sealed instance payload")
	}
	return gatestate.Decode(envelope.Instance)
}

func (s *testInstances) LockRequests(gate model.Ref) ([]driver.LockRequest, error) {
	request, err := FactLock(instanceKey(gate), driver.LockShare)
	return []driver.LockRequest{request}, err
}

func (s *testInstances) Instance(ctx context.Context, gate model.Ref) (gatestate.Instance, uint64, bool, error) {
	cp, err := s.store.LoadCheckpoint(ctx, instanceKey(gate))
	if err != nil || cp.Generation == 0 {
		return gatestate.Instance{}, 0, false, err
	}
	instance, err := s.decode(cp)
	return instance, cp.Generation, err == nil, err
}

func (s *testInstances) Recheck(ctx context.Context, tx driver.WriteTx, gate model.Ref, generation uint64) (gatestate.Instance, error) {
	cp, err := s.store.LoadCheckpoint(ctx, instanceKey(gate))
	if err != nil {
		return gatestate.Instance{}, err
	}
	if cp.Generation != generation {
		return gatestate.Instance{}, fmt.Errorf("%w: sealed instance generation %d, planned %d", ErrStale, cp.Generation, generation)
	}
	if err := tx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, instanceKey(gate), generation); err != nil {
		return gatestate.Instance{}, err
	}
	return s.decode(cp)
}

func (s *testInstances) ForSubject(context.Context, model.Ref, string) (model.Ref, uint64, bool, error) {
	return model.Ref{}, 0, false, nil
}

func (s *testInstances) SubjectLockRequests(model.Ref) ([]driver.LockRequest, error) { return nil, nil }

// writerFixture is one engine's writer over the production storage, gate
// node and policy ports and the unit-test doubles above, with the base
// gate review-1 sealed for release-1 (author user:author) at epoch 1.
type writerFixture struct {
	h          *testHost
	now        time.Time
	writer     *Writer
	storage    *CheckpointStorage
	principals *testPrincipals
	presence   *testPresence
	authority  *testAuthority
	fence      *testFence
	instance   gatestate.Instance
}

var (
	testAuthor   = model.PrincipalRef{Kind: "user", ID: "author"}
	testReviewer = model.PrincipalRef{Kind: "user", ID: "reviewer"}
	testCI       = model.PrincipalRef{Kind: "service", ID: "ci"}
	testCI2      = model.PrincipalRef{Kind: "service", ID: "ci2"}
)

func testCaller(actor model.PrincipalRef, issuer, principalType string, expires time.Time) Caller {
	return Caller{Installation: InstallationProduction, Issuer: issuer, Subject: actor.ID + "-subject", Kind: actor.Kind,
		Principal: testNode("principal-" + actor.ID), PrincipalType: principalType, Actor: actor, CredentialID: "credential-" + actor.ID,
		CredentialGeneration: 1, BindingGeneration: 1, IssuerGeneration: 1, NodeGeneration: 1, ExpiresAt: expires, Active: true}
}

func newWriterFixture(t *testing.T, h *testHost) *writerFixture {
	t.Helper()
	f := &writerFixture{h: h, now: time.Date(2026, 12, 2, 23, 45, 0, 0, time.UTC)}
	release, _ := h.seedPair(t, "1")
	policies := DeployReviewPolicies()
	digest, ok := policies.Digest(DeployReviewPolicy)
	if !ok {
		t.Fatal("deploy_review is not registered")
	}
	f.instance = gatestate.Instance{
		Gate: testNode("review-1"), Subject: testNode("release-1"), Action: "deploy", Policy: DeployReviewPolicy, PolicyDigest: digest,
		Epoch: 1, WorkloadCommitment: Frame("workload", "release-1"), Duties: []gatestate.Duty{{Name: DutySubjectAuthor, Actor: testAuthor}},
		CreationRevision: release,
	}
	h.seedCheckpoints(t, map[string][]byte{instanceKey(f.instance.Gate): instancePayload(t, f.instance)})

	expires := f.now.Add(time.Hour)
	reviewer := testCaller(testReviewer, IssuerPeople, PrincipalTypeHuman, expires)
	reviewer.Fields = map[string]Scalar{FieldEmployment: StringScalar(EmploymentCurrent)}
	ci := testCaller(testCI, IssuerBuild, PrincipalTypeCIVerifier, expires)
	ci.MemberOf = []model.Ref{testNode(ReleaseTeamID)}
	ci2 := testCaller(testCI2, IssuerBuild, PrincipalTypeCIVerifier, expires)
	ci2.MemberOf = []model.Ref{testNode(ReleaseTeamID)}
	f.principals = &testPrincipals{callers: map[string]Caller{"user:reviewer": reviewer, "service:ci": ci, "service:ci2": ci2}, lapsed: map[string]bool{}}
	checkpoints := h.store.(driver.CheckpointStore)
	f.presence = &testPresence{store: checkpoints, challenges: map[string]testChallenge{}}
	f.authority = &testAuthority{
		visible: map[string]bool{"user:reviewer": true},
		permits: map[testPermit]bool{
			{"user:reviewer", ReviewGateType, testProject, StatementApprove, IssuerPeople}: true,
			{"service:ci", ReviewGateType, testProject, StatementCIPass, IssuerBuild}:      true,
			{"service:ci", ReviewGateType, testProject, StatementCIFail, IssuerBuild}:      true,
			{"service:ci2", ReviewGateType, testProject, StatementCIFail, IssuerBuild}:     true,
		},
	}
	f.fence = &testFence{stopped: map[string]bool{}}
	var err error
	if f.storage, err = NewCheckpointStorage(h.store); err != nil {
		t.Fatal(err)
	}
	f.writer, err = NewWriter(h.store, h.lease, Ports{
		Principals: f.principals, Presence: f.presence, Authority: f.authority, Fence: f.fence,
		Instances: &testInstances{store: checkpoints}, Policies: policies, GateNode: RecordGateNode{SortKey: h.rules.ReadySortKey},
		Storage: f.storage, Clock: func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// request builds a gate.attest request from its params, the way the
// transport does.
func (f *writerFixture) request(t *testing.T, gate, statement string, presence *Carrier, key string) Request {
	t.Helper()
	params := map[string]any{"ref": map[string]string{"id": gate}, "epoch": 1, "statement": statement, "_meta": map[string]string{"idempotencyKey": key}}
	if presence != nil {
		params["humanPresence"] = presence
	}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	req, err := ParseRequest(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func refusalOf(t *testing.T, err error) Refusal {
	t.Helper()
	r, ok := RefusalOf(err)
	if !ok {
		t.Fatalf("not a typed refusal: %v", err)
	}
	return r
}

func TestWriterNew(t *testing.T) {
	store := memory.New()
	ctx := context.Background()
	lease, err := store.Lease(ctx, testLease, driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	storage, err := NewCheckpointStorage(store)
	if err != nil {
		t.Fatal(err)
	}
	ports := Ports{
		Principals: &testPrincipals{}, Presence: &testPresence{}, Authority: &testAuthority{}, Fence: &testFence{},
		Instances: &testInstances{}, Policies: DeployReviewPolicies(), GateNode: RecordGateNode{}, Storage: storage,
		Clock: time.Now,
	}
	if _, err := NewWriter(store, lease, ports); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWriter(nil, lease, ports); !errors.Is(err, ErrNoPort) {
		t.Fatalf("nil store: %v", err)
	}
	if _, err := NewWriter(store, nil, ports); !errors.Is(err, ErrNoPort) {
		t.Fatalf("nil lease: %v", err)
	}
	missing := ports
	missing.Authority = nil
	if _, err := NewWriter(store, lease, missing); !errors.Is(err, ErrNoPort) {
		t.Fatalf("nil authority: %v", err)
	}
	var unbuilt *Writer
	if _, err := unbuilt.Attest(ctx, testCI, Request{}); !errors.Is(err, ErrNoPort) {
		t.Fatalf("unbuilt writer: %v", err)
	}
}

// TestWriterSmoke runs the writer end to end on both engines: a pending
// ci_pass leaves the head unchanged and its observation readable; the same
// request replays the original bytes; a changed request under the same key
// refuses; an approval without presence refuses; the reviewer's present
// approval settles the epoch in one commit that moves the gate node and
// emits a readable bead.updated event; a later veto refuses as settled.
func TestWriterSmoke(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		gate := testNode("review-1")
		head0 := h.head(t)

		// 1. A pending observation: CommitNoop, head unchanged.
		pendingKey := testKey("smoke/ci-pass")
		pending := f.request(t, "review-1", StatementCIPass, nil, pendingKey)
		out, err := f.writer.Attest(h.ctx, testCI, pending)
		if err != nil {
			t.Fatalf("pending ci_pass: %v", err)
		}
		result, err := DecodeResult(out.Result)
		if err != nil {
			t.Fatal(err)
		}
		observationKey, _ := ObservationKey(gate, 1, "service:ci", StatementCIPass)
		if out.Replayed || out.Revision.String() != head0.String() || result.Status != StatusPending || result.Decision != nil ||
			result.Revision.String() != head0.String() || result.Observation.Key != observationKey || result.Observation.Presence ||
			!slices.Equal(result.Observation.Leaves, []string{LeafVerification}) || !result.Observation.SubmittedAt.Equal(f.now) {
			t.Fatalf("pending outcome %+v result %s", out, out.Result)
		}
		if got := h.head(t); got.String() != head0.String() {
			t.Fatalf("a pending observation moved head %s -> %s", head0, got)
		}
		cp := h.peek(t, observationKey)
		observation, err := DecodeObservation(cp.Payload)
		if err != nil || cp.Generation != 1 {
			t.Fatalf("observation readback gen %d: %v", cp.Generation, err)
		}
		hash, _ := RequestHash(pending.Params)
		if observation.ActorKey != "service:ci" || observation.RequestHash != hash || observation.Receipt != (ReceiptRef{Method, "service:ci", pendingKey}) ||
			!reflect.DeepEqual(observation.Leaves, []Counted{{Leaf: LeafVerification, CountKey: "service:ci"}}) || observation.Presence != nil {
			t.Fatalf("observation readback %+v", observation)
		}
		tallyKey, _ := TallyKey(gate, 1)
		tally, err := DecodeTally(h.peek(t, tallyKey).Payload)
		if err != nil || len(tally.Entries) != 1 || tally.Settled {
			t.Fatalf("tally readback %+v %v", tally, err)
		}
		groupKey, _ := GroupKey(gate, 1, "service:ci", GroupCIResult)
		if group, err := DecodeGroup(h.peek(t, groupKey).Payload); err != nil || group.Statement != StatementCIPass {
			t.Fatalf("group readback %+v %v", group, err)
		}
		h.read(t, func(r driver.Reader) {
			receipt, err := r.IdempotencyByKey(h.ctx, "service:ci", "", Method, pendingKey)
			if err != nil || receipt == nil || receipt.RequestHash != hash || len(receipt.Commit.Results) != 1 || !bytes.Equal(receipt.Commit.Results[0].Record, out.Result) {
				t.Fatalf("pending receipt %+v %v", receipt, err)
			}
		})
		wantTrace := []string{"begin", "acquire", "committed"}
		if h.engine == "memory" {
			// The memory engine's CommitNoop does not run the publication
			// fence callback, so the writer reports the admission unproven.
			wantTrace = []string{"begin", "indeterminate"}
		}
		if got := f.fence.events(); !slices.Equal(got, wantTrace) {
			t.Fatalf("pending fence trace %v, want %v", got, wantTrace)
		}

		// 2. The same request replays the original bytes and writes nothing.
		again, err := f.writer.Attest(h.ctx, testCI, pending)
		if err != nil || !again.Replayed || !bytes.Equal(again.Result, out.Result) || again.Revision.String() != out.Revision.String() {
			t.Fatalf("replay %+v %v", again, err)
		}
		if got := f.fence.events(); len(got) != len(wantTrace) {
			t.Fatalf("a replay began an admission: %v", got)
		}

		// 3. A changed request under the same key refuses.
		changed := f.request(t, "review-1", StatementCIFail, nil, pendingKey)
		if _, err := f.writer.Attest(h.ctx, testCI, changed); refusalOf(t, err).Code != CodeIdempotencyKeyReused {
			t.Fatalf("changed request under the same key: %v", err)
		}

		// 4. An approval without a presence proof refuses with nothing written.
		approveKey := testKey("smoke/approve")
		if _, err := f.writer.Attest(h.ctx, testReviewer, f.request(t, "review-1", StatementApprove, nil, approveKey)); refusalOf(t, err) !=
			(Refusal{Code: CodeHumanPresenceRequired, Class: PresenceClassRequired, Reason: ReasonPresenceLeaf}) {
			t.Fatalf("approval without presence: %v", err)
		}

		// 5. The present approval settles the epoch: one commit at head+1.
		f.presence.challenges["challenge-1"] = testChallenge{actor: "user:reviewer", statement: StatementApprove, key: approveKey,
			confirmed: f.now.Add(-time.Minute), expires: f.now.Add(time.Minute)}
		approve := f.request(t, "review-1", StatementApprove, &Carrier{Mode: PresenceModeVerifiedOperation, ChallengeID: "challenge-1"}, approveKey)
		settled, err := f.writer.Attest(h.ctx, testReviewer, approve)
		if err != nil {
			t.Fatalf("present approval: %v", err)
		}
		revision, _ := nextRevision(head0)
		decisionKey, _ := DecisionKey(gate, 1)
		final, err := DecodeResult(settled.Result)
		if err != nil {
			t.Fatal(err)
		}
		wantDecision := &ResultDecision{Outcome: OutcomeSuccess, Action: ActionAuthorizeRelease, Key: decisionKey, Revision: revision, DecidedAt: f.now}
		if settled.Replayed || settled.Revision.String() != revision.String() || final.Status != StatusAccepted || !final.Observation.Presence ||
			!reflect.DeepEqual(final.Decision, wantDecision) || !slices.Equal(final.Observation.Leaves, []string{LeafHumanApproval}) {
			t.Fatalf("settling outcome %+v result %s", settled, settled.Result)
		}
		if got := h.head(t); got.String() != revision.String() {
			t.Fatalf("decision committed at head %s, want %s", got, revision)
		}
		decision, err := DecodeDecision(h.peek(t, decisionKey).Payload)
		if err != nil {
			t.Fatal(err)
		}
		if decision.Outcome != OutcomeSuccess || decision.Revision.String() != revision.String() || len(decision.Observations) != 2 ||
			!decision.Observations[0].Live || !decision.Observations[1].Live || decision.FromStatus != StatusPending || decision.ToStatus != StatusAccepted ||
			!reflect.DeepEqual(decision.Exclusions, []DecisionExclusion{{Duty: DutySubjectAuthor, Key: ExcludePerson, Keys: []string{"user:author"}}}) ||
			decision.Receipt != (ReceiptRef{Method, "user:reviewer", approveKey}) {
			t.Fatalf("decision readback %+v", decision)
		}
		tally, err = DecodeTally(h.peek(t, tallyKey).Payload)
		if err != nil || !tally.Settled || tally.DecisionKey != decisionKey || len(tally.Entries) != 2 {
			t.Fatalf("settled tally %+v %v", tally, err)
		}
		if cp := h.peek(t, challengeKey("challenge-1")); cp.Generation != 1 {
			t.Fatalf("challenge not consumed: generation %d", cp.Generation)
		}
		h.read(t, func(r driver.Reader) {
			state, _, err := (RecordGateNode{}).Read(h.ctx, r, gate)
			if err != nil || state.Status != StatusAccepted || state.Revision.String() != revision.String() {
				t.Fatalf("gate node after the decision %+v %v", state, err)
			}
			cursor := driver.Cursor{Incarnation: r.Snapshot().Incarnation, Revision: head0}
			sets, err := r.Changesets(h.ctx, &cursor, 10)
			if err != nil || len(sets) != 1 {
				t.Fatalf("decision changeset: %d %v", len(sets), err)
			}
			if p, _ := ActorKey(sets[0].Principal); p != "user:reviewer" || sets[0].IdempotencyKey != approveKey || len(sets[0].Events) != 1 {
				t.Fatalf("decision changeset %+v", sets[0])
			}
			event, err := serverevents.HistoryMaterializer{Store: h.store}.Materialize(h.ctx, sets[0], 0)
			if err != nil || event.Type != model.EventBeadUpdated || event.Resource != "bead/review-1" || event.SetBy["status"] != Method {
				t.Fatalf("decision event %+v %v", event, err)
			}
		})
		wantTrace = append(wantTrace, "begin", "acquire", "committed")
		if got := f.fence.events(); !slices.Equal(got, wantTrace) {
			t.Fatalf("decision fence trace %v, want %v", got, wantTrace)
		}

		// 6. A veto after settlement refuses with nothing written.
		vetoKey := testKey("smoke/veto")
		if _, err := f.writer.Attest(h.ctx, testCI2, f.request(t, "review-1", StatementCIFail, nil, vetoKey)); refusalOf(t, err) !=
			(Refusal{Code: CodePreconditionFailed, Reason: ReasonEpochSettled, Hint: preconditionHint(ReasonEpochSettled)}) {
			t.Fatalf("veto after settlement: %v", err)
		}
		vetoObservation, _ := ObservationKey(gate, 1, "service:ci2", StatementCIFail)
		if cp := h.peek(t, vetoObservation); cp.Generation != 0 || h.head(t).String() != revision.String() {
			t.Fatalf("a refused veto wrote: generation %d head %s", cp.Generation, h.head(t))
		}
	})
}

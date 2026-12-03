package gateattest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

// Unit-test port doubles (labelled test doubles, never production ports).
// Each double answers only from the explicit facts a case registers: an
// unregistered caller resolves inactive, an unlisted permit tuple is denied,
// an unknown challenge is missing. Principal facts, sealed instances,
// subject indexes and challenge consumption live in the store's checkpoint
// plane, so the writer's guards and compare-and-set stages run against real
// drivers. Like the production ports, every double reads the store only in
// its planning call and reads nothing inside the write transaction; the
// audit store below fails any test in which a store-level call happens
// while a write transaction is open.

// lapsedFact is the fixture payload that lapses a principal.
var lapsedFact = []byte(`{"lapsed":true}`)

func principalFact(actorKey string) string { return "test/principal/" + actorKey }

func factLockOf(key string, mode driver.LockMode) driver.LockRequest {
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: driver.ReadFact(key)}, Mode: mode}
}

// guardObserved stages a commit-time guard on every observed fact.
func guardObserved(ctx context.Context, tx driver.WriteTx, observed map[string]uint64) error {
	guard, ok := tx.(driver.CheckpointGuardTx)
	if !ok {
		return driver.ErrUnsupported
	}
	for _, key := range sortedKeys(observed) {
		if err := guard.ExpectCheckpoint(ctx, key, observed[key]); err != nil {
			return err
		}
	}
	return nil
}

// testPrincipals resolves registered callers. Static facts are registered
// in memory; the one mutable fact per actor lives in the checkpoint plane at
// principalFact(actorKey), where a labelled fixture write of lapsedFact
// lapses the actor. Resolve and Contributor read that fact before the
// transaction and record its generation; Recheck and Live read nothing and
// guard the recorded generation. LockRequests runs once per planning pass
// of the writer, so it counts passes and fires one-shot race hooks.
type testPrincipals struct {
	store   driver.CheckpointStore
	mu      sync.Mutex
	callers map[string]Caller
	planned map[string]int
	onPlan  map[string]func()
}

func (p *testPrincipals) register(c Caller) {
	key, _ := ActorKey(c.Actor)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.callers[key] = c
}

// arm runs hook once from the next planning pass of actorKey.
func (p *testPrincipals) arm(actorKey string, hook func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onPlan[actorKey] = hook
}

func (p *testPrincipals) passes(actorKey string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.planned[actorKey]
}

func (p *testPrincipals) fact(ctx context.Context, actorKey string) (uint64, bool, error) {
	cp, err := p.store.LoadCheckpoint(ctx, principalFact(actorKey))
	if err != nil {
		return 0, false, err
	}
	return cp.Generation, bytes.Equal(cp.Payload, lapsedFact), nil
}

func (p *testPrincipals) Resolve(ctx context.Context, by model.PrincipalRef, _ time.Time) (Caller, error) {
	key, _ := ActorKey(by)
	generation, lapsed, err := p.fact(ctx, key)
	if err != nil {
		return Caller{}, err
	}
	observed := map[string]uint64{principalFact(key): generation}
	p.mu.Lock()
	c, ok := p.callers[key]
	p.mu.Unlock()
	switch {
	case !ok:
		return Caller{Actor: by, Reason: "unregistered", Observed: observed}, nil
	case lapsed:
		return Caller{Actor: c.Actor, Reason: "lapsed", Observed: observed}, nil
	}
	c.Observed = observed
	return c, nil
}

func (p *testPrincipals) LockRequests(c Caller) ([]driver.LockRequest, error) {
	key, _ := ActorKey(c.Actor)
	p.mu.Lock()
	p.planned[key]++
	hook := p.onPlan[key]
	delete(p.onPlan, key)
	p.mu.Unlock()
	if hook != nil {
		hook()
	}
	return []driver.LockRequest{factLockOf(principalFact(key), driver.LockShare)}, nil
}

func (p *testPrincipals) Recheck(ctx context.Context, tx driver.WriteTx, c Caller, now time.Time) (Caller, error) {
	if !c.Active {
		return c, nil
	}
	if !now.Before(c.ExpiresAt) {
		return Caller{Actor: c.Actor, Reason: "expired", Observed: c.Observed}, nil
	}
	if err := guardObserved(ctx, tx, c.Observed); err != nil {
		return Caller{}, err
	}
	return c, nil
}

func (p *testPrincipals) Contributor(ctx context.Context, id Identity, _ time.Time) (Contributor, error) {
	key, _ := id.ActorKey()
	generation, lapsed, err := p.fact(ctx, key)
	if err != nil {
		return Contributor{}, err
	}
	p.mu.Lock()
	_, registered := p.callers[key]
	p.mu.Unlock()
	c := Contributor{Identity: id, Active: true, ExpiresAt: id.ExpiresAt, Observed: map[string]uint64{principalFact(key): generation}}
	switch {
	case !registered:
		c.Active, c.Reason = false, "unregistered"
	case lapsed:
		c.Active, c.Reason = false, "lapsed"
	}
	return c, nil
}

func (p *testPrincipals) IdentityLockRequests(id Identity) ([]driver.LockRequest, error) {
	key, _ := id.ActorKey()
	return []driver.LockRequest{factLockOf(principalFact(key), driver.LockShare)}, nil
}

func (p *testPrincipals) Live(ctx context.Context, tx driver.WriteTx, c Contributor, now time.Time) (bool, error) {
	if err := guardObserved(ctx, tx, c.Observed); err != nil {
		return false, err
	}
	return c.Active && now.Before(c.ExpiresAt), nil
}

// testChallenge is one fixture-confirmed presence challenge bound to an
// actor, a statement and an idempotency key.
type testChallenge struct {
	actor, statement, key string
	confirmed, expires    time.Time
}

// testPresence consumes registered challenges once. Plan observes the
// challenge's consumed mark (a checkpoint) before the transaction; Consume
// decides from the plan and stages the mark at the planned generation.
type testPresence struct {
	store      driver.CheckpointStore
	challenges map[string]testChallenge
}

type testPresencePlan struct {
	id         string
	challenge  testChallenge
	generation uint64
	want       PresenceRequest
}

func (p *testPresencePlan) LockRequests() []driver.LockRequest {
	return []driver.LockRequest{factLockOf(challengeKey(p.id), driver.LockUpdate)}
}

func challengeKey(id string) string { return "test/presence/" + Frame(id) }

func presenceRefusal(class string) error {
	return &model.Error{Message: "human presence check required",
		Data: model.ErrorData{Code: CodeHumanPresenceRequired, Details: map[string]any{"class": class, "reason": "unit_test"}}, NotRetryable: true}
}

func (p *testPresence) Plan(ctx context.Context, id string, want PresenceRequest) (PresencePlan, error) {
	c, ok := p.challenges[id]
	if !ok {
		return nil, presenceRefusal("missing")
	}
	cp, err := p.store.LoadCheckpoint(ctx, challengeKey(id))
	if err != nil {
		return nil, err
	}
	return &testPresencePlan{id: id, challenge: c, generation: cp.Generation, want: want}, nil
}

func (p *testPresence) Consume(ctx context.Context, tx driver.WriteTx, plan PresencePlan, now time.Time) (PresenceReceipt, error) {
	pl, ok := plan.(*testPresencePlan)
	if !ok {
		return PresenceReceipt{}, errors.New("presence test double: a foreign plan")
	}
	if pl.generation != 0 {
		return PresenceReceipt{}, presenceRefusal("replayed")
	}
	c := pl.challenge
	actor, _ := ActorKey(pl.want.Caller.Actor)
	if actor != c.actor || pl.want.Gate.Statement != c.statement || pl.want.IdempotencyKey != c.key || !now.Before(c.expires) {
		return PresenceReceipt{}, presenceRefusal("stale")
	}
	if err := tx.(driver.CheckpointWriteTx).StageCheckpoint(ctx, challengeKey(pl.id), 0, []byte(`{"consumed":true}`)); err != nil {
		return PresenceReceipt{}, err
	}
	return PresenceReceipt{ChallengeKey: challengeKey(pl.id), BindingDigest: Frame(c.actor, c.statement, c.key), Verifier: "gateattest-unit-test",
		ConfirmedAt: c.confirmed, ConsumedAt: now, UserPresent: true, UserVerified: true}, nil
}

// testPermit is one explicit attest permit tuple.
type testPermit struct{ actor, gateType, project, statement, issuer string }

// testAuthority permits exactly the listed tuples, shows the gate to the
// listed actors and fences every answer on the listed lock keys. It counts
// the decisions it was asked for.
type testAuthority struct {
	mu        sync.Mutex
	visible   map[string]bool
	permits   map[testPermit]bool
	fence     []driver.LockKey
	decisions int
}

func (a *testAuthority) Decide(_ context.Context, _ driver.Reader, by model.PrincipalRef, target AttestTarget) (AuthorityDecision, error) {
	key, _ := ActorKey(by)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.decisions++
	permit := a.permits[testPermit{key, target.GateType, target.Project, target.Statement, target.Issuer}]
	return AuthorityDecision{Permit: permit, Visible: a.visible[key], Fence: slices.Clone(a.fence), Chain: []string{}}, nil
}

func (a *testAuthority) set(p testPermit, permit bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.permits[p] = permit
}

// asked returns the number of decisions made so far.
func (a *testAuthority) asked() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.decisions
}

// testFence records the admission lifecycle per ticket ("<n>:<event>"),
// refuses stopped actors at Acquire and can refuse Begin.
type testFence struct {
	mu       sync.Mutex
	stopped  map[string]bool
	beginErr error
	trace    []string
	intents  []FenceIntent
	tickets  int
}

type testTicket struct {
	fence *testFence
	id    int
	actor string
}

func (f *testFence) record(id int, event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, fmt.Sprintf("%d:%s", id, event))
}

// events returns the trace without ticket numbers.
func (f *testFence) events() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.trace))
	for i, e := range f.trace {
		_, out[i], _ = strings.Cut(e, ":")
	}
	return out
}

// ticket returns the events of ticket n in order.
func (f *testFence) ticket(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	prefix := fmt.Sprintf("%d:", n)
	for _, e := range f.trace {
		if event, ok := strings.CutPrefix(e, prefix); ok {
			out = append(out, event)
		}
	}
	return out
}

func (f *testFence) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tickets
}

func (f *testFence) Begin(_ context.Context, intent FenceIntent) (FenceTicket, error) {
	f.mu.Lock()
	f.tickets++
	id := f.tickets
	f.intents = append(f.intents, intent)
	refused := f.beginErr
	f.mu.Unlock()
	if refused != nil {
		f.record(id, "refused")
		return nil, refused
	}
	f.record(id, "begin")
	key, _ := ActorKey(intent.Actor)
	return &testTicket{fence: f, id: id, actor: key}, nil
}

func stoppedRefusal() error {
	return &model.Error{Message: "actor is stopped", Data: model.ErrorData{Code: CodeForbidden, Details: map[string]any{"reason": "stopped"}}, NotRetryable: true}
}

func (t *testTicket) Acquire(context.Context) error {
	t.fence.record(t.id, "acquire")
	t.fence.mu.Lock()
	stopped := t.fence.stopped[t.actor]
	t.fence.mu.Unlock()
	if stopped {
		return stoppedRefusal()
	}
	return nil
}
func (t *testTicket) Committed()                  { t.fence.record(t.id, "committed") }
func (t *testTicket) Aborted()                    { t.fence.record(t.id, "aborted") }
func (t *testTicket) Indeterminate(reason string) { t.fence.record(t.id, "indeterminate") }

// testInstances reads sealed instances and subject indexes from the
// checkpoint plane under the ordinary track's key layout:
// gate/instance/<Frame(id, branch)> holding {"kind":"gate.instance",
// "instance":...} and gate/subject/<Frame(id, branch)> holding
// {"kind":"gate.subject","index":{"subject","bindings"}}. It reads only in
// its planning calls; the rechecks guard the planned generations.
type testInstances struct{ store driver.CheckpointStore }

func instanceKey(gate model.Ref) string {
	gate = normalizeRef(gate)
	return "gate/instance/" + Frame(gate.ID, gate.Branch.String())
}

func subjectKey(subject model.Ref) string {
	subject = normalizeRef(subject)
	return "gate/subject/" + Frame(subject.ID, subject.Branch.String())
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

type subjectIndexBinding struct {
	Action string    `json:"action"`
	Gate   model.Ref `json:"gate"`
	Epoch  uint64    `json:"epoch"`
}

type subjectIndexBody struct {
	Subject  model.Ref             `json:"subject"`
	Bindings []subjectIndexBinding `json:"bindings"`
}

func subjectIndexPayload(t *testing.T, subject model.Ref, bindings ...subjectIndexBinding) []byte {
	t.Helper()
	payload, err := json.Marshal(struct {
		Kind  string           `json:"kind"`
		Index subjectIndexBody `json:"index"`
	}{"gate.subject", subjectIndexBody{Subject: normalizeRef(subject), Bindings: bindings}})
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

func (s *testInstances) Recheck(ctx context.Context, tx driver.WriteTx, gate model.Ref, generation uint64) error {
	return tx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, instanceKey(gate), generation)
}

func (s *testInstances) ForSubject(ctx context.Context, subject model.Ref, action string) (SubjectGate, bool, error) {
	cp, err := s.store.LoadCheckpoint(ctx, subjectKey(subject))
	if err != nil || cp.Generation == 0 {
		return SubjectGate{}, false, err
	}
	var envelope struct {
		Kind  string           `json:"kind"`
		Index subjectIndexBody `json:"index"`
	}
	if err := json.Unmarshal(cp.Payload, &envelope); err != nil || envelope.Kind != "gate.subject" {
		return SubjectGate{}, false, fmt.Errorf("invalid subject index payload")
	}
	for _, b := range envelope.Index.Bindings {
		if b.Action == action {
			return SubjectGate{Gate: b.Gate, Epoch: b.Epoch, Generation: cp.Generation}, true, nil
		}
	}
	return SubjectGate{}, false, nil
}

func (s *testInstances) SubjectLockRequests(subject model.Ref) ([]driver.LockRequest, error) {
	request, err := FactLock(subjectKey(subject), driver.LockShare)
	return []driver.LockRequest{request}, err
}

func (s *testInstances) RecheckSubject(ctx context.Context, tx driver.WriteTx, subject model.Ref, generation uint64) error {
	return tx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, subjectKey(subject), generation)
}

// testPolicies is the production StaticPolicies registry plus extra sealed
// policies by name, for gates sealed under a policy the V1 writer cannot
// evaluate.
type testPolicies struct {
	*StaticPolicies
	extra map[string]sealedPolicy
}

func (p *testPolicies) Policy(name, digest string) (Policy, bool) {
	if e, ok := p.extra[name]; ok {
		return e.policy.Clone(), digest == e.digest
	}
	return p.StaticPolicies.Policy(name, digest)
}

// liveSessionPolicy is deploy_review with require_live_session on the
// verification leaf, a policy the V1 writer refuses as unsupported.
func liveSessionPolicy(t *testing.T) (Policy, string) {
	t.Helper()
	text := strings.Replace(DeployReviewJSON, `"require_presence": false}`, `"require_presence": false, "require_live_session": true}`, 1)
	p, err := DecodePolicy([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return p, digest
}

// commitFault injects one commit failure into an audited transaction.
type commitFault int

const (
	faultNone commitFault = iota
	// faultConflict rolls the transaction back and reports driver.ErrConflict.
	faultConflict
	// faultUnknownPublished publishes through the store, then reports an
	// uncertain outcome.
	faultUnknownPublished
	// faultUnknownUnpublished rolls the transaction back and reports an
	// uncertain outcome.
	faultUnknownUnpublished
)

// auditStore is a labelled test wrapper around a store. It records every
// store-level call made while one of its write transactions is open (V1
// forbids store reads inside a write transaction) and every write
// transaction it opened, and hands each new transaction the next queued
// commit fault.
type auditStore struct {
	driver.Store
	inner      driver.CheckpointStore
	mu         sync.Mutex
	open       int
	violations []string
	txs        []*auditTx
	faults     []commitFault
}

func newAuditStore(store driver.Store) *auditStore {
	return &auditStore{Store: store, inner: store.(driver.CheckpointStore)}
}

func (s *auditStore) note(call string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open > 0 {
		s.violations = append(s.violations, call)
	}
}

func (s *auditStore) Meta(ctx context.Context) (driver.Meta, error) {
	s.note("Meta")
	return s.Store.Meta(ctx)
}

func (s *auditStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	s.note("Read")
	return s.Store.Read(ctx, view)
}

func (s *auditStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	s.note("LoadCheckpoint " + key)
	return s.inner.LoadCheckpoint(ctx, key)
}

func (s *auditStore) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte) (driver.Checkpoint, error) {
	s.note("SaveCheckpoint " + key)
	return s.inner.SaveCheckpoint(ctx, lease, key, expected, payload)
}

func (s *auditStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	s.note("Write")
	tx, err := s.Store.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open++
	a := &auditTx{WriteTx: tx, store: s}
	if len(s.faults) > 0 {
		a.fault, s.faults = s.faults[0], s.faults[1:]
	}
	s.txs = append(s.txs, a)
	return a, nil
}

// mark returns the number of write transactions opened so far.
func (s *auditStore) mark() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.txs)
}

// since returns the write transactions opened after mark.
func (s *auditStore) since(mark int) []*auditTx {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.txs[mark:])
}

func (s *auditStore) queue(faults ...commitFault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, faults...)
}

func (s *auditStore) report() ([]string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.violations), s.open
}

// auditTx forwards one write transaction and the optional capabilities the
// writer, the consumer and the gate node port use, recording the lock set,
// guards, stages, commit calls and the commit header.
type auditTx struct {
	driver.WriteTx
	store   *auditStore
	fault   commitFault
	mu      sync.Mutex
	ended   bool
	locks   []driver.LockRequest
	guards  map[string]uint64
	staged  []string
	commits []string
	header  *driver.ChangesetHeader
	calls   []string
}

func (t *auditTx) record(call string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls = append(t.calls, call)
}

func (t *auditTx) callLog() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.calls)
}

func (t *auditTx) end() {
	t.mu.Lock()
	ended := t.ended
	t.ended = true
	t.mu.Unlock()
	if !ended {
		t.store.mu.Lock()
		t.store.open--
		t.store.mu.Unlock()
	}
}

func (t *auditTx) Lock(ctx context.Context, requests []driver.LockRequest) ([]driver.LockState, error) {
	t.record("Lock")
	t.mu.Lock()
	t.locks = slices.Clone(requests)
	t.mu.Unlock()
	return t.WriteTx.Lock(ctx, requests)
}

func (t *auditTx) Head(ctx context.Context) (model.Revision, error) {
	t.record("Head")
	return t.WriteTx.Head(ctx)
}

func (t *auditTx) Put(ctx context.Context, record driver.Record) error {
	t.record("Put")
	return t.WriteTx.Put(ctx, record)
}

func (t *auditTx) Delete(ctx context.Context, ref driver.Ref) error {
	t.record("Delete")
	return t.WriteTx.Delete(ctx, ref)
}

func (t *auditTx) PutDerived(ctx context.Context, table driver.DerivedTable, remove, add []driver.DerivedRow) error {
	t.record("PutDerived")
	return t.WriteTx.PutDerived(ctx, table, remove, add)
}

func (t *auditTx) BumpSentinels(ctx context.Context, sentinels []driver.Sentinel) error {
	t.record("BumpSentinels")
	return t.WriteTx.BumpSentinels(ctx, sentinels)
}

func (t *auditTx) BumpReadFacts(ctx context.Context, facts []driver.ReadFact) error {
	t.record("BumpReadFacts")
	return t.WriteTx.BumpReadFacts(ctx, facts)
}

func (t *auditTx) ExpectCheckpoint(ctx context.Context, key string, generation uint64) error {
	t.record("ExpectCheckpoint")
	guard, ok := t.WriteTx.(driver.CheckpointGuardTx)
	if !ok {
		return driver.ErrUnsupported
	}
	t.mu.Lock()
	if t.guards == nil {
		t.guards = map[string]uint64{}
	}
	t.guards[key] = generation
	t.mu.Unlock()
	return guard.ExpectCheckpoint(ctx, key, generation)
}

func (t *auditTx) StageCheckpoint(ctx context.Context, key string, expected uint64, payload []byte) error {
	t.record("StageCheckpoint")
	stager, ok := t.WriteTx.(driver.CheckpointWriteTx)
	if !ok {
		return driver.ErrUnsupported
	}
	t.mu.Lock()
	t.staged = append(t.staged, key)
	t.mu.Unlock()
	return stager.StageCheckpoint(ctx, key, expected, payload)
}

func (t *auditTx) PutProjectGraphRecord(ctx context.Context, record driver.Record, parent *model.Ref, links []driver.SourceLink, project string, states ...driver.EdgePropertyEndpoint) error {
	t.record("PutProjectGraphRecord")
	writer, ok := t.WriteTx.(driver.ProjectGraphSourceWriter)
	if !ok {
		return driver.ErrUnsupported
	}
	return writer.PutProjectGraphRecord(ctx, record, parent, links, project, states...)
}

func (t *auditTx) committing(kind string, header driver.ChangesetHeader) {
	t.record(kind)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.commits = append(t.commits, kind)
	t.header = &header
}

// injected applies a fault that must not publish.
func (t *auditTx) injected(ctx context.Context, key string) error {
	switch t.fault {
	case faultConflict:
		_ = t.WriteTx.Rollback(context.WithoutCancel(ctx))
		return driver.ErrConflict
	case faultUnknownUnpublished:
		_ = t.WriteTx.Rollback(context.WithoutCancel(ctx))
		return driver.ErrIndeterminate{IdempotencyKey: key}
	}
	return nil
}

func (t *auditTx) Commit(ctx context.Context, header driver.ChangesetHeader) (model.Changeset, error) {
	t.committing("Commit", header)
	if err := t.injected(ctx, header.IdempotencyKey); err != nil {
		return model.Changeset{}, err
	}
	set, err := t.WriteTx.Commit(ctx, header)
	if err == nil && t.fault == faultUnknownPublished {
		return model.Changeset{}, driver.ErrIndeterminate{IdempotencyKey: header.IdempotencyKey}
	}
	if err == nil {
		t.end()
	}
	return set, err
}

func (t *auditTx) CommitNoop(ctx context.Context, header driver.ChangesetHeader) (model.Commit, error) {
	t.committing("CommitNoop", header)
	noop, ok := t.WriteTx.(driver.NoopCommitter)
	if !ok {
		return model.Commit{}, driver.ErrUnsupported
	}
	if err := t.injected(ctx, header.IdempotencyKey); err != nil {
		return model.Commit{}, err
	}
	commit, err := noop.CommitNoop(ctx, header)
	if err == nil && t.fault == faultUnknownPublished {
		return model.Commit{}, driver.ErrIndeterminate{IdempotencyKey: header.IdempotencyKey}
	}
	if err == nil {
		t.end()
	}
	return commit, err
}

func (t *auditTx) Rollback(ctx context.Context) error {
	t.record("Rollback")
	t.end()
	return t.WriteTx.Rollback(ctx)
}

func (t *auditTx) Close() error {
	t.record("Close")
	t.end()
	return t.WriteTx.Close()
}

func (t *auditTx) committed() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.commits)
}

// testClock is the writer's controllable clock. Queued instants are
// returned first, one per sample.
type testClock struct {
	mu    sync.Mutex
	now   time.Time
	queue []time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.queue) != 0 {
		next := c.queue[0]
		c.queue = c.queue[1:]
		return next
	}
	return c.now
}

func (c *testClock) get() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

func (c *testClock) push(instants ...time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queue = append(c.queue, instants...)
}

// Fixture principals.
var (
	testAuthor     = model.PrincipalRef{Kind: "user", ID: "author"}
	testReviewer   = model.PrincipalRef{Kind: "user", ID: "reviewer"}
	testReviewer2  = model.PrincipalRef{Kind: "user", ID: "reviewer2"}
	testFormer     = model.PrincipalRef{Kind: "user", ID: "former"}
	testOutsider   = model.PrincipalRef{Kind: "user", ID: "outsider"}
	testStaging    = model.PrincipalRef{Kind: "user", ID: "staging"}
	testContractor = model.PrincipalRef{Kind: "user", ID: "contractor"}
	testRetired    = model.PrincipalRef{Kind: "user", ID: "retired"}
	testImpostor   = model.PrincipalRef{Kind: "user", ID: "impostor"}
	testNobody     = model.PrincipalRef{Kind: "user", ID: "nobody"}
	testCI         = model.PrincipalRef{Kind: "service", ID: "ci"}
	testCI2        = model.PrincipalRef{Kind: "service", ID: "ci2"}
	testCIOutside  = model.PrincipalRef{Kind: "service", ID: "ci-outside"}
	testBuilder    = model.PrincipalRef{Kind: "service", ID: "builder"}
	testStranger   = model.PrincipalRef{Kind: "service", ID: "stranger"}
)

func testCaller(actor model.PrincipalRef, issuer, principalType string, expires time.Time) Caller {
	return Caller{Installation: InstallationProduction, Issuer: issuer, Subject: actor.ID + "-subject", Kind: actor.Kind,
		Principal: testNode("principal-" + actor.ID), PrincipalType: principalType, Actor: actor, CredentialID: "credential-" + actor.ID,
		CredentialGeneration: 1, BindingGeneration: 1, IssuerGeneration: 1, NodeGeneration: 1, ExpiresAt: expires, Active: true}
}

// writerFixture is one engine's writer over the production storage, gate
// node and policy ports and the unit-test doubles above, behind an audit
// store, with gate review-1 sealed for release-1 (author user:author) at
// epoch 1.
type writerFixture struct {
	h          *testHost
	audit      *auditStore
	clock      *testClock
	writer     *Writer
	storage    *CheckpointStorage
	principals *testPrincipals
	presence   *testPresence
	authority  *testAuthority
	fence      *testFence
	instances  *testInstances
	policies   *testPolicies
	node       RecordGateNode
	gates      map[string]gatestate.Instance
	scopes     map[string][2]string
	actors     []model.PrincipalRef
	challenges int
}

func newWriterFixture(t *testing.T, h *testHost) *writerFixture {
	t.Helper()
	f := &writerFixture{h: h, audit: newAuditStore(h.store), clock: &testClock{now: time.Date(2026, 12, 2, 23, 45, 0, 0, time.UTC)},
		gates: map[string]gatestate.Instance{}, scopes: map[string][2]string{}}
	t.Cleanup(func() {
		violations, open := f.audit.report()
		if len(violations) != 0 {
			t.Errorf("store-level calls while a write transaction was open: %v", violations)
		}
		if open != 0 {
			t.Errorf("%d audited write transactions were never closed", open)
		}
	})
	live, liveDigest := liveSessionPolicy(t)
	f.policies = &testPolicies{StaticPolicies: DeployReviewPolicies(), extra: map[string]sealedPolicy{"deploy_review_live": {policy: live, digest: liveDigest}}}
	expires := f.clock.get().Add(time.Hour)
	human := func(actor model.PrincipalRef, employment string) Caller {
		c := testCaller(actor, IssuerPeople, PrincipalTypeHuman, expires)
		c.Fields = map[string]Scalar{FieldEmployment: StringScalar(employment)}
		return c
	}
	verifier := func(actor model.PrincipalRef, principalType string, member bool) Caller {
		c := testCaller(actor, IssuerBuild, principalType, expires)
		if member {
			c.MemberOf = []model.Ref{testNode(ReleaseTeamID)}
		}
		return c
	}
	checkpoints := f.audit
	f.principals = &testPrincipals{store: checkpoints, callers: map[string]Caller{}, planned: map[string]int{}, onPlan: map[string]func(){}}
	staging := human(testStaging, EmploymentCurrent)
	staging.Installation = "staging"
	contractor := human(testContractor, EmploymentCurrent)
	contractor.Issuer = IssuerBuild
	for _, c := range []Caller{
		human(testAuthor, EmploymentCurrent), human(testReviewer, EmploymentCurrent), human(testReviewer2, EmploymentCurrent),
		human(testFormer, "former"), human(testOutsider, EmploymentCurrent), staging, contractor, human(testRetired, EmploymentCurrent),
		verifier(testCI, PrincipalTypeCIVerifier, true), verifier(testCI2, PrincipalTypeCIVerifier, true),
		verifier(testCIOutside, PrincipalTypeCIVerifier, false), verifier(testBuilder, "builder", true),
		verifier(testStranger, PrincipalTypeCIVerifier, true),
	} {
		f.principals.register(c)
	}
	// The impostor's registry entry resolves to another actor.
	f.principals.callers["user:impostor"] = human(testReviewer, EmploymentCurrent)
	f.actors = []model.PrincipalRef{testAuthor, testReviewer, testReviewer2, testFormer, testOutsider, testStaging, testContractor,
		testRetired, testImpostor, testNobody, testCI, testCI2, testCIOutside, testBuilder, testStranger}

	f.presence = &testPresence{store: checkpoints, challenges: map[string]testChallenge{}}
	permits := map[testPermit]bool{}
	for _, actor := range []string{"user:author", "user:reviewer", "user:reviewer2", "user:former", "user:staging", "user:retired", "user:impostor", "user:nobody"} {
		permits[testPermit{actor, ReviewGateType, testProject, StatementApprove, IssuerPeople}] = true
	}
	permits[testPermit{"user:contractor", ReviewGateType, testProject, StatementApprove, IssuerBuild}] = true
	permits[testPermit{"user:reviewer", ReviewGateType, testProject, "comment", IssuerPeople}] = true
	for _, actor := range []string{"service:ci", "service:ci2"} {
		permits[testPermit{actor, ReviewGateType, testProject, StatementCIPass, IssuerBuild}] = true
		permits[testPermit{actor, ReviewGateType, testProject, StatementCIFail, IssuerBuild}] = true
	}
	permits[testPermit{"service:ci-outside", ReviewGateType, testProject, StatementCIPass, IssuerBuild}] = true
	permits[testPermit{"service:builder", ReviewGateType, testProject, StatementCIPass, IssuerBuild}] = true
	visible := map[string]bool{}
	for _, actor := range f.actors {
		if actor.Kind == "user" {
			key, _ := ActorKey(actor)
			visible[key] = true
		}
	}
	f.authority = &testAuthority{visible: visible, permits: permits}
	f.fence = &testFence{stopped: map[string]bool{}}
	f.instances = &testInstances{store: checkpoints}
	f.node = RecordGateNode{SortKey: h.rules.ReadySortKey}
	var err error
	if f.storage, err = NewCheckpointStorage(f.audit); err != nil {
		t.Fatal(err)
	}
	f.writer, err = NewWriter(f.audit, h.lease, Ports{
		Principals: f.principals, Presence: f.presence, Authority: f.authority, Fence: f.fence,
		Instances: f.instances, Policies: f.policies, GateNode: f.node, Storage: f.storage, Clock: f.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.seedGate(t, "1", nil)
	return f
}

// seedGate seeds release-<suffix> and its gate node review-<suffix>
// (labelled fixture seeding), and seals the gate's instance (deploy_review,
// epoch 1, author user:author) and the release's subject index (deploy) in
// the checkpoint plane, after applying mutate to the instance.
func (f *writerFixture) seedGate(t *testing.T, suffix string, mutate func(*gatestate.Instance)) gatestate.Instance {
	t.Helper()
	release, _ := f.h.seedPair(t, suffix)
	digest, ok := f.policies.Digest(DeployReviewPolicy)
	if !ok {
		t.Fatal("deploy_review is not registered")
	}
	instance := gatestate.Instance{
		Gate: testNode("review-" + suffix), Subject: testNode("release-" + suffix), Action: "deploy", Policy: DeployReviewPolicy,
		PolicyDigest: digest, Epoch: 1, WorkloadCommitment: Frame("workload", "release-"+suffix),
		Duties: []gatestate.Duty{{Name: DutySubjectAuthor, Actor: testAuthor}}, CreationRevision: release,
	}
	if mutate != nil {
		mutate(&instance)
	}
	f.h.seedCheckpoints(t, map[string][]byte{
		instanceKey(instance.Gate):   instancePayload(t, instance),
		subjectKey(instance.Subject): subjectIndexPayload(t, instance.Subject, subjectIndexBinding{Action: instance.Action, Gate: instance.Gate, Epoch: instance.Epoch}),
	})
	f.gates[instance.Gate.ID] = instance
	return instance
}

// attestArgs are the params of one gate.attest call.
type attestArgs struct {
	gate      string
	epoch     uint64
	statement string
	challenge string
	expect    []any
	evidence  []any
	dryRun    bool
}

// request builds a gate.attest request from its params, the way the
// transport does.
func (f *writerFixture) request(t *testing.T, a attestArgs, key string) Request {
	t.Helper()
	epoch := a.epoch
	if epoch == 0 {
		epoch = 1
	}
	meta := map[string]any{"idempotencyKey": key}
	if a.dryRun {
		meta["dryRun"] = true
	}
	params := map[string]any{"ref": map[string]string{"id": a.gate}, "epoch": epoch, "statement": a.statement, "_meta": meta}
	if a.challenge != "" {
		params["humanPresence"] = Carrier{Mode: PresenceModeVerifiedOperation, ChallengeID: a.challenge}
	}
	if a.expect != nil {
		params["expect"] = a.expect
	}
	if a.evidence != nil {
		params["evidence"] = a.evidence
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

// attest runs one call and records its receipt scope for the store image.
func (f *writerFixture) attest(t *testing.T, actor model.PrincipalRef, a attestArgs, key string) (AttestOutcome, error) {
	t.Helper()
	if principalKey, ok := ActorKey(actor); ok {
		f.scopes[principalKey+" "+key] = [2]string{principalKey, key}
	}
	return f.writer.Attest(f.h.ctx, actor, f.request(t, a, key))
}

func (f *writerFixture) mustAttest(t *testing.T, actor model.PrincipalRef, a attestArgs, key string) (AttestOutcome, AttestResult) {
	t.Helper()
	out, err := f.attest(t, actor, a, key)
	if err != nil {
		t.Fatalf("%s %s on %s: %v", actor.ID, a.statement, a.gate, err)
	}
	result, err := DecodeResult(out.Result)
	if err != nil {
		t.Fatal(err)
	}
	return out, result
}

// challenge registers a fixture-confirmed presence challenge bound to
// actor, statement and key, unexpired for five minutes, and returns its
// handle.
func (f *writerFixture) challenge(actor model.PrincipalRef, statement, key string) string {
	f.challenges++
	id := fmt.Sprintf("challenge-%d", f.challenges)
	actorKey, _ := ActorKey(actor)
	now := f.clock.get()
	f.presence.challenges[id] = testChallenge{actor: actorKey, statement: statement, key: key, confirmed: now.Add(-time.Minute), expires: now.Add(5 * time.Minute)}
	return id
}

// approve records a present approval by actor on gate.
func (f *writerFixture) approve(t *testing.T, actor model.PrincipalRef, gate, key string) (AttestOutcome, error) {
	t.Helper()
	return f.attest(t, actor, attestArgs{gate: gate, statement: StatementApprove, challenge: f.challenge(actor, StatementApprove, key)}, key)
}

// settle seeds gate <suffix> and settles it through the writer: service:ci
// passes, then user:reviewer approves (success) or service:ci2 vetoes
// (failure).
func (f *writerFixture) settle(t *testing.T, suffix string, outcome Outcome) gatestate.Instance {
	t.Helper()
	instance := f.seedGate(t, suffix, nil)
	gate := instance.Gate.ID
	f.mustAttest(t, testCI, attestArgs{gate: gate, statement: StatementCIPass}, testKey("settle/ci/"+suffix))
	var out AttestOutcome
	var err error
	if outcome == OutcomeSuccess {
		out, err = f.approve(t, testReviewer, gate, testKey("settle/approve/"+suffix))
	} else {
		out, err = f.attest(t, testCI2, attestArgs{gate: gate, statement: StatementCIFail}, testKey("settle/veto/"+suffix))
	}
	if err != nil {
		t.Fatalf("settle %s: %v", gate, err)
	}
	result, err := DecodeResult(out.Result)
	if err != nil || result.Decision == nil || result.Decision.Outcome != outcome {
		t.Fatalf("settle %s: %s %v", gate, out.Result, err)
	}
	return instance
}

// lapse lapses actor through a labelled fixture write of its principal fact.
func (f *writerFixture) lapse(t *testing.T, actor model.PrincipalRef) {
	t.Helper()
	key, _ := ActorKey(actor)
	f.h.seedCheckpoints(t, map[string][]byte{principalFact(key): lapsedFact})
}

func shortDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// image is the published state a refusal must leave unchanged: the graph
// head, every receipt scope the fixture used, and every checkpoint of the
// fixture's key universe (each seeded gate's tally, decision, observation
// and exclusive-group keys for every fixture actor, the sealed instance,
// the subject index and the deploy consumption key, epoch 2 of review-1,
// every registered challenge and every principal fact). Values are the
// checkpoint generation and payload digest, or the receipt's request hash
// and response digest. It reads the store directly as labelled readback.
func (f *writerFixture) image(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{"head": f.h.head(t).String()}
	checkpoints := f.h.store.(driver.CheckpointStore)
	load := func(key string, err error) {
		if err != nil {
			t.Fatal(err)
		}
		cp, err := checkpoints.LoadCheckpoint(f.h.ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		out["checkpoint "+key] = fmt.Sprintf("%d:%s", cp.Generation, shortDigest(cp.Payload))
	}
	for _, id := range sortedKeys(f.gates) {
		instance := f.gates[id]
		gate := testNode(id)
		load(instanceKey(gate), nil)
		load(subjectKey(instance.Subject), nil)
		load(ConsumptionKey(instance.Subject, "deploy", gate, 1))
		epochs := []uint64{1}
		if id == "review-1" {
			epochs = append(epochs, 2)
		}
		for _, epoch := range epochs {
			load(TallyKey(gate, epoch))
			load(DecisionKey(gate, epoch))
			for _, actor := range f.actors {
				actorKey, _ := ActorKey(actor)
				for _, statement := range []string{StatementApprove, StatementCIPass, StatementCIFail} {
					load(ObservationKey(gate, epoch, actorKey, statement))
				}
				load(GroupKey(gate, epoch, actorKey, GroupCIResult))
			}
		}
	}
	for id := range f.presence.challenges {
		load(challengeKey(id), nil)
	}
	for _, actor := range f.actors {
		actorKey, _ := ActorKey(actor)
		load(principalFact(actorKey), nil)
	}
	f.h.read(t, func(r driver.Reader) {
		for name, scope := range f.scopes {
			receipt, err := r.IdempotencyByKey(f.h.ctx, scope[0], "", Method, scope[1])
			if err != nil {
				t.Fatal(err)
			}
			value := "absent"
			if receipt != nil {
				value = receipt.RequestHash + ":" + shortDigest(mustJSON(t, receipt.Commit))
			}
			out["receipt "+name] = value
		}
	})
	return out
}

// imageChanges lists the entries that differ between two images.
func imageChanges(before, after map[string]string) []string {
	var changed []string
	for key, value := range after {
		if before[key] != value {
			changed = append(changed, fmt.Sprintf("%s: %q -> %q", key, before[key], value))
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			changed = append(changed, key+": removed")
		}
	}
	sort.Strings(changed)
	return changed
}

// changedKeys returns the image entries that differ.
func changedKeys(before, after map[string]string) []string {
	var keys []string
	for key, value := range after {
		if before[key] != value {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func (f *writerFixture) assertUnchanged(t *testing.T, before map[string]string, label string) {
	t.Helper()
	if changes := imageChanges(before, f.image(t)); len(changes) != 0 {
		t.Errorf("%s published: %v", label, changes)
	}
}

func refusalOf(t *testing.T, err error) Refusal {
	t.Helper()
	r, ok := RefusalOf(err)
	if !ok {
		t.Fatalf("not a typed refusal: %v", err)
	}
	return r
}

// sameRefusal compares the classification of two refusals.
func sameRefusal(got, want Refusal) bool {
	return got.Code == want.Code && got.Reason == want.Reason && got.Class == want.Class
}

func codeOf(err error) model.ErrorCode {
	var failure *model.Error
	if errors.As(err, &failure) && failure != nil {
		return failure.Data.Code
	}
	return ""
}

// keyOf returns a derived key; a derivation error is a bug in the test
// itself and panics.
func keyOf(key string, err error) string {
	if err != nil {
		panic(err)
	}
	return key
}

func lastEvent(events []string) string {
	if len(events) == 0 {
		return ""
	}
	return events[len(events)-1]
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
	complete := func() Ports {
		return Ports{
			Principals: &testPrincipals{}, Presence: &testPresence{}, Authority: &testAuthority{}, Fence: &testFence{},
			Instances: &testInstances{}, Policies: DeployReviewPolicies(), GateNode: RecordGateNode{}, Storage: storage,
			Clock: time.Now,
		}
	}
	if _, err := NewWriter(store, lease, complete()); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWriter(nil, lease, complete()); !errors.Is(err, ErrNoPort) {
		t.Fatalf("nil store: %v", err)
	}
	var typedStore *memory.Store
	if _, err := NewWriter(typedStore, lease, complete()); !errors.Is(err, ErrNoPort) {
		t.Fatalf("typed nil store: %v", err)
	}
	if _, err := NewWriter(store, nil, complete()); !errors.Is(err, ErrNoPort) {
		t.Fatalf("nil lease: %v", err)
	}
	var clock Clock
	for name, mutate := range map[string]func(*Ports){
		"Principals":       func(p *Ports) { p.Principals = nil },
		"Presence":         func(p *Ports) { p.Presence = nil },
		"Authority":        func(p *Ports) { p.Authority = nil },
		"Fence":            func(p *Ports) { p.Fence = nil },
		"Instances":        func(p *Ports) { p.Instances = nil },
		"Policies":         func(p *Ports) { p.Policies = nil },
		"GateNode":         func(p *Ports) { p.GateNode = nil },
		"Storage":          func(p *Ports) { p.Storage = nil },
		"Clock":            func(p *Ports) { p.Clock = nil },
		"typed Principals": func(p *Ports) { p.Principals = (*testPrincipals)(nil) },
		"typed Presence":   func(p *Ports) { p.Presence = (*testPresence)(nil) },
		"typed Authority":  func(p *Ports) { p.Authority = (*testAuthority)(nil) },
		"typed Fence":      func(p *Ports) { p.Fence = (*testFence)(nil) },
		"typed Instances":  func(p *Ports) { p.Instances = (*testInstances)(nil) },
		"typed Policies":   func(p *Ports) { p.Policies = (*StaticPolicies)(nil) },
		"typed Storage":    func(p *Ports) { p.Storage = (*CheckpointStorage)(nil) },
		"typed Clock":      func(p *Ports) { p.Clock = clock },
	} {
		ports := complete()
		mutate(&ports)
		port := strings.TrimPrefix(name, "typed ")
		w, err := NewWriter(store, lease, ports)
		if w != nil || !errors.Is(err, ErrNoPort) || !strings.HasSuffix(err.Error(), ": "+port) {
			t.Errorf("nil %s: writer %v, %v", name, w != nil, err)
		}
	}
	var unbuilt *Writer
	if _, err := unbuilt.Attest(ctx, testCI, Request{}); !errors.Is(err, ErrNoPort) {
		t.Fatalf("unbuilt writer: %v", err)
	}
	if _, err := (&Writer{}).Attest(ctx, testCI, Request{}); !errors.Is(err, ErrNoPort) {
		t.Fatalf("zero writer: %v", err)
	}
}

// settling is the expected settling submission of one gate epoch: the
// caller, the exact request (its params and key), the leaves its
// observation counts and, for a present approval, the challenge it
// consumed.
type settling struct {
	actor     model.PrincipalRef
	args      attestArgs
	key       string
	leaves    []Counted
	challenge string
}

// requireSettlingObservation decodes, as labelled readback, the stored
// observation of the submission that settled a gate epoch and requires
// every member: the gate, epoch, statement, arm and actor key; the
// caller's registered identity; the leaves the result reported, with
// their counted keys; adversity exactly for a veto statement; the sealed
// binding; the hash of exactly the request params; the request's
// evidence; the submission instant, equal to the result's and to the
// decision's; the call's receipt scope; and, for a present approval, the
// receipt of the consumed challenge (bound to this request, consumed at
// the submission instant), or no presence receipt otherwise. It then
// requires every observation the sealed decision counted to equal, entry
// for entry, the stored immutable observation under its key, and the
// settled tally to index exactly those entries.
func (f *writerFixture) requireSettlingObservation(t *testing.T, label string, want settling, result AttestResult, decision Decision) Observation {
	t.Helper()
	gateID := want.args.gate
	gate := testNode(gateID)
	instance, ok := f.gates[gateID]
	if !ok {
		t.Fatalf("%s: gate %s was not sealed by the fixture", label, gateID)
	}
	actorKey, _ := ActorKey(want.actor)
	key := keyOf(ObservationKey(gate, 1, actorKey, want.args.statement))
	if result.Observation.Key != key || result.Decision == nil {
		t.Fatalf("%s: the result names observation %q (decision %v), want %q and a decision", label, result.Observation.Key, result.Decision != nil, key)
	}
	cp := f.h.peek(t, key)
	o, err := DecodeObservation(cp.Payload)
	if err != nil || cp.Generation != 1 {
		t.Fatalf("%s: settling observation readback generation %d: %v", label, cp.Generation, err)
	}
	f.principals.mu.Lock()
	caller, registered := f.principals.callers[actorKey]
	f.principals.mu.Unlock()
	if !registered {
		t.Fatalf("%s: %s is not registered", label, actorKey)
	}
	req := f.request(t, want.args, want.key)
	hash, err := RequestHash(req.Params)
	if err != nil {
		t.Fatal(err)
	}
	evidence := append([]Evidence{}, req.Evidence...)
	slices.SortFunc(evidence, func(a, b Evidence) int { return strings.Compare(a.Kind, b.Kind) })
	leaves := make([]string, len(o.Leaves))
	for i, c := range o.Leaves {
		leaves[i] = c.Leaf
	}
	var problems []string
	if o.Gate.ID != gateID || o.Epoch != 1 || o.Statement != want.args.statement || o.Arm != ArmSelf || o.ActorKey != actorKey {
		problems = append(problems, "gate, epoch, statement, arm or actor key")
	}
	if !bytes.Equal(mustJSON(t, o.Identity), mustJSON(t, caller.Identity().normalized())) {
		problems = append(problems, "identity")
	}
	if !reflect.DeepEqual(o.Leaves, want.leaves) || !slices.Equal(leaves, result.Observation.Leaves) {
		problems = append(problems, "leaves")
	}
	if o.Adverse != (want.args.statement == StatementCIFail) {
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
	if !o.SubmittedAt.Equal(result.Observation.SubmittedAt) || !o.SubmittedAt.Equal(decision.DecidedAt) || !o.SubmittedAt.Equal(result.Decision.DecidedAt) {
		problems = append(problems, "submittedAt")
	}
	if o.Receipt != (ReceiptRef{Method: Method, PrincipalKey: actorKey, IdempotencyKey: want.key}) {
		problems = append(problems, "receipt ref")
	}
	switch p := o.Presence; {
	case want.challenge == "" && p != nil:
		problems = append(problems, "an unexpected presence receipt")
	case want.challenge != "":
		challenge := f.presence.challenges[want.challenge]
		if p == nil || p.ChallengeKey != challengeKey(want.challenge) || p.BindingDigest != Frame(actorKey, want.args.statement, want.key) ||
			p.Verifier != "gateattest-unit-test" || !p.ConfirmedAt.Equal(challenge.confirmed) || !p.ConsumedAt.Equal(o.SubmittedAt) ||
			!p.UserPresent || !p.UserVerified || !result.Observation.Presence {
			problems = append(problems, "presence receipt")
		}
		if consumed := f.h.peek(t, challengeKey(want.challenge)); consumed.Generation != 1 {
			problems = append(problems, fmt.Sprintf("challenge consumption (generation %d)", consumed.Generation))
		}
	}
	if len(problems) != 0 {
		t.Fatalf("%s: the stored settling observation differs in %v: %+v", label, problems, o)
	}

	// The decision's counted observations are the stored immutable records.
	tally, err := DecodeTally(f.h.peek(t, keyOf(TallyKey(gate, 1))).Payload)
	if err != nil || len(tally.Entries) != len(decision.Observations) {
		t.Fatalf("%s: settled tally %+v %v", label, tally, err)
	}
	for i, counted := range decision.Observations {
		cp := f.h.peek(t, counted.Key)
		stored, err := DecodeObservation(cp.Payload)
		if err != nil || cp.Generation != 1 {
			t.Fatalf("%s: observation %d (%s) readback generation %d: %v", label, i, counted.Key, cp.Generation, err)
		}
		entry, err := EntryOf(stored)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(mustJSON(t, entry), mustJSON(t, counted.TallyEntry)) || !bytes.Equal(mustJSON(t, entry), mustJSON(t, tally.Entries[i])) {
			t.Fatalf("%s: decision entry %d does not copy its stored observation: %+v vs %+v (tally %+v)", label, i, counted.TallyEntry, entry, tally.Entries[i])
		}
	}
	if last := decision.Observations[len(decision.Observations)-1]; last.Key != key {
		t.Fatalf("%s: the decision's last observation is %s, want the settling %s", label, last.Key, key)
	}
	return o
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
		now := f.clock.get()

		// 1. A pending observation: CommitNoop, head unchanged.
		pendingKey := testKey("smoke/ci-pass")
		pendingArgs := attestArgs{gate: "review-1", statement: StatementCIPass}
		out, result := f.mustAttest(t, testCI, pendingArgs, pendingKey)
		observationKey, _ := ObservationKey(gate, 1, "service:ci", StatementCIPass)
		if out.Replayed || out.Revision.String() != head0.String() || result.Status != StatusPending || result.Decision != nil ||
			result.Revision.String() != head0.String() || result.Observation.Key != observationKey || result.Observation.Presence ||
			!slices.Equal(result.Observation.Leaves, []string{LeafVerification}) || !result.Observation.SubmittedAt.Equal(now) {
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
		hash, _ := RequestHash(f.request(t, pendingArgs, pendingKey).Params)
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
		again, err := f.attest(t, testCI, pendingArgs, pendingKey)
		if err != nil || !again.Replayed || !bytes.Equal(again.Result, out.Result) || again.Revision.String() != out.Revision.String() {
			t.Fatalf("replay %+v %v", again, err)
		}
		if got := f.fence.events(); len(got) != len(wantTrace) {
			t.Fatalf("a replay began an admission: %v", got)
		}

		// 3. A changed request under the same key refuses.
		if _, err := f.attest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIFail}, pendingKey); refusalOf(t, err).Code != CodeIdempotencyKeyReused {
			t.Fatalf("changed request under the same key: %v", err)
		}

		// 4. An approval without a presence proof refuses with nothing written.
		approveKey := testKey("smoke/approve")
		if _, err := f.attest(t, testReviewer, attestArgs{gate: "review-1", statement: StatementApprove}, approveKey); refusalOf(t, err) !=
			(Refusal{Code: CodeHumanPresenceRequired, Class: PresenceClassRequired, Reason: ReasonPresenceLeaf}) {
			t.Fatalf("approval without presence: %v", err)
		}

		// 5. The present approval settles the epoch: one commit at head+1.
		challenge := f.challenge(testReviewer, StatementApprove, approveKey)
		settled, err := f.attest(t, testReviewer, attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge}, approveKey)
		if err != nil {
			t.Fatalf("present approval: %v", err)
		}
		revision, _ := nextRevision(head0)
		decisionKey, _ := DecisionKey(gate, 1)
		final, err := DecodeResult(settled.Result)
		if err != nil {
			t.Fatal(err)
		}
		wantDecision := &ResultDecision{Outcome: OutcomeSuccess, Action: ActionAuthorizeRelease, Key: decisionKey, Revision: revision, DecidedAt: now}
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
		settlingArgs := attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge}
		if o := f.requireSettlingObservation(t, "settling approval", settling{actor: testReviewer, args: settlingArgs, key: approveKey,
			leaves: []Counted{{Leaf: LeafHumanApproval, CountKey: "user:reviewer"}}, challenge: challenge}, final, decision); !o.SubmittedAt.Equal(now) {
			t.Fatalf("the settling observation was submitted at %s, want %s", o.SubmittedAt, now)
		}
		tally, err = DecodeTally(h.peek(t, tallyKey).Payload)
		if err != nil || !tally.Settled || tally.DecisionKey != decisionKey || len(tally.Entries) != 2 {
			t.Fatalf("settled tally %+v %v", tally, err)
		}
		if cp := h.peek(t, challengeKey(challenge)); cp.Generation != 1 {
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
		f.scopes["service:ci2 "+vetoKey] = [2]string{"service:ci2", vetoKey}
		before := f.image(t)
		if _, err := f.attest(t, testCI2, attestArgs{gate: "review-1", statement: StatementCIFail}, vetoKey); refusalOf(t, err) !=
			(Refusal{Code: CodePreconditionFailed, Reason: ReasonEpochSettled, Hint: preconditionHint(ReasonEpochSettled)}) {
			t.Fatalf("veto after settlement: %v", err)
		}
		f.assertUnchanged(t, before, "a refused veto")
	})
}

// TestWriterLockSet proves the writer acquires exactly one complete, sorted
// lock set and declares exactly those keys in the commit header: for a
// pending ci_pass, the gate node's transition locks, the sealed instance
// (share), the epoch's tally, observation, exclusive-group and decision keys
// (update), the caller's facts and the authority fence (share); for the
// terminal approval carrying a revision expectation on the gate,
// additionally the presence challenge (update) and the earlier positive
// contributor's facts (share), no group key and nothing for the
// expectation beyond the gate record the transition already locks.
func TestWriterLockSet(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		gate := testNode("review-1")
		fence := driver.LockKey{Kind: driver.LockReadFact, Fact: "test/acl/gateattest"}
		f.authority.fence = []driver.LockKey{fence}
		nodeLocks, err := f.node.LockRequests(gate)
		if err != nil {
			t.Fatal(err)
		}
		instanceLocks, err := f.instances.LockRequests(gate)
		if err != nil {
			t.Fatal(err)
		}
		update := func(key string, err error) driver.LockRequest {
			t.Helper()
			request, ferr := FactLock(keyOf(key, err), driver.LockUpdate)
			if ferr != nil {
				t.Fatal(ferr)
			}
			return request
		}
		merge := func(sets ...[]driver.LockRequest) []driver.LockRequest {
			t.Helper()
			out, err := MergeLocks(sets...)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		fenceShare := []driver.LockRequest{{Key: fence, Mode: driver.LockShare}}
		check := func(label string, tx *auditTx, want []driver.LockRequest, commit string) {
			t.Helper()
			if err := driver.ValidateLockSet(tx.locks); err != nil {
				t.Errorf("%s: the acquired lock set is not a valid sorted set: %v", label, err)
			}
			if !reflect.DeepEqual(tx.locks, want) {
				t.Errorf("%s: acquired locks\n%+v\nwant\n%+v", label, tx.locks, want)
			}
			if tx.header == nil || !reflect.DeepEqual(tx.header.LockKeys, LockKeysOf(tx.locks)) {
				t.Errorf("%s: header lock keys do not equal the acquired set", label)
			}
			if got := tx.committed(); !slices.Equal(got, []string{commit}) {
				t.Errorf("%s: commits %v, want %s", label, got, commit)
			}
			if calls := tx.callLog(); len(calls) < 2 || calls[0] != "Lock" || calls[1] != "Head" || slices.Index(calls[1:], "Lock") != -1 {
				t.Errorf("%s: Lock must run once, first, then Head: %v", label, calls)
			}
		}

		mark := f.audit.mark()
		f.mustAttest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, testKey("locks/ci"))
		txs := f.audit.since(mark)
		if len(txs) != 1 {
			t.Fatalf("a pending ci_pass opened %d write transactions", len(txs))
		}
		check("pending ci_pass", txs[0], merge(nodeLocks, instanceLocks,
			[]driver.LockRequest{update(TallyKey(gate, 1)), update(ObservationKey(gate, 1, "service:ci", StatementCIPass)),
				update(GroupKey(gate, 1, "service:ci", GroupCIResult)), update(DecisionKey(gate, 1)),
				factLockOf(principalFact("service:ci"), driver.LockShare)}, fenceShare), "CommitNoop")

		approveKey := testKey("locks/approve")
		challenge := f.challenge(testReviewer, StatementApprove, approveKey)
		reviewRevision := h.records(t, gate).Revision
		mark = f.audit.mark()
		_, result := f.mustAttest(t, testReviewer, attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge,
			expect: []any{map[string]any{"ref": map[string]string{"id": "review-1"}, "revision": json.RawMessage(reviewRevision.String())}}}, approveKey)
		if result.Decision == nil || result.Decision.Outcome != OutcomeSuccess {
			t.Fatalf("the approval did not settle: %+v", result)
		}
		txs = f.audit.since(mark)
		if len(txs) != 1 {
			t.Fatalf("a terminal approval opened %d write transactions", len(txs))
		}
		check("terminal approve", txs[0], merge(nodeLocks, instanceLocks,
			[]driver.LockRequest{update(TallyKey(gate, 1)), update(ObservationKey(gate, 1, "user:reviewer", StatementApprove)),
				update(DecisionKey(gate, 1)), factLockOf(challengeKey(challenge), driver.LockUpdate),
				factLockOf(principalFact("user:reviewer"), driver.LockShare), factLockOf(principalFact("service:ci"), driver.LockShare)},
			fenceShare), "Commit")
		for _, l := range txs[0].locks {
			if l.Key.Kind == driver.LockRecord && l.Key.Ref.ID == "review-1" && l.Mode != driver.LockUpdate {
				t.Errorf("the gate record is locked %s, want update", l.Mode)
			}
		}
	})
}

// TestWriterCommitShapes proves a pending outcome publishes with CommitNoop:
// head unchanged, no change or event plan, and only the observation, tally
// and group checkpoints plus one receipt; and a terminal outcome publishes
// with one Commit at head+1 carrying exactly one patch change and one
// bead.updated event, the decision record, the settled tally, the consumed
// challenge and one receipt.
func TestWriterCommitShapes(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		gate := testNode("review-1")
		head0 := h.head(t)
		ciKey := testKey("shape/ci")
		f.scopes["service:ci "+ciKey] = [2]string{"service:ci", ciKey}
		before := f.image(t)
		mark := f.audit.mark()
		f.mustAttest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, ciKey)
		txs := f.audit.since(mark)
		if len(txs) != 1 || !slices.Equal(txs[0].committed(), []string{"CommitNoop"}) {
			t.Fatalf("a pending outcome must publish by one CommitNoop: %d transactions", len(txs))
		}
		if header := txs[0].header; len(header.Changes) != 0 || header.Events != nil || header.Method != Method || header.IdempotencyKey != ciKey {
			t.Errorf("pending header %+v", header)
		}
		after := f.image(t)
		want := []string{
			"checkpoint " + keyOf(GroupKey(gate, 1, "service:ci", GroupCIResult)),
			"checkpoint " + keyOf(ObservationKey(gate, 1, "service:ci", StatementCIPass)),
			"checkpoint " + keyOf(TallyKey(gate, 1)),
			"receipt service:ci " + ciKey,
		}
		sort.Strings(want)
		if got := changedKeys(before, after); !slices.Equal(got, want) {
			t.Errorf("a pending outcome changed %v, want %v", got, want)
		}
		if after["head"] != head0.String() {
			t.Errorf("a pending outcome moved head to %s", after["head"])
		}
		for _, key := range want[:3] {
			if !strings.HasPrefix(after[key], "1:") {
				t.Errorf("%s is %s, want generation 1", key, after[key])
			}
		}
		if staged := txs[0].staged; !slices.Equal(staged, []string{
			keyOf(ObservationKey(gate, 1, "service:ci", StatementCIPass)), keyOf(TallyKey(gate, 1)),
			keyOf(GroupKey(gate, 1, "service:ci", GroupCIResult))}) {
			t.Errorf("pending stages %v", staged)
		}
		if g, ok := txs[0].guards[keyOf(DecisionKey(gate, 1))]; !ok || g != 0 {
			t.Errorf("a pending outcome must guard the decision's absence: %v", txs[0].guards)
		}

		approveKey := testKey("shape/approve")
		challenge := f.challenge(testReviewer, StatementApprove, approveKey)
		f.scopes["user:reviewer "+approveKey] = [2]string{"user:reviewer", approveKey}
		reviewRevision := h.records(t, gate).Revision
		before = f.image(t)
		mark = f.audit.mark()
		out, result := f.mustAttest(t, testReviewer, attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge}, approveKey)
		txs = f.audit.since(mark)
		if len(txs) != 1 || !slices.Equal(txs[0].committed(), []string{"Commit"}) {
			t.Fatalf("a terminal outcome must publish by one Commit: %d transactions", len(txs))
		}
		revision, _ := nextRevision(head0)
		header := txs[0].header
		if len(header.Changes) != 1 || len(header.Events) != 1 {
			t.Fatalf("terminal header carries %d changes and %d events", len(header.Changes), len(header.Events))
		}
		change := header.Changes[0]
		if change.Ref.ID != "review-1" || change.Op != model.OpPatch || !slices.Equal(change.ChangedPaths, []string{"/status"}) ||
			change.FromRevision.String() != reviewRevision.String() {
			t.Errorf("terminal change %+v", change)
		}
		if e := header.Events[0]; e.Type != model.EventBeadUpdated || e.Resource.Ref.ID != "review-1" || e.Provenance.Method != Method ||
			e.Provenance.Cause.Root != approveKey {
			t.Errorf("terminal event %+v", e)
		}
		if out.Revision.String() != revision.String() || result.Revision.String() != revision.String() || result.Status != StatusAccepted {
			t.Errorf("terminal outcome %+v", result)
		}
		after = f.image(t)
		if after["head"] != revision.String() {
			t.Errorf("a terminal outcome committed at %s, want %s", after["head"], revision)
		}
		want = []string{
			"checkpoint " + challengeKey(challenge),
			"checkpoint " + keyOf(DecisionKey(gate, 1)),
			"checkpoint " + keyOf(ObservationKey(gate, 1, "user:reviewer", StatementApprove)),
			"checkpoint " + keyOf(TallyKey(gate, 1)),
			"head",
			"receipt user:reviewer " + approveKey,
		}
		sort.Strings(want)
		if got := changedKeys(before, after); !slices.Equal(got, want) {
			t.Errorf("a terminal outcome changed %v, want %v", got, want)
		}
		if staged := txs[0].staged; !slices.Equal(staged, []string{
			challengeKey(challenge), keyOf(ObservationKey(gate, 1, "user:reviewer", StatementApprove)), keyOf(TallyKey(gate, 1)),
			keyOf(DecisionKey(gate, 1))}) {
			t.Errorf("terminal stages %v", staged)
		}
		calls := txs[0].callLog()
		if slices.Index(calls, "PutProjectGraphRecord") == -1 || slices.Index(calls, "BumpSentinels") == -1 || slices.Index(calls, "PutDerived") == -1 {
			t.Errorf("the gate transition did not stage the record, sentinels and sort row: %v", calls)
		}
		h.read(t, func(r driver.Reader) {
			cursor := driver.Cursor{Incarnation: r.Snapshot().Incarnation, Revision: head0}
			sets, err := r.Changesets(h.ctx, &cursor, 10)
			if err != nil || len(sets) != 1 || len(sets[0].Changes) != 1 || len(sets[0].Events) != 1 {
				t.Fatalf("exactly one changeset with one change and one event: %d %v", len(sets), err)
			}
		})
		decision, err := DecodeDecision(h.peek(t, keyOf(DecisionKey(gate, 1))).Payload)
		if err != nil {
			t.Fatal(err)
		}
		f.requireSettlingObservation(t, "terminal approval", settling{actor: testReviewer,
			args: attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge}, key: approveKey,
			leaves: []Counted{{Leaf: LeafHumanApproval, CountKey: "user:reviewer"}}, challenge: challenge}, result, decision)
	})
}

func (h *testHost) records(t *testing.T, ref model.Ref) driver.Record {
	t.Helper()
	var record driver.Record
	h.read(t, func(r driver.Reader) {
		got, found, err := readRecord(h.ctx, r, ref)
		if err != nil || !found {
			t.Fatalf("read %s: %v %v", ref.ID, found, err)
		}
		record = got
	})
	return record
}

// writerRefusal is one refusal class: the call, the expected classification,
// and whether it is decided while planning (no write transaction opens) or
// under the locks (the transaction rolls back without a commit call).
type writerRefusal struct {
	name   string
	actor  model.PrincipalRef
	setup  func(t *testing.T, f *writerFixture, key string) attestArgs
	want   Refusal
	locked bool
	// key overrides the case's derived idempotency key.
	key string
}

func gateArgs(gate, statement string) func(*testing.T, *writerFixture, string) attestArgs {
	return func(*testing.T, *writerFixture, string) attestArgs {
		return attestArgs{gate: gate, statement: statement}
	}
}

func presentArgs(gate string, actor model.PrincipalRef) func(*testing.T, *writerFixture, string) attestArgs {
	return func(_ *testing.T, f *writerFixture, key string) attestArgs {
		return attestArgs{gate: gate, statement: StatementApprove, challenge: f.challenge(actor, StatementApprove, key)}
	}
}

// TestWriterRefusalsPublishNothing runs every refusal class against the
// same store and proves each publishes nothing: the head, every receipt
// scope used and every checkpoint of the fixture's key universe are
// identical before and after, no write transaction opens for a planning
// refusal, and a refusal under the locks rolls back without a commit call.
func TestWriterRefusalsPublishNothing(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		ciKey2 := testKey("refusal/setup/ci-2")
		f.seedGate(t, "2", nil)
		f.mustAttest(t, testCI, attestArgs{gate: "review-2", statement: StatementCIPass}, ciKey2)
		f.settle(t, "3", OutcomeSuccess)
		consumed := fmt.Sprintf("challenge-%d", f.challenges)
		f.seedGate(t, "4", func(i *gatestate.Instance) {
			i.StatementClasses = []gatestate.StatementClass{{Statement: StatementCIPass, Issuer: IssuerBuild}}
		})
		f.seedGate(t, "5", func(i *gatestate.Instance) { i.Duties = nil })
		f.seedGate(t, "6", func(i *gatestate.Instance) { i.PolicyDigest = Frame("another policy") })
		f.seedGate(t, "7", func(i *gatestate.Instance) {
			i.Policy, i.PolicyDigest = "deploy_review_live", f.policies.extra["deploy_review_live"].digest
		})
		full := f.seedGate(t, "8", nil)
		f.seedFullTally(t, full)
		f.lapse(t, testRetired)
		now := f.clock.get()

		cases := []writerRefusal{
			{name: "unauthenticated anonymous", actor: model.PrincipalRef{Kind: "anonymous", ID: "visitor"}, setup: gateArgs("review-1", StatementCIPass),
				want: Refusal{Code: CodeUnauthenticated}},
			{name: "unauthenticated resolved to another actor", actor: testImpostor, setup: presentArgs("review-1", testImpostor),
				want: Refusal{Code: CodeUnauthenticated}},
			{name: "inactive unregistered", actor: testNobody, setup: presentArgs("review-1", testNobody),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassInactive)}},
			{name: "inactive lapsed", actor: testRetired, setup: presentArgs("review-1", testRetired),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassInactive)}},
			{name: "not found unknown gate", actor: testReviewer, setup: presentArgs("review-missing", testReviewer), want: Refusal{Code: CodeNotFound}},
			{name: "not found non-gate node", actor: testReviewer, setup: presentArgs("release-1", testReviewer), want: Refusal{Code: CodeNotFound}},
			{name: "not found hidden without permit", actor: testStranger, setup: gateArgs("review-1", StatementCIPass), want: Refusal{Code: CodeNotFound}},
			{name: "forbidden without attest permit", actor: testOutsider, setup: presentArgs("review-1", testOutsider),
				want: Refusal{Code: CodeForbidden, Reason: ReasonAttestPermit}},
			{name: "policy changed", actor: testCI, setup: gateArgs("review-6", StatementCIPass),
				want: Refusal{Code: CodePreconditionFailed, Reason: ReasonPolicyChanged}},
			{name: "policy unsupported", actor: testCI, setup: gateArgs("review-7", StatementCIPass),
				want: Refusal{Code: CodePreconditionFailed, Reason: ReasonPolicyUnsupported}},
			{name: "undeclared statement", actor: testReviewer, setup: gateArgs("review-1", "comment"), want: Refusal{Code: CodeInvalidParams}},
			{name: "undeclared evidence kind", actor: testCI, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementCIPass, evidence: []any{map[string]string{"kind": "build_log", "digest": Frame("log")}}}
			}, want: Refusal{Code: CodeInvalidParams}},
			{name: "expectation failed", actor: testCI, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementCIPass, expect: []any{map[string]any{"ref": map[string]string{"id": "review-1"}, "revision": 999}}}
			}, want: Refusal{Code: CodePreconditionFailed, Reason: ReasonExpectation}},
			{name: "expectation on another node", actor: testCI, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementCIPass, expect: []any{map[string]any{"ref": map[string]string{"id": "release-2"}, "revision": 1}}}
			}, want: Refusal{Code: CodeInvalidParams, Hint: expectHint}},
			{name: "expectation on the gate's subject", actor: testCI, setup: func(_ *testing.T, f *writerFixture, _ string) attestArgs {
				release := f.gates["review-1"].CreationRevision
				return attestArgs{gate: "review-1", statement: StatementCIPass, expect: []any{map[string]any{"ref": map[string]string{"id": "release-1"}, "revision": json.RawMessage(release.String())}}}
			}, want: Refusal{Code: CodeInvalidParams, Hint: expectHint}},
			{name: "expectation on an unknown node", actor: testCI, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementCIPass, expect: []any{map[string]any{"ref": map[string]string{"id": "release-missing"}, "revision": 1}}}
			}, want: Refusal{Code: CodeInvalidParams, Hint: expectHint}},
			{name: "credential-shaped idempotency key", actor: testCI, setup: gateArgs("review-1", StatementCIPass),
				key: "plg_k_AAAAAAAAAAAAAAAAAAAAAA", want: Refusal{Code: CodeInvalidParams, Hint: credentialKeyHint}},
			{name: "credential-shaped idempotency key, upper case", actor: testCI, setup: gateArgs("review-1", StatementCIPass),
				key: "PLG_K_AAAAAAAAAAAAAAAAAAAAAA", want: Refusal{Code: CodeInvalidParams, Hint: credentialKeyHint}},
			{name: "epoch mismatch", actor: testCI, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-1", epoch: 2, statement: StatementCIPass}
			}, want: Refusal{Code: CodePreconditionFailed, Reason: ReasonEpochMismatch}},
			{name: "epoch settled", actor: testCI2, setup: gateArgs("review-3", StatementCIFail),
				want: Refusal{Code: CodePreconditionFailed, Reason: ReasonEpochSettled}},
			{name: "duplicate observation", actor: testCI, setup: gateArgs("review-2", StatementCIPass),
				want: Refusal{Code: CodePreconditionFailed, Reason: ReasonDuplicateObservation}},
			{name: "exclusive group conflict", actor: testCI, setup: gateArgs("review-2", StatementCIFail),
				want: Refusal{Code: CodePreconditionFailed, Reason: ReasonExclusiveGroupConflict}},
			{name: "statement class not sealed", actor: testReviewer, setup: presentArgs("review-4", testReviewer),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassStatementClass)}},
			{name: "ineligible principal type", actor: testBuilder, setup: gateArgs("review-1", StatementCIPass),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassPrincipalType)}},
			{name: "ineligible protected field", actor: testFormer, setup: presentArgs("review-1", testFormer),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassField)}},
			{name: "ineligible membership", actor: testCIOutside, setup: gateArgs("review-1", StatementCIPass),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassMembership)}},
			{name: "ineligible excluded author", actor: testAuthor, setup: presentArgs("review-1", testAuthor),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassExcluded)}},
			{name: "ineligible issuer", actor: testContractor, setup: presentArgs("review-1", testContractor),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassIssuer)}},
			{name: "ineligible installation", actor: testStaging, setup: presentArgs("review-1", testStaging),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassInstallation)}},
			{name: "ineligible unknown duty", actor: testReviewer, setup: presentArgs("review-5", testReviewer),
				want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassDutyUnknown)}},
			{name: "human presence required", actor: testReviewer, setup: gateArgs("review-1", StatementApprove),
				want: Refusal{Code: CodeHumanPresenceRequired, Reason: ReasonPresenceLeaf, Class: PresenceClassRequired}},
			{name: "superfluous presence carrier", actor: testCI, setup: func(_ *testing.T, f *writerFixture, key string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementCIPass, challenge: f.challenge(testCI, StatementCIPass, key)}
			}, want: Refusal{Code: CodeInvalidParams}},
			{name: "tally full", actor: testCI, setup: gateArgs("review-8", StatementCIPass),
				want: Refusal{Code: CodePreconditionFailed, Reason: ReasonTallyFull}},
			{name: "presence proof missing", actor: testReviewer, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementApprove, challenge: "challenge-unknown"}
			}, want: Refusal{Code: CodeHumanPresenceRequired, Reason: "unit_test", Class: "missing"}},
			{name: "dry run", actor: testCI, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementCIPass, dryRun: true}
			}, want: Refusal{Code: CodeInvalidParams}},
			{name: "changed payload under the same key", actor: testCI, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-2", statement: StatementCIFail}
			}, want: Refusal{Code: CodeIdempotencyKeyReused}},
			{name: "presence proof replayed", actor: testReviewer, locked: true, setup: func(*testing.T, *writerFixture, string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementApprove, challenge: consumed}
			}, want: Refusal{Code: CodeHumanPresenceRequired, Reason: "unit_test", Class: "replayed"}},
			{name: "presence proof expired", actor: testReviewer, locked: true, setup: func(_ *testing.T, f *writerFixture, key string) attestArgs {
				id := f.challenge(testReviewer, StatementApprove, key)
				c := f.presence.challenges[id]
				c.expires = now
				f.presence.challenges[id] = c
				return attestArgs{gate: "review-1", statement: StatementApprove, challenge: id}
			}, want: Refusal{Code: CodeHumanPresenceRequired, Reason: "unit_test", Class: "stale"}},
			{name: "presence proof bound to another request", actor: testReviewer, locked: true, setup: func(_ *testing.T, f *writerFixture, key string) attestArgs {
				return attestArgs{gate: "review-1", statement: StatementApprove, challenge: f.challenge(testReviewer, StatementApprove, testKey("another request"))}
			}, want: Refusal{Code: CodeHumanPresenceRequired, Reason: "unit_test", Class: "stale"}},
			{name: "caller expired under the locks", actor: testCI, locked: true, setup: func(_ *testing.T, f *writerFixture, _ string) attestArgs {
				f.clock.push(now, now.Add(2*time.Hour))
				return attestArgs{gate: "review-1", statement: StatementCIPass}
			}, want: Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassInactive)}},
		}
		for _, c := range cases {
			key := testKey("refusal/" + c.name)
			if c.want.Code == CodeIdempotencyKeyReused {
				key = ciKey2
			}
			if c.key != "" {
				key = c.key
			}
			args := c.setup(t, f, key)
			if principalKey, ok := ActorKey(c.actor); ok {
				f.scopes[principalKey+" "+key] = [2]string{principalKey, key}
			}
			before := f.image(t)
			mark := f.audit.mark()
			tickets := f.fence.count()
			_, err := f.attest(t, c.actor, args, key)
			got, ok := RefusalOf(err)
			if !ok || !sameRefusal(got, c.want) || c.want.Hint != "" && got.Hint != c.want.Hint {
				t.Errorf("%s: %v, want %+v", c.name, err, c.want)
				continue
			}
			f.assertUnchanged(t, before, c.name)
			txs := f.audit.since(mark)
			switch {
			case !c.locked && len(txs) != 0:
				t.Errorf("%s: a planning refusal opened %d write transactions", c.name, len(txs))
			case c.locked && (len(txs) != 1 || len(txs[0].committed()) != 0 || !slices.Contains(txs[0].callLog(), "Head")):
				t.Errorf("%s: a locked refusal must roll back one locked transaction without a commit call", c.name)
			}
			if f.fence.count() != tickets {
				t.Errorf("%s: a refusal began a fence admission", c.name)
			}
		}
	})
}

// TestWriterExpectGateOnly proves a revision expectation can name the gate
// only, and that one on any other node is refused from the request alone:
// after service:ci's own pending ci_pass on review-1, the same caller (who
// holds the attest permit but no permit on any release) sends expectations
// on the gate's sealed subject at its exact revision and at a wrong one, on
// another release and on an unknown ID. Every probe is invalid_params with
// the one expectation hint, identical across the four, refused before the
// authority port is consulted and before any write transaction, and
// publishes nothing, so the refusals tell nothing about which node is the
// subject, whether it exists or its revision. Controls: an expectation on
// the gate at its revision reaches the epoch refusals (duplicate
// observation), and at another revision is precondition_failed/expectation.
func TestWriterExpectGateOnly(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		f.seedGate(t, "2", nil)
		args := attestArgs{gate: "review-1", statement: StatementCIPass}
		f.mustAttest(t, testCI, args, testKey("expect/first"))
		release := f.gates["review-1"].CreationRevision
		review := h.records(t, testNode("review-1")).Revision
		expectOn := func(id string, revision string) attestArgs {
			a := args
			a.expect = []any{map[string]any{"ref": map[string]string{"id": id}, "revision": json.RawMessage(revision)}}
			return a
		}
		probes := []struct {
			name string
			args attestArgs
		}{
			{"subject at its revision", expectOn("release-1", release.String())},
			{"subject at another revision", expectOn("release-1", "999")},
			{"another release", expectOn("release-2", f.gates["review-2"].CreationRevision.String())},
			{"unknown node", expectOn("release-missing", "1")},
		}
		var first Refusal
		for i, probe := range probes {
			key := testKey("expect/" + probe.name)
			f.scopes["service:ci "+key] = [2]string{"service:ci", key}
			before := f.image(t)
			mark := f.audit.mark()
			asked := f.authority.asked()
			_, err := f.attest(t, testCI, probe.args, key)
			got := refusalOf(t, err)
			if got != (Refusal{Code: CodeInvalidParams, Hint: expectHint}) {
				t.Errorf("%s: %+v, want invalid_params with the expectation hint", probe.name, got)
			}
			if i == 0 {
				first = got
			} else if got != first {
				t.Errorf("%s: the refusal %+v is distinguishable from %+v", probe.name, got, first)
			}
			if n := f.authority.asked() - asked; n != 0 {
				t.Errorf("%s: the authority port was asked %d times before the refusal", probe.name, n)
			}
			if txs := f.audit.since(mark); len(txs) != 0 {
				t.Errorf("%s: the refusal opened %d write transactions", probe.name, len(txs))
			}
			f.assertUnchanged(t, before, probe.name)
		}

		key := testKey("expect/gate at its revision")
		if _, err := f.attest(t, testCI, expectOn("review-1", review.String()), key); !sameRefusal(refusalOf(t, err),
			Refusal{Code: CodePreconditionFailed, Reason: ReasonDuplicateObservation}) {
			t.Errorf("an expectation on the gate at its revision: %v, want duplicate_observation", err)
		}
		key = testKey("expect/gate at another revision")
		if _, err := f.attest(t, testCI, expectOn("review-1", "999"), key); !sameRefusal(refusalOf(t, err),
			Refusal{Code: CodePreconditionFailed, Reason: ReasonExpectation}) {
			t.Errorf("an expectation on the gate at another revision: %v, want expectation", err)
		}
	})
}

// TestWriterCredentialShapedKey proves an idempotency key that both the
// pipeline's key rule and the wire accept, but that carries an API-key
// token prefix in any letter case, is refused as invalid_params before any
// read and publishes nothing, while the record encoder keeps refusing such
// text as defence in depth; a key one character away is accepted and
// recorded.
func TestWriterCredentialShapedKey(t *testing.T) {
	for _, key := range []string{"plg_k_AAAAAAAAAAAAAAAAAAAAAA", "PLG_K_AAAAAAAAAAAAAAAAAAAAAA", "AAAAplg_k_AAAAAAAAAAAAAAAAAA"} {
		if !ValidIdempotencyKey(key) {
			t.Fatalf("precondition: the pipeline key rule refuses %q", key)
		}
		if err := wire.ValidateIdempotencyKey(key); err != nil {
			t.Fatalf("precondition: the wire refuses %q: %v", key, err)
		}
	}
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		args := attestArgs{gate: "review-1", statement: StatementCIPass}
		for _, key := range []string{"plg_k_AAAAAAAAAAAAAAAAAAAAAA", "PLG_K_AAAAAAAAAAAAAAAAAAAAAA", "AAAAplg_k_AAAAAAAAAAAAAAAAAA"} {
			f.scopes["service:ci "+key] = [2]string{"service:ci", key}
			before := f.image(t)
			mark := f.audit.mark()
			asked, tickets := f.authority.asked(), f.fence.count()
			_, err := f.attest(t, testCI, args, key)
			if got := refusalOf(t, err); got != (Refusal{Code: CodeInvalidParams, Hint: credentialKeyHint}) {
				t.Errorf("key %d: %+v, want invalid_params with the credential hint", len(key), got)
			}
			if f.authority.asked() != asked || f.fence.count() != tickets || len(f.audit.since(mark)) != 0 {
				t.Errorf("a credential-shaped key reached the authority, the fence or a write transaction")
			}
			f.assertUnchanged(t, before, "a credential-shaped key")
		}
		control := "plg_x_AAAAAAAAAAAAAAAAAAAAAA"
		if _, result := f.mustAttest(t, testCI, args, control); result.Status != StatusPending {
			t.Fatalf("the control key: %+v", result)
		}
		o, err := DecodeObservation(h.peek(t, keyOf(ObservationKey(testNode("review-1"), 1, "service:ci", StatementCIPass))).Payload)
		if err != nil || o.Receipt.IdempotencyKey != control {
			t.Fatalf("the control key's observation %+v %v", o, err)
		}
		o.Receipt.IdempotencyKey = "plg_k_AAAAAAAAAAAAAAAAAAAAAA"
		if _, err := EncodeObservation(o); !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("the record encoder accepted a credential-shaped receipt key: %v", err)
		}
	})
}

// seedFullTally seeds, as labelled fixture state, a pending tally of
// MaxTallyEntries verification entries for gate.
func (f *writerFixture) seedFullTally(t *testing.T, instance gatestate.Instance) {
	t.Helper()
	gate := normalizeRef(instance.Gate)
	tally := Tally{Gate: gate, Epoch: 1, Policy: instance.Policy, PolicyDigest: instance.PolicyDigest, WorkloadCommitment: instance.WorkloadCommitment}
	expires := f.clock.get().Add(time.Hour)
	for i := 0; i < MaxTallyEntries; i++ {
		actor := model.PrincipalRef{Kind: "service", ID: fmt.Sprintf("bulk-%04d", i)}
		actorKey, _ := ActorKey(actor)
		key, err := ObservationKey(gate, 1, actorKey, StatementCIPass)
		if err != nil {
			t.Fatal(err)
		}
		tally.Entries = append(tally.Entries, TallyEntry{Key: key, Statement: StatementCIPass, ActorKey: actorKey,
			Identity: testCaller(actor, IssuerBuild, PrincipalTypeCIVerifier, expires).Identity(),
			Leaves:   []Counted{{Leaf: LeafVerification, CountKey: actorKey}}})
	}
	payload, err := EncodeTally(tally)
	if err != nil {
		t.Fatal(err)
	}
	f.h.seedCheckpoints(t, map[string][]byte{keyOf(TallyKey(gate, 1)): payload})
}

// TestWriterReplayScopes proves the receipt scope: the same actor, key and
// payload return the original bytes without a write transaction, even with
// a fresh presence proof and after the gate settled; a changed payload
// under the same key refuses; a different actor using the same key gets
// its own scope and its own execution; and a replay reauthorizes the
// caller (a revoked permit is forbidden when the gate is visible, not found
// when hidden).
func TestWriterReplayScopes(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		key := testKey("replay/shared")
		ciArgs := attestArgs{gate: "review-1", statement: StatementCIPass}
		first, _ := f.mustAttest(t, testCI, ciArgs, key)

		before := f.image(t)
		mark := f.audit.mark()
		again, err := f.attest(t, testCI, ciArgs, key)
		if err != nil || !again.Replayed || !bytes.Equal(again.Result, first.Result) || again.Revision.String() != first.Revision.String() {
			t.Fatalf("same-key replay %+v %v", again, err)
		}
		if _, err := f.attest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIFail}, key); refusalOf(t, err).Code != CodeIdempotencyKeyReused {
			t.Fatalf("changed payload under the same key: %v", err)
		}
		if _, err := f.attest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass, evidence: []any{}}, key); refusalOf(t, err).Code != CodeIdempotencyKeyReused {
			t.Fatalf("a payload with another member under the same key: %v", err)
		}
		if txs := f.audit.since(mark); len(txs) != 0 {
			t.Fatalf("replays and reuse refusals opened %d write transactions", len(txs))
		}
		f.assertUnchanged(t, before, "replays")

		// Another actor with the same key executes in its own scope.
		other, otherResult := f.mustAttest(t, testCI2, ciArgs, key)
		if other.Replayed || bytes.Equal(other.Result, first.Result) || otherResult.Observation.Key != keyOf(ObservationKey(testNode("review-1"), 1, "service:ci2", StatementCIPass)) {
			t.Fatalf("another actor under the same key %+v %s", other, other.Result)
		}
		h.read(t, func(r driver.Reader) {
			for actor, want := range map[string][]byte{"service:ci": first.Result, "service:ci2": other.Result} {
				receipt, err := r.IdempotencyByKey(h.ctx, actor, "", Method, key)
				if err != nil || receipt == nil || !bytes.Equal(receipt.Commit.Results[0].Record, want) {
					t.Fatalf("%s receipt %+v %v", actor, receipt, err)
				}
			}
		})

		// A fresh presence proof replays the same request without consuming it.
		approveKey := testKey("replay/approve")
		settledOut, err := f.approve(t, testReviewer, "review-1", approveKey)
		if err != nil {
			t.Fatal(err)
		}
		fresh := f.challenge(testReviewer, StatementApprove, approveKey)
		before = f.image(t)
		replayed, err := f.attest(t, testReviewer, attestArgs{gate: "review-1", statement: StatementApprove, challenge: fresh}, approveKey)
		if err != nil || !replayed.Replayed || !bytes.Equal(replayed.Result, settledOut.Result) {
			t.Fatalf("replay with a fresh proof %+v %v", replayed, err)
		}
		f.assertUnchanged(t, before, "a replay with a fresh proof")

		// The pending result replays after the gate settled.
		if late, err := f.attest(t, testCI, ciArgs, key); err != nil || !late.Replayed || !bytes.Equal(late.Result, first.Result) {
			t.Fatalf("replay after settlement %+v %v", late, err)
		}

		// A replay reauthorizes the caller: a revoked permit refuses (forbidden
		// when the gate is visible, not found when hidden) and a lapsed
		// caller is inactive.
		f.authority.set(testPermit{"user:reviewer", ReviewGateType, testProject, StatementApprove, IssuerPeople}, false)
		f.authority.set(testPermit{"service:ci2", ReviewGateType, testProject, StatementCIPass, IssuerBuild}, false)
		f.lapse(t, testCI)
		before = f.image(t)
		mark = f.audit.mark()
		if _, err := f.attest(t, testReviewer, attestArgs{gate: "review-1", statement: StatementApprove, challenge: fresh}, approveKey); !sameRefusal(refusalOf(t, err),
			Refusal{Code: CodeForbidden, Reason: ReasonAttestPermit}) {
			t.Fatalf("replay without the permit (visible): %v", err)
		}
		if _, err := f.attest(t, testCI2, ciArgs, key); refusalOf(t, err).Code != CodeNotFound {
			t.Fatalf("replay without the permit (hidden): %v", err)
		}
		if _, err := f.attest(t, testCI, ciArgs, key); !sameRefusal(refusalOf(t, err), Refusal{Code: CodeForbidden, Reason: ReasonIneligible, Class: string(ClassInactive)}) {
			t.Fatalf("replay by a lapsed caller: %v", err)
		}
		if txs := f.audit.since(mark); len(txs) != 0 {
			t.Fatalf("refused replays opened %d write transactions", len(txs))
		}
		f.assertUnchanged(t, before, "refused replays")
	})
}

// TestWriterReceiptRace commits the same request concurrently between the
// call's planning and its locks: the call's in-transaction receipt check
// sees the receipt, restarts, and replays the concurrent execution's bytes
// without staging or committing anything itself.
func TestWriterReceiptRace(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		key := testKey("race/receipt")
		args := attestArgs{gate: "review-1", statement: StatementCIPass}
		var nested AttestOutcome
		var nestedErr error
		f.principals.arm("service:ci", func() { nested, nestedErr = f.attest(t, testCI, args, key) })
		mark := f.audit.mark()
		out, err := f.attest(t, testCI, args, key)
		if err != nil || nestedErr != nil {
			t.Fatalf("receipt race: %v, concurrent %v", err, nestedErr)
		}
		if nested.Replayed || !out.Replayed || !bytes.Equal(out.Result, nested.Result) || out.Revision.String() != nested.Revision.String() {
			t.Fatalf("the call did not replay the concurrent execution: %+v vs %+v", out, nested)
		}
		if passes := f.principals.passes("service:ci"); passes != 2 {
			t.Errorf("planning passes %d, want 2 (the call once, the concurrent execution once)", passes)
		}
		txs := f.audit.since(mark)
		if len(txs) != 2 || !slices.Equal(txs[0].committed(), []string{"CommitNoop"}) || len(txs[1].committed()) != 0 ||
			len(txs[1].staged) != 0 || !slices.Contains(txs[1].callLog(), "Head") {
			t.Fatalf("want the concurrent commit, then one locked attempt that staged and committed nothing (%d transactions)", len(txs))
		}
		if f.fence.count() != 1 {
			t.Errorf("the restarted call began a fence admission: %v", f.fence.events())
		}
		tally, err := DecodeTally(h.peek(t, keyOf(TallyKey(testNode("review-1"), 1))).Payload)
		if err != nil || len(tally.Entries) != 1 {
			t.Fatalf("tally after the race %+v %v", tally, err)
		}
	})
}

// TestWriterStaleTally commits another observation of the epoch between the
// call's planning and its locks. The call's tally compare-and-set at the
// planned generation fails at commit with nothing published, the call
// replans on the new tally (the presence proof it staged in the failed
// attempt is still unconsumed) and its approval now settles the epoch.
func TestWriterStaleTally(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		gate := testNode("review-1")
		head0 := h.head(t)
		approveKey := testKey("race/approve")
		challenge := f.challenge(testReviewer, StatementApprove, approveKey)
		var nestedErr error
		f.principals.arm("user:reviewer", func() {
			_, nestedErr = f.attest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, testKey("race/ci"))
		})
		mark := f.audit.mark()
		out, result := f.mustAttest(t, testReviewer, attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge}, approveKey)
		if nestedErr != nil {
			t.Fatalf("concurrent ci_pass: %v", nestedErr)
		}
		revision, _ := nextRevision(head0)
		if out.Replayed || result.Status != StatusAccepted || result.Decision == nil || result.Decision.Outcome != OutcomeSuccess ||
			result.Revision.String() != revision.String() {
			t.Fatalf("the replanned approval did not settle: %s", out.Result)
		}
		if passes := f.principals.passes("user:reviewer"); passes != 2 {
			t.Errorf("the reviewer planned %d times, want 2", passes)
		}
		txs := f.audit.since(mark)
		if len(txs) != 3 || !slices.Equal(txs[0].committed(), []string{"CommitNoop"}) || !slices.Equal(txs[1].committed(), []string{"CommitNoop"}) ||
			!slices.Equal(txs[2].committed(), []string{"Commit"}) {
			t.Fatalf("want the concurrent commit, a stale pending attempt and a terminal commit (%d transactions)", len(txs))
		}
		if !slices.Contains(txs[1].staged, challengeKey(challenge)) {
			t.Errorf("the stale attempt did not stage the challenge consumption: %v", txs[1].staged)
		}
		if got := lastEvent(f.fence.ticket(2)); got != "aborted" {
			t.Errorf("the stale attempt's admission ended %q, want aborted", got)
		}
		if got := lastEvent(f.fence.ticket(3)); got != "committed" {
			t.Errorf("the replanned attempt's admission ended %q, want committed", got)
		}
		tally, err := DecodeTally(h.peek(t, keyOf(TallyKey(gate, 1))).Payload)
		if err != nil || len(tally.Entries) != 2 || !tally.Settled || tally.Entries[0].ActorKey != "service:ci" || tally.Entries[1].ActorKey != "user:reviewer" {
			t.Fatalf("tally after the replan %+v %v", tally, err)
		}
		if cp := h.peek(t, challengeKey(challenge)); cp.Generation != 1 {
			t.Fatalf("the challenge was consumed %d times", cp.Generation)
		}
	})
}

// TestWriterFence proves the admission ticket lifecycle: one ticket per
// commit, begun after staging, acquired inside the publication boundary and
// finished as committed; Aborted (with the fence's typed refusal and
// nothing published) when admission refuses; a refused Begin passes typed
// refusals through and maps others to busy; an uncertain commit reports
// Indeterminate and resolves through the receipt once the transaction is
// closed.
func TestWriterFence(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)

		// Ordering and intents.
		f.mustAttest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, testKey("fence/ci"))
		_, result := func() (AttestOutcome, AttestResult) {
			out, err := f.approve(t, testReviewer, "review-1", testKey("fence/approve"))
			if err != nil {
				t.Fatal(err)
			}
			r, _ := DecodeResult(out.Result)
			return out, r
		}()
		if result.Decision == nil {
			t.Fatal("the approval did not settle")
		}
		pendingTrace := []string{"begin", "acquire", "committed"}
		if h.engine == "memory" {
			pendingTrace = []string{"begin", "indeterminate"}
		}
		if got := f.fence.ticket(1); !slices.Equal(got, pendingTrace) {
			t.Errorf("pending ticket %v, want %v", got, pendingTrace)
		}
		if got := f.fence.ticket(2); !slices.Equal(got, []string{"begin", "acquire", "committed"}) {
			t.Errorf("terminal ticket %v", got)
		}
		if len(f.fence.intents) != 2 || f.fence.intents[0].Terminal || len(f.fence.intents[0].Contributors) != 0 ||
			!f.fence.intents[1].Terminal || len(f.fence.intents[1].Contributors) != 1 || !reflect.DeepEqual(f.fence.intents[1].Contributors[0].Actor, testCI) ||
			!reflect.DeepEqual(f.fence.intents[1].Actor, testReviewer) || f.fence.intents[1].Method != Method || f.fence.intents[1].Epoch != 1 {
			t.Errorf("fence intents %+v", f.fence.intents)
		}

		// A stopped actor's terminal commit is refused inside the publication
		// boundary: Aborted, the fence's refusal, nothing published.
		f.seedGate(t, "2", nil)
		f.mustAttest(t, testCI, attestArgs{gate: "review-2", statement: StatementCIPass}, testKey("fence/ci-2"))
		f.fence.stopped["user:reviewer"] = true
		key := testKey("fence/stopped")
		challenge := f.challenge(testReviewer, StatementApprove, key)
		f.scopes["user:reviewer "+key] = [2]string{"user:reviewer", key}
		before := f.image(t)
		n := f.fence.count()
		_, err := f.attest(t, testReviewer, attestArgs{gate: "review-2", statement: StatementApprove, challenge: challenge}, key)
		if got := refusalOf(t, err); got.Code != CodeForbidden || got.Reason != "stopped" {
			t.Fatalf("stopped terminal commit: %v", err)
		}
		if got := f.fence.ticket(n + 1); !slices.Equal(got, []string{"begin", "acquire", "aborted"}) {
			t.Errorf("stopped terminal ticket %v", got)
		}
		f.assertUnchanged(t, before, "a stopped terminal commit")
		delete(f.fence.stopped, "user:reviewer")

		// A stopped actor's pending commit: refused on SQLite; the memory
		// engine's CommitNoop never runs the fence callback, so it publishes
		// and the writer reports the admission indeterminate.
		f.seedGate(t, "3", nil)
		f.fence.stopped["service:ci2"] = true
		key = testKey("fence/stopped-pending")
		f.scopes["service:ci2 "+key] = [2]string{"service:ci2", key}
		before = f.image(t)
		n = f.fence.count()
		_, err = f.attest(t, testCI2, attestArgs{gate: "review-3", statement: StatementCIPass}, key)
		if h.engine == "memory" {
			if err != nil || !slices.Equal(f.fence.ticket(n+1), []string{"begin", "indeterminate"}) {
				t.Errorf("memory pending commit of a stopped actor: %v %v", err, f.fence.ticket(n+1))
			}
		} else {
			if got := refusalOf(t, err); got.Code != CodeForbidden || got.Reason != "stopped" {
				t.Fatalf("stopped pending commit: %v", err)
			}
			if got := f.fence.ticket(n + 1); !slices.Equal(got, []string{"begin", "acquire", "aborted"}) {
				t.Errorf("stopped pending ticket %v", got)
			}
			f.assertUnchanged(t, before, "a stopped pending commit")
		}
		delete(f.fence.stopped, "service:ci2")

		// A refused Begin: typed refusals pass through, others are busy.
		f.seedGate(t, "4", nil)
		for _, c := range []struct {
			err  error
			code model.ErrorCode
		}{{stoppedRefusal(), CodeForbidden}, {errors.New("fence registry offline"), "busy"}} {
			f.fence.beginErr = c.err
			key := testKey("fence/begin/" + string(c.code))
			f.scopes["service:ci "+key] = [2]string{"service:ci", key}
			before := f.image(t)
			mark := f.audit.mark()
			_, err := f.attest(t, testCI, attestArgs{gate: "review-4", statement: StatementCIPass}, key)
			if codeOf(err) != c.code {
				t.Errorf("refused Begin (%v): %v, want %s", c.err, err, c.code)
			}
			if txs := f.audit.since(mark); len(txs) != 1 || len(txs[0].committed()) != 0 {
				t.Errorf("a refused Begin must roll back without a commit call")
			}
			f.assertUnchanged(t, before, "a refused Begin")
		}
		f.fence.beginErr = nil

		// An uncertain commit that published resolves through the receipt
		// after the transaction closed.
		f.seedGate(t, "5", nil)
		f.audit.queue(faultUnknownPublished)
		key = testKey("fence/unknown-published")
		n = f.fence.count()
		out, err := f.attest(t, testCI, attestArgs{gate: "review-5", statement: StatementCIPass}, key)
		if err != nil || out.Replayed {
			t.Fatalf("published uncertain commit: %+v %v", out, err)
		}
		if got := lastEvent(f.fence.ticket(n + 1)); got != "indeterminate" {
			t.Errorf("published uncertain commit ticket %v", f.fence.ticket(n+1))
		}
		h.read(t, func(r driver.Reader) {
			receipt, err := r.IdempotencyByKey(h.ctx, "service:ci", "", Method, key)
			if err != nil || receipt == nil || !bytes.Equal(receipt.Commit.Results[0].Record, out.Result) {
				t.Fatalf("receipt of the uncertain commit %+v %v", receipt, err)
			}
		})

		// An uncertain commit that did not publish stays unknown.
		f.audit.queue(faultUnknownUnpublished)
		key = testKey("fence/unknown-unpublished")
		challenge = f.challenge(testReviewer, StatementApprove, key)
		f.scopes["user:reviewer "+key] = [2]string{"user:reviewer", key}
		before = f.image(t)
		n = f.fence.count()
		_, err = f.attest(t, testReviewer, attestArgs{gate: "review-5", statement: StatementApprove, challenge: challenge}, key)
		var unknown driver.ErrIndeterminate
		if !errors.As(err, &unknown) || unknown.IdempotencyKey != key {
			t.Fatalf("unpublished uncertain commit: %v", err)
		}
		if got := f.fence.ticket(n + 1); !slices.Equal(got, []string{"begin", "indeterminate"}) {
			t.Errorf("unpublished uncertain commit ticket %v", got)
		}
		f.assertUnchanged(t, before, "an unpublished uncertain commit")
	})
}

// TestWriterRetryExhaustion proves a conflicting commit restarts the call
// from a fresh snapshot, each attempt aborting its admission with nothing
// published, and that the fourth conflict refuses with write_conflict.
func TestWriterRetryExhaustion(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		key := testKey("retry/conflict")
		f.scopes["service:ci "+key] = [2]string{"service:ci", key}
		before := f.image(t)
		f.audit.queue(faultConflict, faultConflict, faultConflict, faultConflict)
		mark := f.audit.mark()
		_, err := f.attest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, key)
		if codeOf(err) != "write_conflict" {
			t.Fatalf("four conflicts: %v", err)
		}
		if txs := f.audit.since(mark); len(txs) != MaxAttempts {
			t.Fatalf("%d attempts, want %d", len(txs), MaxAttempts)
		}
		for i := 1; i <= MaxAttempts; i++ {
			if got := lastEvent(f.fence.ticket(i)); got != "aborted" {
				t.Errorf("attempt %d admission ended %q", i, got)
			}
		}
		if passes := f.principals.passes("service:ci"); passes != MaxAttempts {
			t.Errorf("%d planning passes, want %d", passes, MaxAttempts)
		}
		f.assertUnchanged(t, before, "conflicting attempts")

		// Three conflicts, then the fourth attempt commits.
		f.audit.queue(faultConflict, faultConflict, faultConflict)
		if out, err := f.attest(t, testCI, attestArgs{gate: "review-1", statement: StatementCIPass}, key); err != nil || out.Replayed {
			t.Fatalf("fourth attempt: %+v %v", out, err)
		}
	})
}

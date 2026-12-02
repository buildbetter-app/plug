package gateattest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// The focused store tests run every case on a fresh in-process memory store
// and a fresh temporary file SQLite store. Fixtures are seeded through the
// pipeline writer (beads) and labelled fixture writers (checkpoints and the
// ontology source); the code under test only ever runs inside a real driver
// transaction.

const (
	testProject = "gateattest"
	testLease   = "gateattest-test"
)

// testSourceRef is the ontology source record seeded beside the beads.
var testSourceRef = model.RefByID("ontology/gateattest-test", model.Natural64(0))

// testFixture is the reserved principal of labelled fixture writes.
func testFixture() model.PrincipalRef {
	return model.PrincipalRef{Kind: "system", ID: "gateattest-fixture"}
}

func testNode(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

type testEngine struct {
	name string
	open func(context.Context, *testing.T) (driver.Store, error)
}

func testEngines() []testEngine {
	return []testEngine{
		{name: "memory", open: func(context.Context, *testing.T) (driver.Store, error) { return memory.New(), nil }},
		{name: "sqlite", open: func(ctx context.Context, t *testing.T) (driver.Store, error) {
			return (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "gateattest.db")})
		}},
	}
}

// forEngines runs one case on every engine, each on a fresh store.
func forEngines(t *testing.T, run func(t *testing.T, h *testHost)) {
	t.Helper()
	for _, e := range testEngines() {
		t.Run(e.name, func(t *testing.T) { run(t, newTestHost(t, e)) })
	}
}

// testHost is one disposable store with its lease, the fixture ontology and
// the fixture seeding writer.
type testHost struct {
	ctx    context.Context
	engine string
	store  driver.Store
	lease  driver.ActiveLease
	rules  *service.Ontology
	seeder *pipeline.Writer

	mu     sync.Mutex
	seedID string
}

func newTestHost(t *testing.T, e testEngine) *testHost {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	store, err := e.open(ctx, t)
	if err != nil {
		t.Fatalf("open %s store: %v", e.name, err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close %s store: %v", e.name, err)
		}
	})
	lease, err := store.Lease(ctx, testLease, driver.LeaseTTL)
	if err != nil {
		t.Fatalf("lease %s store: %v", e.name, err)
	}
	renew, stop := context.WithCancel(context.Background())
	var renewing sync.WaitGroup
	renewing.Add(1)
	go func() {
		defer renewing.Done()
		ticker := time.NewTicker(driver.LeaseRenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-renew.Done():
				return
			case <-ticker.C:
				_ = lease.Renew(renew)
			}
		}
	}()
	t.Cleanup(func() {
		stop()
		renewing.Wait()
		if err := lease.Release(context.Background()); err != nil {
			t.Errorf("release %s lease: %v", e.name, err)
		}
	})
	snapshot, problems := ontology.Compile(testOntologyDocument(), nil, nil)
	if len(problems) != 0 {
		t.Fatalf("fixture ontology does not compile: %+v", problems)
	}
	h := &testHost{ctx: ctx, engine: e.name, store: store, lease: lease, rules: service.NewOntology(snapshot.Effective)}
	h.seeder = pipeline.New(store, lease, pipeline.WithOntology(h.rules), pipeline.WithIDGenerator(func() (string, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.seedID == "" {
			return "", errors.New("fixture seeding requires an explicit bead ID")
		}
		return h.seedID, nil
	}))
	return h
}

// testOntologyDocument is the edition-1 fixture ontology: the default
// catalog plus release (shipment: staged -> shipped) and review
// (assessment: pending, accepted, declined), neither ready-eligible.
func testOntologyDocument() ontology.Document {
	d := ontology.DefaultDocument()
	d.Statuses["staged"] = ontology.Status{Name: "Staged", Category: ontology.Active}
	d.Statuses["shipped"] = ontology.Status{Name: "Shipped", Category: ontology.Done, Outcome: ontology.Success}
	d.Statuses["pending"] = ontology.Status{Name: "Pending", Category: ontology.Active}
	d.Statuses["accepted"] = ontology.Status{Name: "Accepted", Category: ontology.Done, Outcome: ontology.Success}
	d.Statuses["declined"] = ontology.Status{Name: "Declined", Category: ontology.Completed, Outcome: ontology.Failure}
	d.Workflows["shipment"] = ontology.Workflow{
		Statuses: []string{"staged", "shipped"}, Initial: "staged",
		Slots:       map[ontology.Slot]string{ontology.Close: "shipped", ontology.Reopen: "staged"},
		Transitions: []ontology.Rule{{From: []string{"staged"}, To: "shipped", Guards: []ontology.Guard{{Kind: ontology.Permission}}}},
	}
	d.Workflows["assessment"] = ontology.Workflow{
		Statuses: []string{"pending", "accepted", "declined"}, Initial: "pending",
		Slots: map[ontology.Slot]string{ontology.Close: "accepted", ontology.Reopen: "pending", ontology.Fail: "declined"},
	}
	notReady, notReadyReview := false, false
	d.Types["release"] = ontology.Type{Name: "Release", Workflow: "shipment", ReadyEligible: &notReady, Fields: map[string]ontology.Field{
		"title": {Type: "string"}, "artifact_digest": {Type: "string", Required: true},
	}}
	d.Types["review"] = ontology.Type{Name: "Review", Workflow: "assessment", ReadyEligible: &notReadyReview, Fields: map[string]ontology.Field{
		"title": {Type: "string"},
	}}
	return d
}

// seedBead creates one bead through the fixture seeding writer.
func (h *testHost) seedBead(t *testing.T, id, typ string, fields map[string]any) model.Revision {
	t.Helper()
	h.mu.Lock()
	h.seedID = id
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.seedID = ""
		h.mu.Unlock()
	}()
	commit, err := h.seeder.Apply(h.ctx, testFixture(),
		model.ChangeSet{Ops: []model.Op{{Kind: model.OpCreate, Create: &model.CreateOp{Type: typ, Fields: fields, Project: testProject}}}},
		model.WriteMeta{Method: "bead.create", Project: testProject, IdempotencyKey: testKey("seed/" + id)})
	if err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
	if len(commit.Results) != 1 || commit.Results[0].Ref.ID != id {
		t.Fatalf("seed %s returned %+v", id, commit.Results)
	}
	return commit.Revision
}

// seedPair seeds release-<suffix> and its review-<suffix> gate node and
// returns their revisions.
func (h *testHost) seedPair(t *testing.T, suffix string) (release, review model.Revision) {
	t.Helper()
	release = h.seedBead(t, "release-"+suffix, "release", map[string]any{"title": "Release " + suffix, "artifact_digest": Frame("artifact", suffix)})
	review = h.seedBead(t, "review-"+suffix, "review", map[string]any{"title": "Review " + suffix})
	return release, review
}

// seedSource seeds the fixture ontology source record, a protected record
// that is not a bead.
func (h *testHost) seedSource(t *testing.T) {
	t.Helper()
	body, err := service.MarshalOntologySource(service.OntologySource{Base: testOntologyDocument()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(h.ctx, h.store, h.lease, driver.ChangesetHeader{Principal: testFixture()},
		[]conformance.FixtureChange{{Ref: testSourceRef, Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		t.Fatalf("seed ontology source: %v", err)
	}
}

// seedCheckpoints is the labelled checkpoint fixture writer: update
// read-fact locks on every key, LoadCheckpoint under the locks, Head, a
// compare-and-set stage per key, published by CommitNoop as the fixture
// principal. Head, history and events never change.
func (h *testHost) seedCheckpoints(t *testing.T, payloads map[string][]byte) {
	t.Helper()
	checkpoints := h.store.(driver.CheckpointStore)
	var locks []driver.LockRequest
	for key := range payloads {
		locks = append(locks, testFactLock(t, key, driver.LockUpdate))
	}
	locks, err := MergeLocks(locks)
	if err != nil {
		t.Fatal(err)
	}
	tx := h.write(t)
	defer tx.Close()
	if _, err := tx.Lock(h.ctx, locks); err != nil {
		t.Fatal(err)
	}
	current := map[string]driver.Checkpoint{}
	for key := range payloads {
		if current[key], err = checkpoints.LoadCheckpoint(h.ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Head(h.ctx); err != nil {
		t.Fatal(err)
	}
	for key, payload := range payloads {
		if err := tx.(driver.CheckpointWriteTx).StageCheckpoint(h.ctx, key, current[key].Generation, payload); err != nil {
			t.Fatalf("stage fixture checkpoint %q: %v", key, err)
		}
	}
	if _, err := tx.(driver.NoopCommitter).CommitNoop(h.ctx, h.noopHeader(t, locks)); err != nil {
		t.Fatalf("publish fixture checkpoints: %v", err)
	}
}

// testFactLock names any checkpoint key as a read-fact lock, including keys
// outside the gate namespace that only test ports use.
func testFactLock(t *testing.T, key string, mode driver.LockMode) driver.LockRequest {
	t.Helper()
	fact, err := driver.NewReadFact(key)
	if err != nil {
		t.Fatal(err)
	}
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, Mode: mode}
}

func (h *testHost) write(t *testing.T) driver.WriteTx {
	t.Helper()
	tx, err := h.store.Write(h.ctx, h.lease)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Close() })
	return tx
}

func (h *testHost) noopHeader(t *testing.T, locks []driver.LockRequest) driver.ChangesetHeader {
	t.Helper()
	return driver.ChangesetHeader{Incarnation: h.meta(t).Incarnation, Kind: model.ChangesetWrite, Time: time.Now().UTC(),
		Principal: testFixture(), LockKeys: LockKeysOf(locks)}
}

func (h *testHost) meta(t *testing.T) driver.Meta {
	t.Helper()
	m, err := h.store.Meta(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (h *testHost) head(t *testing.T) model.Revision { return h.meta(t).Head }

func (h *testHost) read(t *testing.T, use func(driver.Reader)) {
	t.Helper()
	reader, err := h.store.Read(h.ctx, driver.View{Incarnation: h.meta(t).Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	use(reader)
}

func (h *testHost) peek(t *testing.T, key string) driver.Checkpoint {
	t.Helper()
	cp, err := h.store.(driver.CheckpointStore).LoadCheckpoint(h.ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

func testKey(label string) string { return Frame("gateattest-test", label) }

// testObservationAt is a valid observation of one test actor; submitted
// varies the payload without changing its key.
func testObservationAt(t *testing.T, gate, actor string, submitted time.Time) (Observation, string, []byte) {
	t.Helper()
	principal := model.PrincipalRef{Kind: "service", ID: actor}
	key, _ := ActorKey(principal)
	o := Observation{
		Gate: testNode(gate), Epoch: 1, Statement: StatementCIPass, Arm: ArmSelf, ActorKey: key,
		Identity: Identity{Installation: InstallationProduction, Issuer: IssuerBuild, Subject: actor + "-subject", Kind: "service",
			Principal: testNode("principal-" + actor), PrincipalType: PrincipalTypeCIVerifier, Actor: principal,
			CredentialID: "credential-" + actor, CredentialGeneration: 1, BindingGeneration: 1, IssuerGeneration: 1, NodeGeneration: 1,
			ExpiresAt: submitted.Add(time.Hour)},
		Leaves: []Counted{{Leaf: LeafVerification, CountKey: key}}, Policy: DeployReviewPolicy,
		PolicyDigest: Frame("policy"), WorkloadCommitment: Frame("workload"), RequestHash: Frame("request", actor),
		SubmittedAt: submitted, Receipt: ReceiptRef{Method: Method, PrincipalKey: key, IdempotencyKey: testKey(actor)},
	}
	okey, err := o.Key()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := EncodeObservation(o)
	if err != nil {
		t.Fatal(err)
	}
	return o, okey, payload
}

// plainStore hides every optional driver capability of a store.
type plainStore struct{ driver.Store }

// plainTx hides every optional driver capability of a transaction.
type plainTx struct{ driver.WriteTx }

func TestStorageNew(t *testing.T) {
	if _, err := NewCheckpointStorage(nil); !errors.Is(err, ErrNoPort) {
		t.Fatalf("nil store: %v", err)
	}
	var typed *memory.Store
	if _, err := NewCheckpointStorage(typed); !errors.Is(err, ErrNoPort) {
		t.Fatalf("typed nil store: %v", err)
	}
	if _, err := NewCheckpointStorage(plainStore{memory.New()}); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("store without checkpoints: %v", err)
	}
	var unbound *CheckpointStorage
	if _, err := unbound.LockRequest(Frame("x"), driver.LockShare); !errors.Is(err, ErrNoPort) {
		t.Fatalf("unbound storage: %v", err)
	}
	s, err := NewCheckpointStorage(memory.New())
	if err != nil {
		t.Fatal(err)
	}
	var port Storage = s
	_ = port
}

func TestStorageKeys(t *testing.T) {
	s, err := NewCheckpointStorage(memory.New())
	if err != nil {
		t.Fatal(err)
	}
	key, err := TallyKey(testNode("review-1"), 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []driver.LockMode{driver.LockShare, driver.LockUpdate} {
		request, err := s.LockRequest(key, mode)
		if err != nil || request.Mode != mode || request.Key.Kind != driver.LockReadFact || string(request.Key.Fact) != key {
			t.Fatalf("lock request %s: %+v %v", mode, request, err)
		}
	}
	if _, err := s.LockRequest(key, driver.LockSkipLocked); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("skip-locked: %v", err)
	}
	for _, bad := range []string{"", "gate/", "presence/x", "principal/user:a", " gate/tally/x", "GATE/tally/x"} {
		if _, err := s.LockRequest(bad, driver.LockShare); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("lock request %q: %v", bad, err)
		}
		if _, err := s.Peek(context.Background(), bad); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("peek %q: %v", bad, err)
		}
	}
	instance := "gate/instance/" + Frame("review-1", "0")
	if _, err := s.LockRequest(instance, driver.LockShare); err != nil {
		t.Fatalf("the sealed instance key can be locked: %v", err)
	}
}

// TestStorageCheckpointPlane stages a record, guards another key, publishes
// both with CommitNoop and reads them back; then a stale compare-and-set and
// a broken guard both fail at commit and publish nothing.
func TestStorageCheckpointPlane(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		s, err := NewCheckpointStorage(h.store)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 2, 23, 0, 0, 0, time.UTC)
		_, key, payload := testObservationAt(t, "review-1", "ci", now)
		guarded, err := DecisionKey(testNode("review-1"), 1)
		if err != nil {
			t.Fatal(err)
		}
		head := h.head(t)

		update, err := s.LockRequest(key, driver.LockUpdate)
		if err != nil {
			t.Fatal(err)
		}
		share, err := s.LockRequest(guarded, driver.LockShare)
		if err != nil {
			t.Fatal(err)
		}
		locks, err := MergeLocks([]driver.LockRequest{update, share})
		if err != nil {
			t.Fatal(err)
		}
		tx := h.write(t)
		if _, err := tx.Lock(h.ctx, locks); err != nil {
			t.Fatal(err)
		}
		if cp, err := s.Load(h.ctx, tx, key); err != nil || cp.Generation != 0 || cp.Payload != nil {
			t.Fatalf("load absent: %+v %v", cp, err)
		}
		if _, err := tx.Head(h.ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.Expect(h.ctx, tx, guarded, 0); err != nil {
			t.Fatal(err)
		}
		if err := s.Stage(h.ctx, tx, key, 0, payload); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.(driver.NoopCommitter).CommitNoop(h.ctx, h.noopHeader(t, locks)); err != nil {
			t.Fatal(err)
		}
		cp, err := s.Peek(h.ctx, key)
		if err != nil || cp.Generation != 1 || !bytes.Equal(cp.Payload, payload) {
			t.Fatalf("readback: generation %d equal %v err %v", cp.Generation, bytes.Equal(cp.Payload, payload), err)
		}
		if _, err := DecodeObservation(cp.Payload); err != nil {
			t.Fatalf("readback decode: %v", err)
		}
		if absent, err := s.Peek(h.ctx, guarded); err != nil || absent.Generation != 0 {
			t.Fatalf("guarded key changed: %+v %v", absent, err)
		}
		if got := h.head(t); got.String() != head.String() {
			t.Fatalf("checkpoint publication moved head %s -> %s", head, got)
		}

		// A stale compare-and-set (expected generation 0 after 1) fails at
		// commit with nothing published.
		_, _, newer := testObservationAt(t, "review-1", "ci", now.Add(time.Minute))
		tx = h.write(t)
		if _, err := tx.Lock(h.ctx, locks); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Head(h.ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.Stage(h.ctx, tx, key, 0, newer); err != nil && !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatal(err)
		} else if err == nil {
			if _, err := tx.(driver.NoopCommitter).CommitNoop(h.ctx, h.noopHeader(t, locks)); !errors.Is(err, driver.ErrCheckpointConflict) {
				t.Fatalf("stale compare-and-set committed: %v", err)
			}
		}
		if err := tx.Rollback(h.ctx); err != nil {
			t.Fatal(err)
		}
		if cp := h.peek(t, key); cp.Generation != 1 || !bytes.Equal(cp.Payload, payload) {
			t.Fatalf("stale compare-and-set published generation %d", cp.Generation)
		}

		// A guard broken by a write that bypassed the lock fails the commit.
		tx = h.write(t)
		if _, err := tx.Lock(h.ctx, locks); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Head(h.ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.Expect(h.ctx, tx, guarded, 0); err != nil {
			t.Fatal(err)
		}
		decision := testDecisionPayload(t, now)
		if _, err := h.store.(driver.CheckpointStore).SaveCheckpoint(h.ctx, h.lease, guarded, 0, decision); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.(driver.NoopCommitter).CommitNoop(h.ctx, h.noopHeader(t, locks)); !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("broken guard committed: %v", err)
		}
		if err := tx.Rollback(h.ctx); err != nil {
			t.Fatal(err)
		}
		if got := h.head(t); got.String() != head.String() {
			t.Fatalf("refused commits moved head %s -> %s", head, got)
		}
	})
}

// TestStorageRefusals proves the port refuses keys outside the gate
// namespace, writes outside this track's record families, payloads that are
// not the canonical record of their key, and transactions without the
// checkpoint capabilities, publishing nothing.
func TestStorageRefusals(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		s, err := NewCheckpointStorage(h.store)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 2, 23, 0, 0, 0, time.UTC)
		_, key, payload := testObservationAt(t, "review-1", "ci", now)
		_, otherKey, otherPayload := testObservationAt(t, "review-1", "ci2", now)
		tallyKey, _ := TallyKey(testNode("review-1"), 1)
		instanceKey := "gate/instance/" + Frame("review-1", "0")
		var spaced bytes.Buffer
		if err := json.Indent(&spaced, payload, "", " "); err != nil {
			t.Fatal(err)
		}
		tx := h.write(t)
		var locks []driver.LockRequest
		for _, k := range []string{key, otherKey, tallyKey, instanceKey, "presence/x"} {
			locks = append(locks, testFactLock(t, k, driver.LockUpdate))
		}
		locks, err = MergeLocks(locks)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Lock(h.ctx, locks); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Head(h.ctx); err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]struct {
			key     string
			payload []byte
			want    error
		}{
			"outside the gate namespace":    {"presence/x", payload, ErrInvalidKey},
			"ordinary track instance key":   {instanceKey, payload, ErrInvalidKey},
			"observation under a tally key": {tallyKey, payload, ErrInvalidRecord},
			"another actor's observation":   {key, otherPayload, ErrInvalidRecord},
			"non-canonical bytes":           {key, spaced.Bytes(), ErrInvalidRecord},
			"empty payload":                 {key, nil, ErrInvalidRecord},
		} {
			if err := s.Stage(h.ctx, tx, c.key, 0, c.payload); !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", name, err, c.want)
			}
		}
		if _, err := s.Load(h.ctx, tx, "presence/x"); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("load outside the namespace: %v", err)
		}
		if err := s.Expect(h.ctx, tx, "presence/x", 0); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("expect outside the namespace: %v", err)
		}
		if _, err := s.Load(h.ctx, nil, key); err == nil {
			t.Error("load without a transaction")
		}
		if err := s.Stage(h.ctx, nil, key, 0, payload); err == nil {
			t.Error("stage without a transaction")
		}
		bare := plainTx{tx}
		if _, err := s.Load(h.ctx, bare, key); !errors.Is(err, driver.ErrUnsupported) {
			t.Errorf("load on a bare transaction: %v", err)
		}
		if err := s.Expect(h.ctx, bare, key, 0); !errors.Is(err, driver.ErrUnsupported) {
			t.Errorf("expect on a bare transaction: %v", err)
		}
		if err := s.Stage(h.ctx, bare, key, 0, payload); !errors.Is(err, driver.ErrUnsupported) {
			t.Errorf("stage on a bare transaction: %v", err)
		}
		if err := tx.Rollback(h.ctx); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{key, otherKey, tallyKey, instanceKey} {
			if cp := h.peek(t, k); cp.Generation != 0 {
				t.Errorf("refused stages published %q", k)
			}
		}
	})
}

// testDecisionPayload is a valid decision record of review-1, epoch 1.
func testDecisionPayload(t *testing.T, now time.Time) []byte {
	t.Helper()
	o, _, _ := testObservationAt(t, "review-1", "ci", now)
	entry, err := EntryOf(o)
	if err != nil {
		t.Fatal(err)
	}
	d := Decision{
		Gate: testNode("review-1"), Subject: testNode("release-1"), Action: "deploy", Policy: o.Policy, PolicyDigest: o.PolicyDigest,
		WorkloadCommitment: o.WorkloadCommitment, Epoch: 1, Outcome: OutcomeSuccess, GateAction: ActionAuthorizeRelease,
		FromStatus: StatusPending, ToStatus: StatusAccepted, Revision: model.Natural64(9), DecidedAt: now,
		Observations: []DecisionObservation{{TallyEntry: entry, Live: true}},
		Leaves:       []LeafResult{{ID: LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{o.ActorKey}}},
		Receipt:      o.Receipt,
	}
	payload, err := EncodeDecision(d)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

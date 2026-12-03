package v1attest_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Fixture constants. The project, installation and ontology source are
// disposable and fixture-scoped.
const (
	project      = "v1-attest"
	installation = "production"
	leaseHolder  = "v1-attest"
)

// sourceRef is the protected ontology source record seeded for each store.
var sourceRef = model.RefByID("ontology/v1-attest", model.Natural64(0))

func nodeRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// fixturePrincipal stamps every labelled fixture seeding write. It is a
// reserved system identity, never a fabricated caller: no public request can
// authenticate as it, and no cell attributes a caller action to it.
func fixturePrincipal() model.PrincipalRef {
	return model.PrincipalRef{Kind: "system", ID: "v1attest-fixture"}
}

// diagnosticPrincipal reads the engine events log in labelled diagnostics.
func diagnosticPrincipal() model.PrincipalRef {
	return model.PrincipalRef{Kind: "system", ID: "v1attest-diagnostic"}
}

// Fixture callers. Each authenticates only with a key the host's API-key
// provider issues; the eligibility facts behind them arrive with the test
// adapters. Values are rebuilt on every call so no caller shares a sponsor.
func userRef(id string) model.PrincipalRef { return model.PrincipalRef{Kind: "user", ID: "user:" + id} }
func serviceRef(id string) model.PrincipalRef {
	return model.PrincipalRef{Kind: "service", ID: "service:" + id}
}
func agentRef(id string, sponsor model.PrincipalRef) model.PrincipalRef {
	return model.PrincipalRef{Kind: "agent", ID: "agent:" + id, Sponsor: &sponsor}
}

func author() model.PrincipalRef      { return userRef("author") }
func reviewer() model.PrincipalRef    { return userRef("reviewer") }
func reviewer2() model.PrincipalRef   { return userRef("reviewer2") }
func outsider() model.PrincipalRef    { return userRef("outsider") }
func retired() model.PrincipalRef     { return userRef("retired") }
func former() model.PrincipalRef      { return userRef("former") }
func ciService() model.PrincipalRef   { return serviceRef("ci") }
func ciService2() model.PrincipalRef  { return serviceRef("ci2") }
func ciOutside() model.PrincipalRef   { return serviceRef("ci-outside") }
func builder() model.PrincipalRef     { return serviceRef("builder") }
func hiddenAgent() model.PrincipalRef { return agentRef("hidden", outsider()) }
func authorBot() model.PrincipalRef   { return agentRef("author-bot", reviewer()) }

func principalKey(p model.PrincipalRef) string {
	key, err := driver.PrincipalKey(p)
	if err != nil {
		panic(err)
	}
	return key
}

// idempotencyKey derives a deterministic 256-bit hex key from a label.
func idempotencyKey(label string) string {
	sum := sha256.Sum256([]byte("v1-attest/" + label))
	return hex.EncodeToString(sum[:])
}

// frame mirrors the protected writers' deterministic key segment: SHA-256
// over length-framed components ("<len>:<part>;"), hex encoded.
func frame(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// fixtureDocument is the protected edition-1 fixture ontology: the default
// catalog plus release (shipment: staged -> shipped, artifact_digest
// required) and review (assessment: pending, accepted, declined). Neither
// type is ready-eligible. The assessment workflow declares no transition
// rule, so the ordinary bead routes cannot move a review node; only the
// protected attestation writer settles it.
func fixtureDocument() ontology.Document {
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
	notReady := false
	d.Types["release"] = ontology.Type{Name: "Release", Workflow: "shipment", ReadyEligible: &notReady, Fields: map[string]ontology.Field{
		"title": {Type: "string"}, "artifact_digest": {Type: "string", Required: true},
	}}
	notReadyReview := false
	d.Types["review"] = ontology.Type{Name: "Review", Workflow: "assessment", ReadyEligible: &notReadyReview, Fields: map[string]ontology.Field{
		"title": {Type: "string"},
	}}
	return d
}

// artifactDigest is the fixture release's workload input.
func artifactDigest(suffix string) string { return frame("artifact", suffix) }

// seededBead is the labelled fixture result of one seeded bead.
type seededBead struct {
	Ref      model.Ref
	Type     string
	Revision uint64
	Fields   object
}

// seedBead creates one bead through the host's no-authorizer pipeline.Writer
// as labelled fixture seeding. CP7 denies bead.create on the fixed host, so
// the public route cannot create gate or subject fixtures.
func (h *host) seedBead(t testing.TB, step, id, typ string, fields object) seededBead {
	t.Helper()
	h.seedID = id
	defer func() { h.seedID = "" }()
	commit, err := h.seeder.Apply(h.ctx, fixturePrincipal(),
		model.ChangeSet{Ops: []model.Op{{Kind: model.OpCreate, Create: &model.CreateOp{Type: typ, Fields: fields, Project: project}}}},
		model.WriteMeta{Method: "bead.create", Project: project, IdempotencyKey: idempotencyKey("seed/" + id)})
	if err != nil {
		t.Fatalf("%s: seed %s: %s", step, id, redactText(err.Error()))
	}
	if len(commit.Results) != 1 || commit.Results[0].Ref.ID != id {
		t.Fatalf("%s: seed %s returned %+v", step, id, commit.Results)
	}
	revision, err := commit.Revision.Uint64()
	check(t, err)
	h.rec.fixture(t, h.cell, step, "bead created by a no-authorizer pipeline.Writer (CP7 denies bead.create on the fixed host)", object{
		"id": id, "type": typ, "project": project, "fields": fields, "revision": revision,
		"principal": principalKey(fixturePrincipal()), "method": "bead.create",
	})
	seeded := seededBead{Ref: nodeRef(id), Type: typ, Revision: revision, Fields: fields}
	if h.beads == nil {
		h.beads = map[string]seededBead{}
	}
	h.beads[id] = seeded
	return seeded
}

// seedPair seeds release-<suffix> and its review-<suffix> gate node.
func (h *host) seedPair(t testing.TB, step, suffix string) (release, review seededBead) {
	t.Helper()
	release = h.seedBead(t, step, "release-"+suffix, "release", object{"title": "Release " + suffix, "artifact_digest": artifactDigest(suffix)})
	review = h.seedBead(t, step, "review-"+suffix, "review", object{"title": "Review " + suffix})
	return release, review
}

func factLock(t testing.TB, key string, mode driver.LockMode) driver.LockRequest {
	t.Helper()
	fact, err := driver.NewReadFact(key)
	check(t, err)
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, Mode: mode}
}

// mergeLocks joins lock requests into one sorted, duplicate-free set in the
// driver order (record < read fact < sentinel < derived). A key requested in
// both modes is acquired for update.
func mergeLocks(requests ...driver.LockRequest) ([]driver.LockRequest, error) {
	byKey := map[string]driver.LockRequest{}
	for _, request := range requests {
		key, err := driver.EncodeLockKey(request.Key)
		if err != nil {
			return nil, err
		}
		if existing, ok := byKey[key]; ok && (existing.Mode == driver.LockUpdate || request.Mode == driver.LockShare) {
			continue
		}
		byKey[key] = request
	}
	out := make([]driver.LockRequest, 0, len(byKey))
	for _, key := range sortedKeys(byKey) {
		out = append(out, byKey[key])
	}
	return out, driver.ValidateLockSet(out)
}

func describeLocks(locks []driver.LockRequest) []string {
	out := make([]string, 0, len(locks))
	for _, request := range locks {
		key, err := driver.EncodeLockKey(request.Key)
		if err != nil {
			key = "<invalid>"
		}
		out = append(out, string(request.Mode)+" "+key)
	}
	return out
}

// checkpointFixture is one labelled protected checkpoint-plane fixture write.
// Update keys are held under update read-fact locks and compare-and-set at
// commit; Guard keys are held under share locks and guarded at commit.
type checkpointFixture struct {
	Label  string
	Update []string
	Guard  []string
	Stage  func(current map[string]driver.Checkpoint, now time.Time) (map[string][]byte, error)
}

// writeCheckpoints is the labelled checkpoint fixture writer. It follows the
// V1 plan-then-guard order of the protected writers, which never read
// through the store inside a write transaction: LoadCheckpoint of every key
// before the transaction, then the read-fact locks, then Head, then
// StageCheckpoint compare-and-set at the loaded generation (ExpectCheckpoint
// for guards), published by CommitNoop as the reserved fixture principal. A
// key that changed between the load and the commit fails the commit. Head,
// history and events never change.
func (h *host) writeCheckpoints(t testing.TB, step string, w checkpointFixture) map[string]driver.Checkpoint {
	t.Helper()
	if w.Stage == nil || len(w.Update) == 0 {
		t.Fatalf("%s: checkpoint fixture %q stages nothing", step, w.Label)
	}
	store, ok := h.store.(driver.CheckpointStore)
	if !ok {
		t.Fatalf("%s: store lacks checkpoints", step)
	}
	var requests []driver.LockRequest
	updates := map[string]bool{}
	for _, key := range w.Update {
		updates[key] = true
		requests = append(requests, factLock(t, key, driver.LockUpdate))
	}
	for _, key := range w.Guard {
		requests = append(requests, factLock(t, key, driver.LockShare))
	}
	locks, err := mergeLocks(requests...)
	check(t, err)
	meta := h.meta(t)
	current := map[string]driver.Checkpoint{}
	for _, key := range append(append([]string{}, w.Update...), w.Guard...) {
		if _, seen := current[key]; seen {
			continue
		}
		cp, err := store.LoadCheckpoint(h.ctx, key)
		check(t, err)
		current[key] = cp
	}
	tx, err := h.store.Write(h.ctx, h.lease)
	check(t, err)
	defer tx.Close()
	stager, okStage := tx.(driver.CheckpointWriteTx)
	guarder, okGuard := tx.(driver.CheckpointGuardTx)
	committer, okCommit := tx.(driver.NoopCommitter)
	if !okStage || !okGuard || !okCommit {
		t.Fatalf("%s: transaction lacks checkpoint publication", step)
	}
	states, err := tx.Lock(h.ctx, locks)
	check(t, err)
	if len(states) != len(locks) {
		t.Fatalf("%s: checkpoint fixture lock set was not acquired", step)
	}
	if _, err := tx.Head(h.ctx); err != nil {
		t.Fatalf("%s: head: %s", step, redactText(err.Error()))
	}
	now := time.Now().UTC()
	payloads, err := w.Stage(current, now)
	check(t, err)
	if len(payloads) == 0 {
		t.Fatalf("%s: checkpoint fixture %q staged no change", step, w.Label)
	}
	for key := range payloads {
		if !updates[key] {
			t.Fatalf("%s: checkpoint fixture %q writes %s without an update lock", step, w.Label, key)
		}
	}
	published := map[string]driver.Checkpoint{}
	var keys, guards []object
	for _, key := range sortedKeys(current) {
		cp := current[key]
		payload, write := payloads[key]
		if !write {
			check(t, guarder.ExpectCheckpoint(h.ctx, key, cp.Generation))
			guards = append(guards, object{"key": key, "generation": cp.Generation})
			continue
		}
		check(t, stager.StageCheckpoint(h.ctx, key, cp.Generation, payload))
		published[key] = driver.Checkpoint{Generation: cp.Generation + 1, Payload: append([]byte(nil), payload...)}
		keys = append(keys, object{"key": key, "generation_before": cp.Generation, "generation_after": cp.Generation + 1, "payload_sha256": sha256Hex(payload), "payload_bytes": len(payload)})
	}
	lockKeys := make([]driver.LockKey, 0, len(locks))
	for _, request := range locks {
		lockKeys = append(lockKeys, request.Key)
	}
	if _, err := committer.CommitNoop(h.ctx, driver.ChangesetHeader{
		Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: now,
		Principal: fixturePrincipal(), LockKeys: lockKeys,
	}); err != nil {
		t.Fatalf("%s: checkpoint fixture %q commit: %s", step, w.Label, redactText(err.Error()))
	}
	h.rec.fixture(t, h.cell, step, "protected checkpoint-plane write (LoadCheckpoint, read-fact locks, Head, StageCheckpoint, CommitNoop): "+w.Label, object{
		"principal": principalKey(fixturePrincipal()), "locks": describeLocks(locks), "keys": keys, "guards": guards,
	})
	return published
}

// loadCheckpoint is labelled readback of one checkpoint-plane key.
func (h *host) loadCheckpoint(t testing.TB, step, key string) driver.Checkpoint {
	t.Helper()
	store, ok := h.store.(driver.CheckpointStore)
	if !ok {
		t.Fatalf("%s: store lacks checkpoints", step)
	}
	cp, err := store.LoadCheckpoint(h.ctx, key)
	check(t, err)
	h.rec.readback(t, h.cell, step, "checkpoint-plane LoadCheckpoint", object{
		"key": key, "generation": cp.Generation, "payload": string(cp.Payload), "payload_sha256": sha256Hex(cp.Payload),
	})
	return cp
}

// rolledBackProbe opens a WriteTx that locks the key families of the
// protected attestation writer for one gate node (its record, a tally read
// fact in update mode and an instance read fact in share mode, the
// graph/blocking and bead sentinels, and its ready sort row), takes Head,
// stages a record image, sentinel and read-fact bumps and a checkpoint, and
// rolls back. Callers assert that nothing was published.
func (h *host) rolledBackProbe(t testing.TB, step, id string) {
	t.Helper()
	gate := nodeRef(id)
	tally := "gate/tally/" + frame(id, "0", "1")
	instance := "gate/instance/" + frame(id, "0")
	beadSentinel, err := driver.NewBeadSentinel(id)
	check(t, err)
	sortKey, err := pipeline.ReadySortKeyRowKey(id)
	check(t, err)
	locks, err := mergeLocks(
		driver.LockRequest{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &gate}, Mode: driver.LockUpdate},
		factLock(t, tally, driver.LockUpdate),
		factLock(t, instance, driver.LockShare),
		driver.LockRequest{Key: driver.GraphBlockingSentinelLock, Mode: driver.LockUpdate},
		driver.LockRequest{Key: driver.LockKey{Kind: driver.LockSentinel, Sentinel: beadSentinel}, Mode: driver.LockUpdate},
		driver.LockRequest{Key: driver.LockKey{Kind: driver.LockDerived, Derived: &driver.DerivedRowKey{Table: driver.DerivedSortKey, Key: sortKey}}, Mode: driver.LockUpdate},
	)
	check(t, err)
	tx, err := h.store.Write(h.ctx, h.lease)
	check(t, err)
	defer tx.Close()
	states, err := tx.Lock(h.ctx, locks)
	check(t, err)
	if len(states) != len(locks) {
		t.Fatalf("%s: probe lock set was not acquired", step)
	}
	head, err := tx.Head(h.ctx)
	check(t, err)
	records, err := tx.Get(h.ctx, []model.Ref{gate})
	check(t, err)
	if len(records) != 1 {
		t.Fatalf("%s: gate node %s not found under its lock", step, id)
	}
	var body map[string]any
	dec := json.NewDecoder(bytes.NewReader(records[0].Body))
	dec.UseNumber()
	check(t, dec.Decode(&body))
	fields, _ := body["fields"].(map[string]any)
	if fields == nil {
		t.Fatalf("%s: gate node %s has no fields", step, id)
	}
	fields["title"] = "staged then rolled back"
	image, err := json.Marshal(body)
	check(t, err)
	// A certified store refuses an untyped bead Put; the typed graph-source
	// seam stages the image with its complete parent and link declaration.
	check(t, pipeline.PutSourceRecord(h.ctx, tx, driver.Record{Ref: gate, Kind: records[0].Kind, Body: image}))
	check(t, tx.BumpSentinels(h.ctx, []driver.Sentinel{driver.SentinelGraphBlocking, beadSentinel}))
	check(t, tx.BumpReadFacts(h.ctx, []driver.ReadFact{driver.ReadFact(tally)}))
	stager, ok := tx.(driver.CheckpointWriteTx)
	if !ok {
		t.Fatalf("%s: transaction lacks checkpoint staging", step)
	}
	check(t, stager.StageCheckpoint(h.ctx, tally, 0, []byte(`{"kind":"v1attest.harness.rollback"}`)))
	check(t, tx.Rollback(h.ctx))
	headValue, _ := head.Uint64()
	h.rec.readback(t, h.cell, step, "rolled-back WriteTx over the writer's key families", object{
		"locks": describeLocks(locks), "states": len(states), "head_under_lock": headValue,
		"staged":  []string{"typed graph-source put of a record image (pipeline.PutSourceRecord)", "bump graph/blocking and bead sentinels", "bump tally read fact", "stage tally checkpoint"},
		"outcome": "rolled back",
	})
}

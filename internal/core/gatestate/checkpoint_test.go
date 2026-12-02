package gatestate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

func TestKeysAreNamespacedAndDistinct(t *testing.T) {
	gate := model.RefByID("0000000002", model.Natural64(0))
	subject := model.RefByID("0000000002", model.Natural64(0))
	instanceKey, err := InstanceKey(gate)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := SubjectKey(subject)
	if err != nil {
		t.Fatal(err)
	}
	if instanceKey == subjectKey || !ProtectedNamespace(instanceKey) || !ProtectedNamespace(subjectKey) || !strings.HasPrefix(instanceKey, "gate/instance/") {
		t.Fatalf("keys %q %q", instanceKey, subjectKey)
	}
	if _, err := InstanceKey(model.RefByKey("g")); err == nil {
		t.Fatal("key ref admitted")
	}
	if _, err := SubjectKey(model.RefByID("0000000001", model.Natural64(1))); err == nil {
		t.Fatal("branch ref admitted")
	}
	if _, err := FactLock("principal/x", driver.LockShare); err == nil {
		t.Fatal("foreign namespace lock admitted")
	}
	if Frame("ab", "c") == Frame("a", "bc") {
		t.Fatal("framing collided")
	}
}

func TestMergeLocksPrefersUpdateAndSorts(t *testing.T) {
	a, _ := FactLock("gate/b", driver.LockShare)
	b, _ := FactLock("gate/a", driver.LockShare)
	c, _ := FactLock("gate/b", driver.LockUpdate)
	ref := model.RefByID("0000000001", model.Natural64(0))
	record := driver.LockRequest{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockShare}
	merged, err := MergeLocks([]driver.LockRequest{a, b}, []driver.LockRequest{c, record})
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 3 || merged[0].Key.Kind != driver.LockRecord || merged[1].Key.Fact != "gate/a" || merged[2].Key.Fact != "gate/b" || merged[2].Mode != driver.LockUpdate {
		t.Fatalf("merged %#v", merged)
	}
}

func TestPayloadCodecsAreStrict(t *testing.T) {
	payload, err := EncodeInstance(sealedInstance())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeInstance(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSubjectIndex(payload); err == nil {
		t.Fatal("instance payload decoded as a subject index")
	}
	if _, err := DecodeInstance([]byte(strings.Replace(string(payload), `"kind"`, `"extra":1,"kind"`, 1))); err == nil {
		t.Fatal("unknown payload member admitted")
	}
	index := SubjectIndex{Subject: sealedInstance().Subject, Bindings: []Binding{{Action: "b", Gate: sealedInstance().Gate, Epoch: 1}, {Action: "a", Gate: sealedInstance().Gate, Epoch: 1}}}
	if _, err := EncodeSubjectIndex(index); err == nil {
		t.Fatal("unsorted subject index admitted")
	}
}

func openMemory(t *testing.T) (*memory.Store, driver.ActiveLease) {
	t.Helper()
	store := memory.New()
	lease, err := store.Lease(context.Background(), "gatestate-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	return store, lease
}

func stageInTx(t *testing.T, store *memory.Store, lease driver.ActiveLease, instances []Instance) error {
	t.Helper()
	return stageInTxWith(t, store, lease, store, instances)
}

// stageInTxWith runs StageCreation in one write transaction after Lock and
// Head, passing checkpoints as its capability argument, and commits.
func stageInTxWith(t *testing.T, store *memory.Store, lease driver.ActiveLease, checkpoints driver.CheckpointStore, instances []Instance) error {
	t.Helper()
	ctx := context.Background()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	gates := make([]model.Ref, 0, len(instances))
	for _, instance := range instances {
		gates = append(gates, instance.Gate)
	}
	locks, err := CreationLockRequests(instances[0].Subject, gates)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	if _, err := tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := StageCreation(ctx, tx, checkpoints, instances); err != nil {
		return err
	}
	keys := make([]driver.LockKey, 0, len(locks))
	for _, lock := range locks {
		keys = append(keys, lock.Key)
	}
	_, err = tx.(driver.NoopCommitter).CommitNoop(ctx, driver.ChangesetHeader{
		Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: time.Now().UTC(),
		Principal: model.PrincipalRef{Kind: "system", ID: "gatestate-test"}, LockKeys: keys,
	})
	return err
}

func TestStageCreationPublishesOnceAndReadsBack(t *testing.T) {
	store, lease := openMemory(t)
	ctx := context.Background()
	reader, err := NewReader(store)
	if err != nil {
		t.Fatal(err)
	}
	instance := sealedInstance()
	if _, observed, found, err := reader.Instance(ctx, instance.Gate); err != nil || found || observed.Generation != 0 {
		t.Fatalf("absent instance: %v %v %v", observed, found, err)
	}
	if err := stageInTx(t, store, lease, []Instance{instance}); err != nil {
		t.Fatal(err)
	}
	got, observed, found, err := reader.Instance(ctx, instance.Gate)
	if err != nil || !found || observed.Generation != 1 || got.WorkloadCommitment != instance.WorkloadCommitment {
		t.Fatalf("instance readback: %#v %v %v %v", got, observed, found, err)
	}
	byAction, observations, found, err := reader.InstanceForSubject(ctx, instance.Subject, "deploy")
	if err != nil || !found || byAction.Gate != instance.Gate || len(observations) != 2 {
		t.Fatalf("subject readback: %#v %v %v %v", byAction, observations, found, err)
	}
	if _, _, found, err := reader.InstanceForSubject(ctx, instance.Subject, "other"); err != nil || found {
		t.Fatalf("unknown action resolved: %v %v", found, err)
	}
	if err := stageInTx(t, store, lease, []Instance{instance}); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("second creation = %v", err)
	}
	again, _, _, _ := reader.Instance(ctx, instance.Gate)
	if again.CreationRevision != instance.CreationRevision {
		t.Fatal("sealed instance changed")
	}
}

// unreadCheckpoints is a checkpoint capability that refuses every read.
type unreadCheckpoints struct {
	driver.CheckpointStore
	loads int
}

func (u *unreadCheckpoints) LoadCheckpoint(context.Context, string) (driver.Checkpoint, error) {
	u.loads++
	return driver.Checkpoint{}, errors.New("store read inside the write transaction")
}

// StageCreation runs after Head inside the write transaction. A store read
// there asks the connection pool for another connection while the writer
// holds the store-wide write lock, so it must never read: the
// generation-zero expectation of each stage is enforced at Commit.
func TestStageCreationNeverReadsTheStore(t *testing.T) {
	store, lease := openMemory(t)
	ctx := context.Background()
	unread := &unreadCheckpoints{CheckpointStore: store}
	instance := sealedInstance()
	if err := stageInTxWith(t, store, lease, unread, []Instance{instance}); err != nil {
		t.Fatalf("creation without a store read: %v", err)
	}
	// A repeated creation of the same keys is refused by the driver at
	// Commit, still without a store read, and publishes nothing.
	if err := stageInTxWith(t, store, lease, unread, []Instance{instance}); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("repeated creation = %v, want a commit-time checkpoint conflict", err)
	}
	if unread.loads != 0 {
		t.Fatalf("StageCreation read the store %d times", unread.loads)
	}
	reader, err := NewReader(store)
	if err != nil {
		t.Fatal(err)
	}
	got, observed, found, err := reader.Instance(ctx, instance.Gate)
	if err != nil || !found || observed.Generation != 1 || got.WorkloadCommitment != instance.WorkloadCommitment {
		t.Fatalf("sealed instance after the refused repeat: %#v %v %v %v", got, observed, found, err)
	}
	index, indexObserved, found, err := reader.Subject(ctx, instance.Subject)
	if err != nil || !found || indexObserved.Generation != 1 || len(index.Bindings) != 1 {
		t.Fatalf("subject index after the refused repeat: %#v %v %v %v", index, indexObserved, found, err)
	}
}

func TestRecheckFencesObservedGeneration(t *testing.T) {
	store, lease := openMemory(t)
	ctx := context.Background()
	reader, _ := NewReader(store)
	instance := sealedInstance()
	_, absent, _, err := reader.Instance(ctx, instance.Gate)
	if err != nil {
		t.Fatal(err)
	}
	if err := stageInTx(t, store, lease, []Instance{instance}); err != nil {
		t.Fatal(err)
	}
	lock, _ := FactLock(absent.Key, driver.LockShare)
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	if _, err := tx.Lock(ctx, []driver.LockRequest{lock}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := Recheck(ctx, tx, absent); err == nil {
		meta, _ := store.Meta(ctx)
		_, err = tx.(driver.NoopCommitter).CommitNoop(ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: time.Now().UTC(), Principal: model.PrincipalRef{Kind: "system", ID: "gatestate-test"}, LockKeys: []driver.LockKey{lock.Key}})
		if !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("stale absence observation committed: %v", err)
		}
	} else if !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("recheck error = %v", err)
	}
	if err := Recheck(ctx, tx, Observation{Key: "principal/x", Generation: 0}); err == nil {
		t.Fatal("foreign observation admitted")
	}
}

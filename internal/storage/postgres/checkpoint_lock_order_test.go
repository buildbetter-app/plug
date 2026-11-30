package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// These tests synchronize two real sessions at the record-lock / checkpoint
// inventory boundary. A BEFORE row trigger parks one statement behind a session
// advisory lock owned by the test. The trigger fires before the row is locked or
// stored, so the parked statement holds only the locks it took earlier.
const (
	lockOrderRecordGate     = 440021
	lockOrderCheckpointGate = 440022
	lockOrderMethod         = "checkpoint.lock_order"
	lockOrderRequestHash    = "lock-order-request"
	lockOrderPrincipal      = "system:postgres-test"
	lockOrderDeadlock       = "40P01"
)

func lockOrderGate(t *testing.T, ctx context.Context, s *Store, table, events string, id int) func() {
	t.Helper()
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`CREATE FUNCTION plug_postgres.lock_order_gate_%[1]d() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_advisory_xact_lock(%[1]d); RETURN NEW; END$$; CREATE TRIGGER lock_order_gate_%[1]d BEFORE %[2]s ON plug_postgres.%[3]s FOR EACH ROW EXECUTE FUNCTION plug_postgres.lock_order_gate_%[1]d()`, id, events, table)); err != nil {
		t.Fatal(err)
	}
	gate, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = gate.ExecContext(ctx, fmt.Sprintf(`SELECT pg_advisory_lock(%d)`, id)); err != nil {
		_ = gate.Close()
		t.Fatal(err)
	}
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if _, err := gate.ExecContext(cleanup, fmt.Sprintf(`SELECT pg_advisory_unlock(%d)`, id)); err != nil {
			t.Error(err)
		}
		_ = gate.Close()
	}
	t.Cleanup(release)
	return release
}

func lockOrderGateWaiting(id int) string {
	return fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND classid=0 AND objid=%d AND NOT granted)`, id)
}

// A checkpoint key lock is the only other advisory lock these tests wait on.
func lockOrderKeyWaiting(gate int) string {
	return fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND NOT granted AND NOT (classid=0 AND objid=%d))`, gate)
}

func lockOrderTableWaiting(mode string) string {
	return fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='relation' AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND relation='plug_postgres.checkpoints'::regclass AND mode='%s' AND NOT granted)`, mode)
}

func waitLockOrder(t *testing.T, ctx context.Context, s *Store, what, query string) {
	t.Helper()
	for {
		var ok bool
		if err := s.db.QueryRowContext(ctx, query).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if ok {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("never observed %s: %v", what, ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
}

type lockOrderResult struct {
	entry      model.Changeset
	checkpoint driver.Checkpoint
	err        error
}

func (r lockOrderResult) state() string { return sqlState(r.err) }

func commitLockOrder(ctx context.Context, tx driver.WriteTx, h driver.ChangesetHeader) <-chan lockOrderResult {
	done := make(chan lockOrderResult, 1)
	go func() {
		entry, err := tx.Commit(ctx, h)
		done <- lockOrderResult{entry: entry, err: err}
	}()
	return done
}

func saveLockOrder(ctx context.Context, s *Store, l driver.ActiveLease, key string, payload []byte, ref driver.Ref, revision model.Revision, incarnation string) <-chan lockOrderResult {
	done := make(chan lockOrderResult, 1)
	go func() {
		cp, err := s.SaveCheckpointIfRecord(ctx, l, key, 0, payload, ref, revision, incarnation)
		done <- lockOrderResult{checkpoint: cp, err: err}
	}()
	return done
}

// A session that has not finished is a failure only if the test needs it done.
func awaitLockOrder(t *testing.T, ctx context.Context, name string, done <-chan lockOrderResult) lockOrderResult {
	t.Helper()
	select {
	case r := <-done:
		t.Logf("%s: sqlstate=%q err=%v", name, r.state(), r.err)
		return r
	case <-ctx.Done():
		t.Fatalf("%s never finished: %v", name, ctx.Err())
	}
	return lockOrderResult{}
}

func requireNoLockOrderDeadlock(t *testing.T, graph, save lockOrderResult) {
	t.Helper()
	if graph.state() == lockOrderDeadlock || save.state() == lockOrderDeadlock {
		t.Fatalf("PostgreSQL deadlock: graph commit sqlstate=%q err=%v; record-guarded save sqlstate=%q err=%v", graph.state(), graph.err, save.state(), save.err)
	}
}

func requireNotFinished(t *testing.T, name string, done <-chan lockOrderResult) {
	t.Helper()
	select {
	case r := <-done:
		t.Fatalf("%s finished while it must still wait: sqlstate=%q err=%v", name, r.state(), r.err)
	default:
	}
}

// stageLockOrderCommit locks and stages a graph update that proves the complete
// checkpoint inventory equals inventory. Head is held on return.
func stageLockOrderCommit(t *testing.T, ctx context.Context, s *Store, l driver.ActiveLease, ref driver.Ref, from model.Revision, body, idempotencyKey string, inventory map[string]uint64) (driver.WriteTx, driver.ChangesetHeader) {
	t.Helper()
	tx, h := beginTest(t, s, l, testLock(ref))
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "test", Body: []byte(body)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.(driver.CheckpointInventoryGuardTx).ExpectCheckpointInventory(ctx, inventory); err != nil {
		t.Fatal(err)
	}
	h.Changes = []model.ChangeRecord{{Ref: ref, Op: model.OpPatch, FromRevision: from}}
	if idempotencyKey != "" {
		h.IdempotencyKey, h.Method, h.RequestHash = idempotencyKey, lockOrderMethod, lockOrderRequestHash
	}
	return tx, h
}

func lockOrderNextRevision(t *testing.T, head model.Revision) model.Revision {
	t.Helper()
	n, err := head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	return model.Natural64(n + 1)
}

// The graph commit holds the checkpoint inventory gate and is about to write a
// record. The record-guarded save must not hold that record while waiting for
// the gate: that was a PostgreSQL deadlock (40P01) before the canonical order.
func TestRecordGuardedCheckpointSaveDoesNotDeadlockInventoryCommit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sameRecord bool
	}{
		{name: "same_record", sameRecord: true},
		{name: "different_record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			s := openTest(t, freshDSN(t))
			l := testLease(t, s)
			graphRef := testRef("pl-lock-order-graph")
			graphSeed := seedTest(t, s, l, graphRef.ID, `{"value":1}`)
			guardRef, guardRevision := graphRef, graphSeed.Revision
			if !tc.sameRecord {
				guardRef = testRef("pl-lock-order-guard")
				guardRevision = seedTest(t, s, l, guardRef.ID, `{"value":1}`).Revision
			}
			meta, err := s.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			want := lockOrderNextRevision(t, meta.Head)
			const key = "lock-order-guarded"
			payload := []byte("guarded payload")

			// Session G: complete-inventory graph commit, parked at its record write
			// after taking the inventory gate and before locking the record row.
			releaseRecords := lockOrderGate(t, ctx, s, "records", "INSERT OR UPDATE", lockOrderRecordGate)
			tx, h := stageLockOrderCommit(t, ctx, s, l, graphRef, graphSeed.Revision, `{"value":2}`, "lock-order-graph", map[string]uint64{})
			graph := commitLockOrder(ctx, tx, h)
			waitLockOrder(t, ctx, s, "graph commit parked at its record write", lockOrderGateWaiting(lockOrderRecordGate))

			// Session C: record-guarded save of another key. It must wait for the
			// checkpoints gate; before the fix it had already locked its record.
			save := saveLockOrder(ctx, s, l, key, payload, guardRef, guardRevision, meta.Incarnation)
			waitLockOrder(t, ctx, s, "record-guarded save waiting for the checkpoints gate", lockOrderTableWaiting("RowExclusiveLock"))
			requireNotFinished(t, "graph commit", graph)
			requireNotFinished(t, "record-guarded save", save)

			releaseRecords()
			graphResult := awaitLockOrder(t, ctx, "graph commit", graph)
			saveResult := awaitLockOrder(t, ctx, "record-guarded save", save)
			requireNoLockOrderDeadlock(t, graphResult, saveResult)

			if graphResult.err != nil || graphResult.entry.Revision.String() != want.String() {
				t.Fatalf("graph commit=%+v err=%v want revision %s", graphResult.entry, graphResult.err, want)
			}
			loaded, err := s.LoadCheckpoint(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			if tc.sameRecord {
				// The save evaluates its record guard only after the graph commit is
				// visible, so the changed record refuses it and publishes nothing.
				if !errors.Is(saveResult.err, driver.ErrConflict) || loaded.Generation != 0 {
					t.Fatalf("record-guarded save on the committed record: result=%+v loaded=%+v", saveResult, loaded)
				}
			} else if saveResult.err != nil || saveResult.checkpoint.Generation != 1 || string(saveResult.checkpoint.Payload) != string(payload) || loaded.Generation != 1 || string(loaded.Payload) != string(payload) {
				t.Fatalf("record-guarded save on an unrelated record: result=%+v loaded=%+v", saveResult, loaded)
			}
			records, err := testRead(t, s, nil).Get(ctx, []driver.Ref{graphRef})
			if err != nil || len(records) != 1 || string(records[0].Body) != `{"value":2}` || records[0].Revision.String() != want.String() {
				t.Fatalf("graph record readback=%+v err=%v", records, err)
			}

			// An exact retry returns the stored result without fencing the inventory
			// again, although the checkpoint inventory may have changed since.
			replayTx, replayHeader := stageLockOrderCommit(t, ctx, s, l, graphRef, graphSeed.Revision, `{"value":2}`, "lock-order-graph", map[string]uint64{})
			replayed, err := replayTx.Commit(ctx, replayHeader)
			if err != nil || replayed.Revision.String() != want.String() || replayed.IdempotencyKey != "lock-order-graph" {
				t.Fatalf("replay=%+v err=%v", replayed, err)
			}
			receipt, err := testRead(t, s, nil).IdempotencyByKey(ctx, lockOrderPrincipal, "", lockOrderMethod, "lock-order-graph")
			if err != nil || receipt == nil || receipt.RequestHash != lockOrderRequestHash || receipt.Changeset.Revision.String() != want.String() {
				t.Fatalf("receipt readback=%+v err=%v", receipt, err)
			}
			after, err := s.Meta(ctx)
			if err != nil || after.Head.String() != want.String() {
				t.Fatalf("head after replay=%v err=%v want %s", after.Head, err, want)
			}
			t.Logf("LOCK_ORDER deadlocks=0 graph_sqlstate=%q save_sqlstate=%q save_outcome=%v", graphResult.state(), saveResult.state(), saveResult.err)
		})
	}
}

// A writer that is already inside its first insert of an unlisted namespace
// must be visible to a later complete-inventory fence, and the fence must wait
// for it rather than prove a stale absence.
func TestInventoryFenceSeesRecordGuardedFirstInsert(t *testing.T) {
	for _, tc := range []struct {
		name     string
		keyGuard bool
	}{
		{name: "inventory_only"},
		{name: "inventory_and_key_guard", keyGuard: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			s := openTest(t, freshDSN(t))
			l := testLease(t, s)
			graphRef, guardRef := testRef("pl-lock-order-inventory"), testRef("pl-lock-order-first")
			graphSeed := seedTest(t, s, l, graphRef.ID, `{"value":1}`)
			guardSeed := seedTest(t, s, l, guardRef.ID, `{"value":1}`)
			meta, err := s.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			const key = "lock-order-first-insert"
			payload := []byte("first insert")

			// Session C: first insert of an absent key, parked inside its INSERT
			// holding the key lock, the checkpoints gate and its record guard.
			releaseInsert := lockOrderGate(t, ctx, s, "checkpoints", "INSERT", lockOrderCheckpointGate)
			save := saveLockOrder(ctx, s, l, key, payload, guardRef, guardSeed.Revision, meta.Incarnation)
			waitLockOrder(t, ctx, s, "first insert parked inside its INSERT", lockOrderGateWaiting(lockOrderCheckpointGate))

			// Session G: its complete inventory proves the key absent. It cannot
			// complete that proof while the unseen insert is in flight.
			tx, h := stageLockOrderCommit(t, ctx, s, l, graphRef, graphSeed.Revision, `{"value":2}`, "", map[string]uint64{})
			wait := lockOrderTableWaiting("ShareLock")
			if tc.keyGuard {
				if err := tx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, key, 0); err != nil {
					t.Fatal(err)
				}
				wait = lockOrderKeyWaiting(lockOrderCheckpointGate)
			}
			graph := commitLockOrder(ctx, tx, h)
			waitLockOrder(t, ctx, s, "inventory fence waiting for the in-flight first insert", wait)
			requireNotFinished(t, "inventory commit", graph)
			requireNotFinished(t, "first insert", save)

			releaseInsert()
			saveResult := awaitLockOrder(t, ctx, "first insert", save)
			graphResult := awaitLockOrder(t, ctx, "inventory commit", graph)
			requireNoLockOrderDeadlock(t, graphResult, saveResult)
			if saveResult.err != nil || saveResult.checkpoint.Generation != 1 || string(saveResult.checkpoint.Payload) != string(payload) {
				t.Fatalf("first insert=%+v", saveResult)
			}
			if !errors.Is(graphResult.err, driver.ErrCheckpointConflict) {
				t.Fatalf("stale absence proof committed: entry=%+v err=%v", graphResult.entry, graphResult.err)
			}
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
			after, err := s.Meta(ctx)
			if err != nil || after.Head.String() != meta.Head.String() {
				t.Fatalf("refused commit moved head: %v err=%v want %s", after.Head, err, meta.Head)
			}
			loaded, err := s.LoadCheckpoint(ctx, key)
			if err != nil || loaded.Generation != 1 || string(loaded.Payload) != string(payload) {
				t.Fatalf("checkpoint readback=%+v err=%v", loaded, err)
			}
			records, err := testRead(t, s, nil).Get(ctx, []driver.Ref{graphRef})
			if err != nil || len(records) != 1 || string(records[0].Body) != `{"value":1}` {
				t.Fatalf("refused commit changed the record: %+v err=%v", records, err)
			}

			// The corrected inventory now commits, so the fence refused for exactly
			// the unseen key and nothing else.
			retryTx, retryHeader := stageLockOrderCommit(t, ctx, s, l, graphRef, graphSeed.Revision, `{"value":3}`, "", map[string]uint64{key: 1})
			retried, err := retryTx.Commit(ctx, retryHeader)
			want := lockOrderNextRevision(t, meta.Head)
			if err != nil || retried.Revision.String() != want.String() {
				t.Fatalf("corrected inventory commit=%+v err=%v want revision %s", retried, err, want)
			}
			t.Logf("LOCK_ORDER inventory_fence_conflict=true deadlocks=0 graph_sqlstate=%q save_sqlstate=%q", graphResult.state(), saveResult.state())
		})
	}
}

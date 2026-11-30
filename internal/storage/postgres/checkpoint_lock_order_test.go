package postgres

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// These tests synchronize two real sessions at the record-lock / checkpoint
// gate boundary. Each scenario owns one bounded context. The fixture lease
// outlives that budget because the driver does not renew a lease by itself.
// freshDSN is the shared fixture helper and keeps its own database round trips.
const (
	lockOrderBudget         = 30 * time.Second
	lockOrderCleanup        = 5 * time.Second
	lockOrderLeaseTTL       = 2 * time.Minute
	lockOrderRecordGate     = 440021
	lockOrderCheckpointGate = 440022
	lockOrderMethod         = "checkpoint.lock_order"
	lockOrderRequestHash    = "lock-order-request"
	lockOrderPrincipal      = "system:postgres-test"
	lockOrderDeadlock       = "40P01"
)

// lockOrderContext bounds one scenario. Its manual cancellation is registered
// first, so it runs after every fixture cleanup and a passing scenario tears
// down against a live context. The deadline still fires independently, so a
// scenario that runs out of budget can see its own cleanup fail; gate and pin
// release therefore use their own fresh bounded context.
func lockOrderContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), lockOrderBudget)
	t.Cleanup(cancel)
	return ctx
}

type lockOrderFixture struct {
	t *testing.T
	s *Store
	l driver.ActiveLease
}

func newLockOrderFixture(t *testing.T, ctx context.Context) *lockOrderFixture {
	t.Helper()
	s, err := Open(ctx, driver.Config{DSN: freshDSN(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	l, err := s.Lease(ctx, "lock-order", lockOrderLeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), lockOrderCleanup)
		defer done()
		if err := l.Release(cleanup); err != nil {
			t.Error(err)
		}
	})
	return &lockOrderFixture{t: t, s: s, l: l}
}

func (fx *lockOrderFixture) meta(ctx context.Context) driver.Meta {
	fx.t.Helper()
	meta, err := fx.s.Meta(ctx)
	if err != nil {
		fx.t.Fatal(err)
	}
	return meta
}

func (fx *lockOrderFixture) seed(ctx context.Context, id, body string) model.Changeset {
	fx.t.Helper()
	entry, err := conformance.Seed(ctx, fx.s, fx.l, driver.ChangesetHeader{}, []conformance.FixtureChange{{Ref: testRef(id), Kind: "test", Op: model.OpPatch, Body: []byte(body)}})
	if err != nil {
		fx.t.Fatal(err)
	}
	return entry
}

// begin locks ref and takes Head, like beginTest, with every call bound to ctx.
func (fx *lockOrderFixture) begin(ctx context.Context, ref driver.Ref) (driver.WriteTx, driver.ChangesetHeader) {
	fx.t.Helper()
	key := testLock(ref)
	tx, err := fx.s.Write(ctx, fx.l)
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.t.Cleanup(func() {
		if err := tx.Close(); err != nil {
			fx.t.Error(err)
		}
	})
	if _, err = tx.Lock(ctx, []driver.LockRequest{{Key: key, Mode: driver.LockUpdate}}); err != nil {
		fx.t.Fatal(err)
	}
	if _, err = tx.Head(ctx); err != nil {
		fx.t.Fatal(err)
	}
	return tx, driver.ChangesetHeader{Incarnation: fx.meta(ctx).Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "postgres-test"}, LockKeys: []driver.LockKey{key}}
}

// stageCommit stages an update of ref. A non-nil inventory also proves the
// complete checkpoint inventory equals it. Head is held on return.
func (fx *lockOrderFixture) stageCommit(ctx context.Context, ref driver.Ref, from model.Revision, body, idempotencyKey string, inventory map[string]uint64) (driver.WriteTx, driver.ChangesetHeader) {
	fx.t.Helper()
	tx, h := fx.begin(ctx, ref)
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "test", Body: []byte(body)}); err != nil {
		fx.t.Fatal(err)
	}
	if inventory != nil {
		if err := tx.(driver.CheckpointInventoryGuardTx).ExpectCheckpointInventory(ctx, inventory); err != nil {
			fx.t.Fatal(err)
		}
	}
	h.Changes = []model.ChangeRecord{{Ref: ref, Op: model.OpPatch, FromRevision: from}}
	if idempotencyKey != "" {
		h.IdempotencyKey, h.Method, h.RequestHash = idempotencyKey, lockOrderMethod, lockOrderRequestHash
	}
	return tx, h
}

// stageBuild stages a property build with no explicit inventory guard. It is
// complete and empty: no sources, providers or declarations.
func (fx *lockOrderFixture) stageBuild(ctx context.Context, ref driver.Ref, from model.Revision, body string) (driver.WriteTx, driver.ChangesetHeader) {
	fx.t.Helper()
	tx, h := fx.stageCommit(ctx, ref, from, body, "", nil)
	meta := fx.meta(ctx)
	build := driver.EdgePropertyBuild{
		PublicationDigest: strings.Repeat("c", 64),
		Base:              driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head},
		OntologyDigest:    strings.Repeat("a", 64),
	}
	if err := tx.(driver.EdgePropertyIndexWriter).StageEdgePropertyIndex(ctx, build); err != nil {
		fx.t.Fatal(err)
	}
	return tx, h
}

func (fx *lockOrderFixture) reader(ctx context.Context) driver.Reader {
	fx.t.Helper()
	r, err := fx.s.Read(ctx, driver.View{Incarnation: fx.meta(ctx).Incarnation})
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.t.Cleanup(func() {
		if err := r.Close(); err != nil {
			fx.t.Error(err)
		}
	})
	return r
}

func (fx *lockOrderFixture) record(ctx context.Context, ref driver.Ref) driver.Record {
	fx.t.Helper()
	records, err := fx.reader(ctx).Get(ctx, []driver.Ref{ref})
	if err != nil || len(records) != 1 {
		fx.t.Fatalf("record %s readback=%v err=%v", ref.ID, records, err)
	}
	return records[0]
}

// lockOrderGate parks the first matching row insert behind a session advisory
// lock the test owns. The trigger is BEFORE INSERT only. For INSERT ... ON
// CONFLICT DO UPDATE, PostgreSQL runs BEFORE INSERT row triggers before it
// checks for a conflict and before it locks the existing row, so a parked
// upsert holds only its table locks. A BEFORE UPDATE trigger would run later,
// after that row lock, and would park the statement at the wrong boundary.
func lockOrderGate(t *testing.T, ctx context.Context, s *Store, table string, id int) func() {
	t.Helper()
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`CREATE FUNCTION plug_postgres.lock_order_gate_%[1]d() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_advisory_xact_lock(%[1]d); RETURN NEW; END$$; CREATE TRIGGER lock_order_gate_%[1]d BEFORE INSERT ON plug_postgres.%[2]s FOR EACH ROW EXECUTE FUNCTION plug_postgres.lock_order_gate_%[1]d()`, id, table)); err != nil {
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
	// Release runs under its own bounded context, so it is not tied to a
	// scenario deadline. It is resolved only once the lock state is known: a
	// successful unlock, or a session discarded after a failed one.
	released := false
	release := func() {
		if released {
			return
		}
		cleanup, done := context.WithTimeout(context.Background(), lockOrderCleanup)
		defer done()
		var unlocked bool
		if err := gate.QueryRowContext(cleanup, fmt.Sprintf(`SELECT pg_advisory_unlock(%d)`, id)).Scan(&unlocked); err != nil {
			t.Error(err)
			discardLockOrderConn(gate)
		} else {
			if !unlocked {
				t.Errorf("gate %d was not held by the test session", id)
			}
			_ = gate.Close()
		}
		released = true
	}
	t.Cleanup(release)
	return release
}

// discardLockOrderConn ends a session whose lock state is uncertain, instead of
// returning it to the pool. Ending the backend releases its session locks.
func discardLockOrderConn(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return sqldriver.ErrBadConn })
	_ = conn.Close()
}

// holdLockOrderRecord pins ref's record row FOR UPDATE in a session the test
// owns, so a writer or a record guard queues behind it deterministically.
func holdLockOrderRecord(t *testing.T, ctx context.Context, s *Store, ref driver.Ref) func() {
	t.Helper()
	id, err := recordKey(ref)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Rollback under a fresh bounded context. It is resolved only once the
	// outcome is known: a successful rollback, or a session discarded after a
	// failed one, because its transaction state is then uncertain.
	released := false
	rollback := func() {
		if released {
			return
		}
		cleanup, done := context.WithTimeout(context.Background(), lockOrderCleanup)
		defer done()
		if _, err := pin.ExecContext(cleanup, `ROLLBACK`); err != nil {
			t.Error(err)
			discardLockOrderConn(pin)
		} else {
			_ = pin.Close()
		}
		released = true
	}
	t.Cleanup(rollback)
	if _, err = pin.ExecContext(ctx, `BEGIN`); err != nil {
		rollback()
		t.Fatal(err)
	}
	var found int
	if err = pin.QueryRowContext(ctx, `SELECT 1 FROM plug_postgres.records WHERE key=$1 FOR UPDATE`, []byte(id)).Scan(&found); err != nil {
		rollback()
		t.Fatal(err)
	}
	return rollback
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

// A writer that queues behind a pinned row waits on that row's transaction id.
const lockOrderRowWaiting = `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='transactionid' AND NOT granted)`

// waitLockOrder polls until query is true. Every pending session must still be
// running; one that finishes early fails at once with its real outcome instead
// of leaving the poll to time out.
func waitLockOrder(t *testing.T, ctx context.Context, s *Store, what, query string, pending ...<-chan lockOrderResult) {
	t.Helper()
	for {
		for _, done := range pending {
			select {
			case r := <-done:
				t.Fatalf("a session finished before %s: sqlstate=%q err=%v", what, r.state(), r.err)
			default:
			}
		}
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
			ctx := lockOrderContext(t)
			fx := newLockOrderFixture(t, ctx)
			graphRef := testRef("pl-lock-order-graph")
			graphSeed := fx.seed(ctx, graphRef.ID, `{"value":1}`)
			guardRef, guardRevision := graphRef, graphSeed.Revision
			if !tc.sameRecord {
				guardRef = testRef("pl-lock-order-guard")
				guardRevision = fx.seed(ctx, guardRef.ID, `{"value":1}`).Revision
			}
			meta := fx.meta(ctx)
			want := lockOrderNextRevision(t, meta.Head)
			const key = "lock-order-guarded"
			payload := []byte("guarded payload")

			// Session G: complete-inventory graph commit, parked at its record write
			// after taking the inventory gate and before locking the record row.
			releaseRecords := lockOrderGate(t, ctx, fx.s, "records", lockOrderRecordGate)
			tx, h := fx.stageCommit(ctx, graphRef, graphSeed.Revision, `{"value":2}`, "lock-order-graph", map[string]uint64{})
			graph := commitLockOrder(ctx, tx, h)
			waitLockOrder(t, ctx, fx.s, "graph commit parked at its record write", lockOrderGateWaiting(lockOrderRecordGate), graph)

			// Session C: record-guarded save of another key. It must wait for the
			// checkpoints gate; before the fix it had already locked its record.
			save := saveLockOrder(ctx, fx.s, fx.l, key, payload, guardRef, guardRevision, meta.Incarnation)
			waitLockOrder(t, ctx, fx.s, "record-guarded save waiting for the checkpoints gate", lockOrderTableWaiting("RowExclusiveLock"), graph, save)
			requireNotFinished(t, "graph commit", graph)
			requireNotFinished(t, "record-guarded save", save)

			releaseRecords()
			graphResult := awaitLockOrder(t, ctx, "graph commit", graph)
			saveResult := awaitLockOrder(t, ctx, "record-guarded save", save)
			requireNoLockOrderDeadlock(t, graphResult, saveResult)

			if graphResult.err != nil || graphResult.entry.Revision.String() != want.String() {
				t.Fatalf("graph commit=%+v err=%v want revision %s", graphResult.entry, graphResult.err, want)
			}
			loaded, err := fx.s.LoadCheckpoint(ctx, key)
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
			if got := fx.record(ctx, graphRef); string(got.Body) != `{"value":2}` || got.Revision.String() != want.String() {
				t.Fatalf("graph record readback=%+v", got)
			}

			// An exact retry returns the stored result without fencing the inventory
			// again, although the checkpoint inventory may have changed since.
			replayTx, replayHeader := fx.stageCommit(ctx, graphRef, graphSeed.Revision, `{"value":2}`, "lock-order-graph", map[string]uint64{})
			replayed, err := replayTx.Commit(ctx, replayHeader)
			if err != nil || replayed.Revision.String() != want.String() || replayed.IdempotencyKey != "lock-order-graph" {
				t.Fatalf("replay=%+v err=%v", replayed, err)
			}
			receipt, err := fx.reader(ctx).IdempotencyByKey(ctx, lockOrderPrincipal, "", lockOrderMethod, "lock-order-graph")
			if err != nil || receipt == nil || receipt.RequestHash != lockOrderRequestHash || receipt.Changeset.Revision.String() != want.String() {
				t.Fatalf("receipt readback=%+v err=%v", receipt, err)
			}
			if after := fx.meta(ctx); after.Head.String() != want.String() {
				t.Fatalf("head after replay=%v want %s", after.Head, want)
			}
			t.Logf("LOCK_ORDER deadlocks=0 graph_sqlstate=%q save_sqlstate=%q save_outcome=%v", graphResult.state(), saveResult.state(), saveResult.err)
		})
	}
}

// A property build proves the complete provider inventory in PublishProperties,
// after the record write. Its SHARE gate must already be held before that
// write, or it would wait for the gate while holding a record row that a
// record-guarded save needs, with no explicit inventory guard to hide it.
func TestPropertyBuildCommitDoesNotDeadlockRecordGuardedCheckpointSave(t *testing.T) {
	ctx := lockOrderContext(t)
	fx := newLockOrderFixture(t, ctx)
	ref := testRef("pl-lock-order-build")
	seeded := fx.seed(ctx, ref.ID, `{"value":1}`)
	meta := fx.meta(ctx)
	want := lockOrderNextRevision(t, meta.Head)
	const key = "lock-order-build-guarded"

	// The pinned row parks the build commit at its record write. The commit has
	// already passed its checkpoint gate; the save queues behind it second.
	releaseRow := holdLockOrderRecord(t, ctx, fx.s, ref)
	tx, h := fx.stageBuild(ctx, ref, seeded.Revision, `{"value":2}`)
	graph := commitLockOrder(ctx, tx, h)
	waitLockOrder(t, ctx, fx.s, "build commit waiting on the pinned record row", lockOrderRowWaiting, graph)
	save := saveLockOrder(ctx, fx.s, fx.l, key, []byte("guarded payload"), ref, seeded.Revision, meta.Incarnation)
	waitLockOrder(t, ctx, fx.s, "record-guarded save waiting for the checkpoints gate", lockOrderTableWaiting("RowExclusiveLock"), graph, save)
	requireNotFinished(t, "build commit", graph)
	requireNotFinished(t, "record-guarded save", save)

	releaseRow()
	graphResult := awaitLockOrder(t, ctx, "build commit", graph)
	saveResult := awaitLockOrder(t, ctx, "record-guarded save", save)
	requireNoLockOrderDeadlock(t, graphResult, saveResult)

	if graphResult.err != nil || graphResult.entry.Revision.String() != want.String() {
		t.Fatalf("build commit=%+v err=%v want revision %s", graphResult.entry, graphResult.err, want)
	}
	loaded, err := fx.s.LoadCheckpoint(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(saveResult.err, driver.ErrConflict) || loaded.Generation != 0 {
		t.Fatalf("record-guarded save on the rebuilt record: result=%+v loaded=%+v", saveResult, loaded)
	}
	var epochs int
	if err := fx.s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM plug_postgres.edge_property_epochs`).Scan(&epochs); err != nil || epochs != 1 {
		t.Fatalf("published property epochs=%d err=%v", epochs, err)
	}
	if got := fx.record(ctx, ref); string(got.Body) != `{"value":2}` || got.Revision.String() != want.String() {
		t.Fatalf("build record readback=%+v", got)
	}
	t.Logf("LOCK_ORDER property_build=true deadlocks=0 build_sqlstate=%q save_sqlstate=%q save_outcome=%v", graphResult.state(), saveResult.state(), saveResult.err)
}

// A restore publication that finds the target populated has already taken its
// checkpoint fences. The refusal must be terminal: it returns the exact typed
// error and releases the checkpoints gate and Head at once. Otherwise the open
// transaction could stage another key and wait for that key's advisory lock
// while still holding the gate, against a saver holding the key and waiting for
// the gate.
func TestRefusedRestorePublicationIsTerminalAndReleasesCheckpointGate(t *testing.T) {
	ctx := lockOrderContext(t)
	fx := newLockOrderFixture(t, ctx)
	const (
		first  = "lock-order-populated"
		second = "lock-order-staged-after-refusal"
	)

	// Restore transaction R prepares against the empty store and holds Head.
	restore, err := fx.s.Write(ctx, fx.l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := restore.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err = restore.Lock(ctx, []driver.LockRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err = restore.Head(ctx); err != nil {
		t.Fatal(err)
	}
	prepared, err := restore.(driver.OfflineRestoreTx).PrepareOfflineRestore(ctx, "lock-order-restore")
	if err != nil {
		t.Fatal(err)
	}

	// A plain save of another namespace takes no Head, so it commits before R
	// publishes and makes the target populated.
	if _, err = fx.s.SaveCheckpoint(ctx, fx.l, first, 0, []byte("first")); err != nil {
		t.Fatal(err)
	}
	h := driver.ChangesetHeader{
		Incarnation:    prepared.Incarnation,
		Kind:           model.ChangesetRestore,
		Method:         "offline.restore",
		Principal:      model.PrincipalRef{Kind: "system", ID: "plug-converter"},
		IdempotencyKey: "lock-order-restore",
		RequestHash:    strings.Repeat("ab", 32),
	}
	if _, err = restore.Commit(ctx, h); !errors.Is(err, driver.ErrRestoreTargetNotEmpty) {
		t.Fatalf("restore over a populated target=%v", err)
	}

	// R's gate and Head are gone. A different-key save and a new Head holder
	// proceed at once; a retained SHARE or Head lock would hold them to the
	// deadline. The probe context is cancelled after the probe transaction closes.
	probeCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	t.Cleanup(stop)
	if cp, err := fx.s.SaveCheckpoint(probeCtx, fx.l, second, 0, []byte("second")); err != nil || cp.Generation != 1 {
		t.Fatalf("save while the refused restore is open=%+v err=%v", cp, err)
	}
	probe, err := fx.s.Write(probeCtx, fx.l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := probe.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err = probe.Lock(probeCtx, []driver.LockRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err = probe.Head(probeCtx); err != nil {
		t.Fatalf("Head after the refused restore: %v", err)
	}

	// The refused transaction is closed: it cannot stage another key or publish.
	if err := restore.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, second, 0); !errors.Is(err, driver.ErrTxClosed) {
		t.Fatalf("ExpectCheckpoint on the refused restore=%v", err)
	}
	if err := restore.(driver.CheckpointWriteTx).StageCheckpoint(ctx, second, 0, []byte("late")); !errors.Is(err, driver.ErrTxClosed) {
		t.Fatalf("StageCheckpoint on the refused restore=%v", err)
	}
	if _, err := restore.Commit(ctx, h); !errors.Is(err, driver.ErrTxClosed) {
		t.Fatalf("Commit on the refused restore=%v", err)
	}

	// Nothing was published by R, and both saves are durable.
	if got := fx.meta(ctx); !got.Head.IsZero() {
		t.Fatalf("refused restore moved head to %v", got.Head)
	}
	for key, want := range map[string]string{first: "first", second: "second"} {
		cp, err := fx.s.LoadCheckpoint(ctx, key)
		if err != nil || cp.Generation != 1 || string(cp.Payload) != want {
			t.Fatalf("checkpoint %s readback=%+v err=%v", key, cp, err)
		}
	}
	t.Logf("LOCK_ORDER refused_restore_terminal=true")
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
			ctx := lockOrderContext(t)
			fx := newLockOrderFixture(t, ctx)
			graphRef, guardRef := testRef("pl-lock-order-inventory"), testRef("pl-lock-order-first")
			graphSeed := fx.seed(ctx, graphRef.ID, `{"value":1}`)
			guardSeed := fx.seed(ctx, guardRef.ID, `{"value":1}`)
			meta := fx.meta(ctx)
			const key = "lock-order-first-insert"
			payload := []byte("first insert")

			// Session C: first insert of an absent key, parked inside its INSERT
			// holding the key lock, the checkpoints gate and its record guard.
			releaseInsert := lockOrderGate(t, ctx, fx.s, "checkpoints", lockOrderCheckpointGate)
			save := saveLockOrder(ctx, fx.s, fx.l, key, payload, guardRef, guardSeed.Revision, meta.Incarnation)
			waitLockOrder(t, ctx, fx.s, "first insert parked inside its INSERT", lockOrderGateWaiting(lockOrderCheckpointGate), save)

			// Session G: its complete inventory proves the key absent. It cannot
			// complete that proof while the unseen insert is in flight.
			tx, h := fx.stageCommit(ctx, graphRef, graphSeed.Revision, `{"value":2}`, "", map[string]uint64{})
			wait := lockOrderTableWaiting("ShareLock")
			if tc.keyGuard {
				if err := tx.(driver.CheckpointGuardTx).ExpectCheckpoint(ctx, key, 0); err != nil {
					t.Fatal(err)
				}
				wait = lockOrderKeyWaiting(lockOrderCheckpointGate)
			}
			graph := commitLockOrder(ctx, tx, h)
			waitLockOrder(t, ctx, fx.s, "inventory fence waiting for the in-flight first insert", wait, graph, save)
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
			if after := fx.meta(ctx); after.Head.String() != meta.Head.String() {
				t.Fatalf("refused commit moved head: %v want %s", after.Head, meta.Head)
			}
			loaded, err := fx.s.LoadCheckpoint(ctx, key)
			if err != nil || loaded.Generation != 1 || string(loaded.Payload) != string(payload) {
				t.Fatalf("checkpoint readback=%+v err=%v", loaded, err)
			}
			if got := fx.record(ctx, graphRef); string(got.Body) != `{"value":1}` {
				t.Fatalf("refused commit changed the record: %+v", got)
			}

			// The corrected inventory now commits, so the fence refused for exactly
			// the unseen key and nothing else.
			retryTx, retryHeader := fx.stageCommit(ctx, graphRef, graphSeed.Revision, `{"value":3}`, "", map[string]uint64{key: 1})
			retried, err := retryTx.Commit(ctx, retryHeader)
			want := lockOrderNextRevision(t, meta.Head)
			if err != nil || retried.Revision.String() != want.String() {
				t.Fatalf("corrected inventory commit=%+v err=%v want revision %s", retried, err, want)
			}
			t.Logf("LOCK_ORDER inventory_fence_conflict=true deadlocks=0 graph_sqlstate=%q save_sqlstate=%q", graphResult.state(), saveResult.state())
		})
	}
}

// ---- Offline-history publication: where a refusal becomes terminal ----------

var lockOrderHistoryActor = model.PrincipalRef{Kind: "user", ID: "restore-admin"}

func lockOrderHistoryRecord(title string) driver.Record {
	return driver.Record{Ref: model.RefByID("pl-a", model.Natural64(0)), Kind: "bead", Body: []byte(`{"title":"` + title + `"}`)}
}

func lockOrderHistoryPayload() driver.OfflineHistory {
	a, b := lockOrderHistoryRecord("before"), lockOrderHistoryRecord("after")
	return driver.OfflineHistory{Source: "fixture-event-feed", Verified: true, Complete: true, First: 1, Head: 2, Batches: []driver.SourceHistoryBatch{
		{Sequence: 1, EventIDs: []string{"event:1"}, CommitIDs: []string{"dolt-fixture"}, Changes: []driver.SourceHistoryChange{{After: &a}}},
		{Sequence: 2, EventIDs: []string{"event:2"}, Changes: []driver.SourceHistoryChange{{Before: &a, After: &b}}},
	}}
}

func lockOrderHistoryProfile() driver.RestoreImportProfile {
	return driver.RestoreImportProfile{
		Admission:     driver.RestoreImportAdmission{Mode: "authenticated", Actor: lockOrderHistoryActor, Authority: "restore-admin", AdmissionDigest: strings.Repeat("a", 64)},
		SourceStoreID: "lock-order-history", Method: "offline.restore.import", IdempotencyKey: "lock-order-history",
		ArchiveDigest: strings.Repeat("b", 64), DerivedDigest: strings.Repeat("c", 64), HistoryMode: driver.RestoreHistoryModeFull,
	}
}

// lockOrderHistoryLocks is the sorted lock set a history publication holds: the
// final record, the evidence marker and the record's bead sentinel.
func lockOrderHistoryLocks() driver.LockSet {
	ref := lockOrderHistoryRecord("after").Ref
	marker := model.RefByID(driver.OfflineHistoryEvidenceID, model.Natural64(0))
	sentinel, _ := driver.NewBeadSentinel(ref.ID)
	locks := driver.LockSet{
		{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate},
		{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &marker}, Mode: driver.LockUpdate},
		{Key: driver.LockKey{Kind: driver.LockSentinel, Sentinel: sentinel}, Mode: driver.LockUpdate},
	}
	sort.Slice(locks, func(i, j int) bool {
		a, _ := driver.EncodeLockKey(locks[i].Key)
		b, _ := driver.EncodeLockKey(locks[j].Key)
		return a < b
	})
	return locks
}

func lockOrderHistoryHeader(p driver.RestoreImportProfile, m driver.Meta, when time.Time) driver.ChangesetHeader {
	hash, _ := p.RequestHash()
	keys := []driver.LockKey{}
	for _, r := range lockOrderHistoryLocks() {
		keys = append(keys, r.Key)
	}
	return driver.ChangesetHeader{
		Incarnation: m.Incarnation, Kind: model.ChangesetRestore, Time: when, Principal: lockOrderHistoryActor, Chain: []string{},
		Method: p.Method, IdempotencyKey: p.IdempotencyKey, RequestHash: hash, LockKeys: keys,
		Changes:  []model.ChangeRecord{{Ref: lockOrderHistoryRecord("after").Ref, Op: model.OpCreate, FromRevision: model.Natural64(0), ChangedPaths: []string{""}}},
		Response: model.Commit{Results: []model.OpResult{}, Warnings: []model.Warning{}},
	}
}

// lockOrderStageHistoryImage stages the final current image the history commit
// checks, and the exact bead sentinel bump it requires.
func lockOrderStageHistoryImage(ctx context.Context, t *testing.T, tx driver.WriteTx) {
	t.Helper()
	if err := tx.Put(ctx, lockOrderHistoryRecord("after")); err != nil {
		t.Fatalf("staging the final image: %v", err)
	}
	sentinel, _ := driver.NewBeadSentinel("pl-a")
	if err := tx.BumpSentinels(ctx, []driver.Sentinel{sentinel}); err != nil {
		t.Fatalf("staging the bead sentinel bump: %v", err)
	}
}

// lockOrderPrepareHistory opens a write transaction that holds the history lock
// set and Head, and prepares the offline history against the empty store.
func lockOrderPrepareHistory(ctx context.Context, fx *lockOrderFixture) (driver.WriteTx, driver.OfflineHistoryTx, driver.ChangesetHeader) {
	fx.t.Helper()
	tx, err := fx.s.Write(ctx, fx.l)
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.t.Cleanup(func() {
		if err := tx.Close(); err != nil {
			fx.t.Error(err)
		}
	})
	if _, err = tx.Lock(ctx, lockOrderHistoryLocks()); err != nil {
		fx.t.Fatal(err)
	}
	if _, err = tx.Head(ctx); err != nil {
		fx.t.Fatal(err)
	}
	port, ok := tx.(driver.OfflineHistoryTx)
	if !ok {
		fx.t.Fatal("the transaction lacks the offline history capability")
	}
	p, h, when := lockOrderHistoryProfile(), lockOrderHistoryPayload(), time.Now().UTC()
	if p.HistoryDigest, err = driver.OfflineHistoryDigest(h); err != nil {
		fx.t.Fatal(err)
	}
	prepared, err := port.PrepareOfflineHistory(ctx, p, h, when)
	if err != nil {
		fx.t.Fatal(err)
	}
	return tx, port, lockOrderHistoryHeader(p, prepared, when)
}

// lockOrderRequireGateFree fails if any session holds the checkpoints table in a
// mode that conflicts with a checkpoint writer. The probe does not wait and
// writes nothing.
func lockOrderRequireGateFree(ctx context.Context, t *testing.T, s *Store, when string) {
	t.Helper()
	probeCtx, cancel := context.WithTimeout(ctx, lockOrderCleanup)
	defer cancel()
	probe, err := s.db.BeginTx(probeCtx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Rollback()
	if _, err = probe.ExecContext(probeCtx, `LOCK TABLE plug_postgres.checkpoints IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		t.Fatalf("%s: the checkpoints gate is still held: %v", when, err)
	}
}

// A history commit refused for its own staging, header or actor has taken no
// checkpoint lock. It returns the exact error and leaves the transaction usable,
// so the caller can stage what was missing and commit again.
func TestOfflineHistoryRefusalBeforeTheFenceLeavesTheTransactionUsable(t *testing.T) {
	ctx := lockOrderContext(t)
	fx := newLockOrderFixture(t, ctx)
	before := fx.meta(ctx)
	tx, port, h := lockOrderPrepareHistory(ctx, fx)

	// No final image is staged yet.
	if _, err := port.CommitOfflineHistory(ctx, h); err == nil {
		t.Fatal("an unstaged final image was admitted")
	} else if errors.Is(err, driver.ErrTxClosed) {
		t.Fatalf("a refusal before the fence closed the transaction: %v", err)
	}
	lockOrderRequireGateFree(ctx, t, fx.s, "after the unstaged-image refusal")

	// The transaction is still usable: the missing image stages without error.
	lockOrderStageHistoryImage(ctx, t, tx)

	// The source's author is not the admitted actor.
	forged := h
	forged.Principal.ID = "source-author"
	if _, err := port.CommitOfflineHistory(ctx, forged); err == nil {
		t.Fatal("a substituted actor was admitted")
	} else if errors.Is(err, driver.ErrTxClosed) {
		t.Fatalf("a refusal before the fence closed the transaction: %v", err)
	}
	lockOrderRequireGateFree(ctx, t, fx.s, "after the substituted-actor refusal")
	if got := fx.meta(ctx); got != before {
		t.Fatalf("a refusal published metadata: before=%+v after=%+v", before, got)
	}

	// Both refusals left the same transaction able to publish.
	entry, err := port.CommitOfflineHistory(ctx, h)
	if err != nil {
		t.Fatalf("the corrected commit on the same transaction: %v", err)
	}
	if got := fx.meta(ctx); got.Head.String() != "3" || entry.Revision.String() != "3" {
		t.Fatalf("published head=%v entry revision=%v, want 3", got.Head, entry.Revision)
	}
	t.Logf("LOCK_ORDER offline_history_prefence_refusal_reusable=true")
}

// Once the publication has entered its fence, a refusal is still terminal: it
// returns the typed error, releases the gate and Head, and closes the
// transaction.
func TestOfflineHistoryRefusalAfterTheFenceIsTerminal(t *testing.T) {
	ctx := lockOrderContext(t)
	fx := newLockOrderFixture(t, ctx)
	tx, port, h := lockOrderPrepareHistory(ctx, fx)
	lockOrderStageHistoryImage(ctx, t, tx)

	// A plain save commits after prepare and before publication, so the target
	// is no longer empty when the fenced proof reads it.
	if _, err := fx.s.SaveCheckpoint(ctx, fx.l, "lock-order-history-populated", 0, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if _, err := port.CommitOfflineHistory(ctx, h); !errors.Is(err, driver.ErrRestoreTargetNotEmpty) {
		t.Fatalf("history over a populated target=%v", err)
	}

	// The gate and Head are gone, and the transaction is closed.
	lockOrderRequireGateFree(ctx, t, fx.s, "after the fenced refusal")
	probeCtx, stop := context.WithTimeout(ctx, lockOrderCleanup)
	t.Cleanup(stop)
	probe, err := fx.s.Write(probeCtx, fx.l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := probe.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err = probe.Lock(probeCtx, []driver.LockRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err = probe.Head(probeCtx); err != nil {
		t.Fatalf("Head after the refused history commit: %v", err)
	}
	if err := tx.Put(ctx, lockOrderHistoryRecord("late")); !errors.Is(err, driver.ErrTxClosed) {
		t.Fatalf("Put on the refused history commit=%v", err)
	}
	if _, err := port.CommitOfflineHistory(ctx, h); !errors.Is(err, driver.ErrTxClosed) {
		t.Fatalf("a second commit on the refused history transaction=%v", err)
	}
	if got := fx.meta(ctx); !got.Head.IsZero() {
		t.Fatalf("a refused history commit moved head to %v", got.Head)
	}
	t.Logf("LOCK_ORDER offline_history_postfence_refusal_terminal=true")
}

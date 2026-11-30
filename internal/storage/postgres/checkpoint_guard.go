package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"maps"
	"sort"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sourceindex"
)

// Canonical checkpoint lock order. Every runtime DML transaction that touches
// checkpoint state acquires, in this order and never backwards:
//
//  1. the lease fence (FOR KEY SHARE) and, for a graph commit or head-guarded
//     save, the singleton Head row; this protocol does not reorder them;
//  2. the per-key advisory locks, in ascending key order;
//  3. the checkpoints table gate: SHARE for a complete-inventory fence, a
//     property build, or a restore that proves the target empty; ROW EXCLUSIVE
//     for a checkpoint writer;
//  4. record rows, including the record-guard FOR SHARE and graph record writes.
//
// All three publishers (Commit, CommitOfflineHistory and the streaming history
// publisher) and both record-aware saves follow it. The gate is acquired before
// physical record writes by lockCheckpointTable, and before the restore
// emptiness proof by restoreEmptyFenced.
//
// The table gate must precede every record lock. A graph commit that holds the
// SHARE gate and then waits for a record row would otherwise deadlock
// (SQLSTATE 40P01) with a record-guarded save that holds that record FOR SHARE
// and waits for ROW EXCLUSIVE. Taking the gate first turns that cycle into an
// ordinary wait. The gate is the same table lock mode that checkpoint DML would
// take implicitly, so it adds no new lock mode and keeps complete-inventory and
// first-insert absence proofs unchanged: SHARE still conflicts with every
// writer, and a writer queued behind it validates its record guard only after
// the inventory commit is visible. It does take that lock earlier: a
// record-guarded save now holds ROW EXCLUSIVE from before its record guard
// instead of from its INSERT, which lengthens the interval in which an
// inventory SHARE waiter queues behind that save. A transaction never conflicts
// with its own locks, so SHARE followed by the same transaction's checkpoint DML
// is safe.
//
// A publication attempt that has begun checkpoint fencing is terminal: any
// error closes the SQL transaction (see terminalWhenFenced), so a refused
// attempt never keeps the gate while another key is staged. An attempt refused
// before it takes its first checkpoint lock is not terminal: it holds nothing
// to leak, so the checks that need only the staged transaction and the header
// (shape of the declared changes, predicate bumps, the prepared history's header,
// actor and final image) run before the fence and leave the transaction usable.
//
// Scope: this order covers runtime DML only. Concurrent multi-relation DDL is
// outside it. Open's additive schema DDL and backfill, and out-of-band DDL such
// as ALTER TABLE or CREATE INDEX, take conflicting relation lock modes on
// records, versions, edge_property_epochs and checkpoints in an order unrelated
// to this protocol. The mode depends on the statement: ALTER TABLE forms can
// take ACCESS EXCLUSIVE, CREATE INDEX takes SHARE, and CREATE INDEX CONCURRENTLY
// takes SHARE UPDATE EXCLUSIVE. Open's advisory lock serializes initializers
// with each other, not with live graph or checkpoint writers. Run schema
// initialization and maintenance with every writer quiesced; the lock-order
// guarantee is not claimed otherwise.

// Both checkpoint publication and guarded graph Commit take this same key
// lock. Row locks alone cannot protect the first save of an absent key.
func lockCheckpoint(ctx context.Context, tx *sql.Tx, key string) error {
	digest := sha256.Sum256([]byte("plug/checkpoint/" + key))
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(binary.BigEndian.Uint64(digest[:8])))
	return err
}

// lockCheckpointWrites is the writer side of the inventory gate. It takes the
// ROW EXCLUSIVE table lock that the checkpoint INSERT or UPDATE would acquire
// anyway, but before a guard locks any record row. It must run after the
// per-key advisory lock and before the guard, so a record lock is never held
// while waiting on the table gate.
func lockCheckpointWrites(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `LOCK TABLE plug_postgres.checkpoints IN ROW EXCLUSIVE MODE`)
	return err
}

func (t *transaction) ExpectCheckpoint(ctx context.Context, key string, generation uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if _, err := checkpointKey(key); err != nil {
		return err
	}
	if t.checkpointGuards == nil {
		t.checkpointGuards = make(map[string]uint64)
	}
	if prior, exists := t.checkpointGuards[key]; exists && prior != generation {
		return driver.ErrCheckpointConflict
	}
	t.checkpointGuards[key] = generation
	return nil
}

func (t *transaction) sortedCheckpointGuardKeys() []string {
	keys := make([]string, 0, len(t.checkpointGuards))
	for key := range t.checkpointGuards {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// lockCheckpointTable takes the table gate this publication needs, after every
// per-key advisory lock and before any record row is written. A complete
// inventory fence takes its own SHARE gate in FencePropertyInventory, so it is
// not repeated here. Without a checkpoint effect there is nothing to gate.
func (t *transaction) lockCheckpointTable(ctx context.Context) error {
	switch {
	case t.restore != nil || t.propertyStage.Build != nil:
		// A restore proves a checkpoint-empty target and a property build proves
		// the complete provider inventory. SHARE excludes every concurrent writer
		// through commit, and covers this transaction's own staged writes.
		return sourceindex.Postgres.LockPropertyInventory(ctx, t.sql)
	case len(t.checkpointWrites) != 0:
		return lockCheckpointWrites(ctx, t.sql)
	}
	return nil
}

// terminalWhenFenced closes the SQL transaction when a publication attempt that
// began acquiring checkpoint locks returns an error. An error returned before
// the attempt entered a fence (checkpointFenced still false) does nothing. The
// error is not altered.
// Locks acquired by a failed attempt (key advisory locks, the table gate, Head)
// are released at once, and the closed transaction rejects every later call
// with ErrTxClosed. Without this, a refused attempt would keep the gate while
// the caller stages another key, and the next attempt would wait for that key's
// advisory lock while holding the gate, against a saver that holds the key and
// waits for the gate. A SQL error would also leave an aborted transaction
// holding those locks. Every publication method defers it.
func (t *transaction) terminalWhenFenced(err *error) {
	if *err != nil && t.checkpointFenced {
		_ = t.finish()
	}
}

// restoreEmptyFenced is the authoritative target-empty proof of a restore
// publication. It follows the canonical lock order: lease fence, guarded key
// locks, then the SHARE gate, and only then reads emptiness. A plain
// SaveCheckpoint of another namespace cannot commit between that read and this
// transaction's commit.
func (t *transaction) restoreEmptyFenced(ctx context.Context) error {
	t.checkpointFenced = true
	if err := t.fence(ctx); err != nil {
		return err
	}
	for _, key := range t.sortedCheckpointGuardKeys() {
		if err := lockCheckpoint(ctx, t.sql, key); err != nil {
			return err
		}
	}
	if err := t.lockCheckpointTable(ctx); err != nil {
		return err
	}
	return t.restoreEmpty(ctx)
}

// takesCheckpointLocks reports whether this publication acquires any checkpoint
// lock: a key guard or write, an inventory fence, a property build or a restore.
// A commit with none of them holds no checkpoint lock to leak when it fails.
func (t *transaction) takesCheckpointLocks() bool {
	return len(t.checkpointGuards) != 0 || len(t.checkpointWrites) != 0 || t.checkpointInventory != nil || t.propertyStage.Build != nil || t.restore != nil
}

func (t *transaction) checkCheckpointGuards(ctx context.Context) error {
	if t.takesCheckpointLocks() {
		t.checkpointFenced = true
	}
	keys := t.sortedCheckpointGuardKeys()
	for _, key := range keys {
		if err := lockCheckpoint(ctx, t.sql, key); err != nil {
			return err
		}
		var text string
		err := t.sql.QueryRowContext(ctx, `SELECT generation::text FROM plug_postgres.checkpoints WHERE key=$1`, []byte(key)).Scan(&text)
		var current uint64
		if err == nil {
			current, err = parseCounter(text)
		} else if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		if err != nil {
			return err
		}
		if current != t.checkpointGuards[key] {
			return driver.ErrCheckpointConflict
		}
	}
	if t.checkpointInventory != nil {
		return sourceindex.Postgres.FencePropertyInventory(ctx, t.sql, t.checkpointInventory)
	}
	// Property activation proves its inventory in PublishProperties, after
	// writeRecords, and history publishers write checkpoint DML after record
	// rows. Take the gate now, before any of them locks a record row.
	return t.lockCheckpointTable(ctx)
}

func (t *transaction) ExpectCheckpointInventory(ctx context.Context, generations map[string]uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if generations == nil || len(generations) > driver.SourcePlaneMaxListEntries {
		return driver.ErrUnsupported
	}
	for key := range generations {
		if _, err := checkpointKey(key); err != nil {
			return err
		}
	}
	if t.checkpointInventory != nil && !maps.Equal(t.checkpointInventory, generations) {
		return driver.ErrCheckpointConflict
	}
	t.checkpointInventory = maps.Clone(generations)
	return nil
}

var _ driver.CheckpointInventoryGuardTx = (*transaction)(nil)
var _ driver.CheckpointGuardTx = (*transaction)(nil)

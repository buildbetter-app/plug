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

// Canonical checkpoint lock order. Every transaction that touches checkpoint
// state acquires, in this order and never backwards:
//
//  1. the lease fence (FOR KEY SHARE) and, for a graph commit or head-guarded
//     save, the singleton Head row; this protocol does not reorder them;
//  2. the per-key advisory locks, in ascending key order;
//  3. the checkpoints table gate: SHARE for a complete-inventory fence,
//     ROW EXCLUSIVE for a checkpoint writer;
//  4. record rows, including the record-guard FOR SHARE and graph record writes.
//
// The table gate must precede every record lock. A graph commit that holds the
// SHARE gate and then waits for a record row would otherwise deadlock
// (SQLSTATE 40P01) with a record-guarded save that holds that record FOR SHARE
// and waits for ROW EXCLUSIVE. Taking the gate first turns that cycle into an
// ordinary wait. The gate is the same table lock that checkpoint DML would
// take implicitly, so it adds no contention and keeps complete-inventory and
// first-insert absence proofs unchanged: SHARE still conflicts with every
// writer, and a writer queued behind it validates its record guard only after
// the inventory commit is visible.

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

func (t *transaction) checkCheckpointGuards(ctx context.Context) error {
	keys := make([]string, 0, len(t.checkpointGuards))
	for key := range t.checkpointGuards {
		keys = append(keys, key)
	}
	sort.Strings(keys)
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
	if t.propertyStage.Build != nil {
		// Property activation proves the complete inventory in PublishProperties,
		// which runs after writeRecords. Take its SHARE gate now, before this
		// transaction locks any record row, to honor the canonical lock order.
		return sourceindex.Postgres.LockPropertyInventory(ctx, t.sql)
	}
	return nil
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

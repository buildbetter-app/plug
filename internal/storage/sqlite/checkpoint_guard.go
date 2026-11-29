package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"strconv"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func (t *transaction) ExpectCheckpoint(ctx context.Context, key string, generation uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return err
	}
	if err := driver.ValidateCheckpointKey(key); err != nil {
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

// The immediate transaction also owns checkpoint publication, so observing
// an absent key here is as strong a guard as observing an existing row.
func (t *transaction) checkCheckpointGuards(ctx context.Context, c *sql.Conn) error {
	if t.checkpointInventory != nil {
		rows, err := c.QueryContext(ctx, "SELECT key,generation FROM checkpoints")
		if err != nil {
			return err
		}
		defer rows.Close()
		seen := 0
		for rows.Next() {
			var key, raw string
			if err := rows.Scan(&key, &raw); err != nil {
				return err
			}
			generation, err := strconv.ParseUint(raw, 10, 64)
			want, ok := t.checkpointInventory[key]
			if err != nil || generation == 0 || !ok || generation != want {
				return driver.ErrCheckpointConflict
			}
			seen++
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, generation := range t.checkpointInventory {
			if generation != 0 {
				seen--
			}
		}
		if seen != 0 {
			return driver.ErrCheckpointConflict
		}
	}
	for key, generation := range t.checkpointGuards {
		var raw string
		err := c.QueryRowContext(ctx, "SELECT generation FROM checkpoints WHERE key=?", key).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			raw = "0"
			err = nil
		}
		if err != nil {
			return err
		}
		current, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || current != generation {
			return driver.ErrCheckpointConflict
		}
	}
	return nil
}

var _ driver.CheckpointGuardTx = (*transaction)(nil)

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
		if err := driver.ValidateCheckpointKey(key); err != nil {
			return err
		}
	}
	if t.checkpointInventory != nil && !maps.Equal(t.checkpointInventory, generations) {
		return driver.ErrCheckpointConflict
	}
	t.checkpointInventory = maps.Clone(generations)
	return nil
}
